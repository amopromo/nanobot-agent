package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// ingressMetrics lê o /metrics (formato texto do Prometheus) de cada pod dos ingress controllers nginx e traefik e
// grava, por ingress/service/host, a diferença dos contadores desde a coleta anterior: requisições por classe de
// status, latência (média e percentis do histograma) e bytes enviados.
//
// ingress-nginx (porta 10254): nginx_ingress_controller_requests{namespace,ingress,service,host,status},
// nginx_ingress_controller_request_duration_seconds_{bucket,sum}, nginx_ingress_controller_response_size_sum.
// traefik (porta 9100, entrypoint "metrics"): traefik_service_requests_total{service,code},
// traefik_service_request_duration_seconds_{bucket,sum}, traefik_service_responses_bytes_total. O traefik não diz o
// ingress: ele vem do inventário (o ingress traefik que aponta para o service).
type ingressMetrics struct {
	c     *Collector
	fetch func(ctx context.Context, url string) (io.ReadCloser, error)

	mu   sync.Mutex
	prev map[string]*podCounters // uid do pod -> contadores da coleta anterior
}

type podCounters struct {
	ts     time.Time
	values map[string]float64
}

func newIngressMetrics(c *Collector) *ingressMetrics {
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext, MaxIdleConnsPerHost: 1,
		IdleConnTimeout: 90 * time.Second}}
	m := &ingressMetrics{c: c, prev: map[string]*podCounters{}}
	m.fetch = func(ctx context.Context, url string) (io.ReadCloser, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return resp.Body, nil
	}
	return m
}

type controllerPod struct {
	uid, kind, url string
}

func (m *ingressMetrics) controllerPods() []controllerPod {
	pods, err := m.c.pods.List(labels.Everything())
	if err != nil {
		return nil
	}
	var out []controllerPod
	for _, p := range pods {
		if p.Status.Phase != corev1.PodRunning || p.Status.PodIP == "" || p.DeletionTimestamp != nil {
			continue
		}
		if kind, port := m.c.ingressController(p); kind != "" {
			out = append(out, controllerPod{uid: string(p.UID), kind: kind,
				url: "http://" + net.JoinHostPort(p.Status.PodIP, strconv.Itoa(port)) + "/metrics"})
		}
	}
	return out
}

// seriesKey agrupa as séries de um controller: (ingress/service/host) + o que a série mede.
type trafficKey struct {
	ctrl, ns, ingress, service, host string
}

type trafficAcc struct {
	requests  float64
	status    [6]float64 // índice = primeiro dígito do status (1..5); 0: outros
	buckets   map[float64]float64
	sum       float64
	sumSet    bool
	bytes     float64
	bytesSet  bool
	intervalS float64
}

func (m *ingressMetrics) scrape(ctx context.Context, ts time.Time, r *serviceResolver) []IngressSampleRow {
	pods := m.controllerPods()
	type result struct {
		pod    controllerPod
		values map[string]float64
	}
	results := make([]result, len(pods))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, p := range pods {
		wg.Add(1)
		go func(i int, p controllerPod) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			rc, err := m.fetch(ctx, p.url)
			if err != nil {
				slog.Debug("métricas do ingress controller", "controller", p.kind, "url", p.url, "err", err)
				return
			}
			defer rc.Close()
			values := map[string]float64{}
			err = parsePromText(rc, func(name string, lbl map[string]string, v float64) {
				if wantedMetric(p.kind, name) {
					values[seriesID(name, lbl)] += v // labels descartados (path, method): soma as séries
				}
			})
			if err != nil {
				slog.Debug("métricas do ingress controller inválidas", "controller", p.kind, "url", p.url, "err", err)
				return
			}
			results[i] = result{pod: p, values: values}
		}(i, p)
	}
	wg.Wait()

	acc := map[trafficKey]*trafficAcc{}
	alive := map[string]bool{}
	m.mu.Lock()
	for _, res := range results {
		if res.values == nil {
			continue
		}
		alive[res.pod.uid] = true
		prev := m.prev[res.pod.uid]
		m.prev[res.pod.uid] = &podCounters{ts: ts, values: res.values}
		if prev == nil {
			continue // primeira leitura do pod: só a base para a próxima
		}
		interval := ts.Sub(prev.ts).Seconds()
		for id, cur := range res.values {
			before, had := prev.values[id]
			delta := cur
			if had && cur >= before {
				delta = cur - before
			}
			// Série nova num pod já lido: tudo o que ela tem aconteceu no intervalo. Contador zerado (o processo
			// reiniciou): o valor atual.
			if delta <= 0 {
				continue
			}
			name, lbl := splitSeriesID(id)
			addTraffic(acc, res.pod.kind, name, lbl, delta, interval, r)
		}
	}
	for uid := range m.prev {
		if !alive[uid] {
			delete(m.prev, uid)
		}
	}
	m.mu.Unlock()
	return trafficRows(m.c.cfg, ts, acc)
}

func wantedMetric(kind, name string) bool {
	switch kind {
	case ctrlNginx:
		return name == "nginx_ingress_controller_requests" ||
			name == "nginx_ingress_controller_request_duration_seconds_bucket" ||
			name == "nginx_ingress_controller_request_duration_seconds_sum" ||
			name == "nginx_ingress_controller_response_size_sum"
	case ctrlTraefik:
		return name == "traefik_service_requests_total" ||
			name == "traefik_service_request_duration_seconds_bucket" ||
			name == "traefik_service_request_duration_seconds_sum" ||
			name == "traefik_service_responses_bytes_total"
	}
	return false
}

func addTraffic(acc map[trafficKey]*trafficAcc, kind, name string, lbl map[string]string, delta, interval float64, r *serviceResolver) {
	var k trafficKey
	var status string
	switch kind {
	case ctrlNginx:
		k = trafficKey{ctrl: kind, ns: lbl["namespace"], ingress: lbl["ingress"], service: lbl["service"], host: lbl["host"]}
		status = lbl["status"]
	case ctrlTraefik:
		k = trafficKey{ctrl: kind}
		svc := lbl["service"]
		if ns, s, ok := r.upstream(svc); ok {
			k.ns, k.service = ns, s
			k.ingress = r.ingressFor(ctrlTraefik, ns, s)
		} else {
			k.service = svc // service interno do traefik (api@internal) ou de um provider sem service no cluster
		}
		status = lbl["code"]
	}
	a := acc[k]
	if a == nil {
		a = &trafficAcc{buckets: map[float64]float64{}}
		acc[k] = a
	}
	a.intervalS = math.Max(a.intervalS, interval)
	switch {
	case strings.HasSuffix(name, "_requests") || strings.HasSuffix(name, "_requests_total"):
		a.requests += delta
		d := 0
		if len(status) == 3 && status[0] >= '1' && status[0] <= '5' {
			d = int(status[0] - '0')
		}
		a.status[d] += delta
	case strings.HasSuffix(name, "_bucket"):
		le, err := parseFloat(lbl["le"])
		if err == nil {
			a.buckets[le] += delta
		}
	case strings.HasSuffix(name, "_seconds_sum"):
		a.sum += delta
		a.sumSet = true
	case strings.HasSuffix(name, "_size_sum") || strings.HasSuffix(name, "_bytes_total"):
		a.bytes += delta
		a.bytesSet = true
	}
}

func trafficRows(cfg *Config, ts time.Time, acc map[trafficKey]*trafficAcc) []IngressSampleRow {
	cl := cfg.ClusterName
	rows := make([]IngressSampleRow, 0, len(acc))
	for k, a := range acc {
		if a.requests <= 0 {
			continue
		}
		row := IngressSampleRow{TS: ts, Controller: k.ctrl, Ingress: strPtr(k.ingress), Service: strPtr(k.service),
			Host: strPtr(k.host), IntervalS: int64(math.Round(a.intervalS)), Requests: int64(math.Round(a.requests)),
			Status1xx: int64(math.Round(a.status[1])), Status2xx: int64(math.Round(a.status[2])),
			Status3xx: int64(math.Round(a.status[3])), Status4xx: int64(math.Round(a.status[4])),
			Status5xx: int64(math.Round(a.status[5]))}
		if k.ns != "" {
			if cfg.ExcludeNS[k.ns] {
				continue
			}
			row.NamespaceID = ptr(namespaceID(cl, k.ns))
			if k.ingress != "" {
				row.IngressID = ptr(ingressID(cl, k.ns, k.ingress))
			}
		}
		if a.sumSet {
			row.LatencyAvgMS = ptr(a.sum / a.requests * 1000)
		}
		if len(a.buckets) > 0 {
			h := newHistogram(a.buckets)
			row.P50MS, row.P95MS, row.P99MS = h.quantileMS(0.50), h.quantileMS(0.95), h.quantileMS(0.99)
			if slow, ok := h.above(cfg.SlowSeconds); ok {
				row.SlowRequests = ptr(int64(math.Round(slow)))
			}
		}
		if a.bytesSet {
			row.BytesSent = ptr(int64(math.Round(a.bytes)))
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Requests > rows[j].Requests })
	return rows
}

// ---------------------------------------------------------------------------
// Histograma (buckets cumulativos do Prometheus: le -> requisições com duração <= le)
// ---------------------------------------------------------------------------

type histogram struct {
	les   []float64 // em ordem; o último costuma ser +Inf
	cum   []float64
	total float64
}

func newHistogram(buckets map[float64]float64) histogram {
	h := histogram{}
	for le := range buckets {
		h.les = append(h.les, le)
	}
	sort.Float64s(h.les)
	h.cum = make([]float64, len(h.les))
	running := 0.0
	for i, le := range h.les {
		// Os buckets já são cumulativos; a soma de pods diferentes também é. Garante a ordem crescente.
		running = math.Max(running, buckets[le])
		h.cum[i] = running
	}
	if len(h.cum) > 0 {
		h.total = h.cum[len(h.cum)-1]
	}
	return h
}

// quantileMS como o histogram_quantile do Prometheus: interpolação linear dentro do bucket. No bucket +Inf, o limite
// do bucket anterior (não dá para saber mais).
func (h histogram) quantileMS(q float64) *float64 {
	if h.total <= 0 {
		return nil
	}
	rank := q * h.total
	for i, c := range h.cum {
		if c >= rank {
			if math.IsInf(h.les[i], 1) {
				if i == 0 {
					return nil
				}
				return ptr(h.les[i-1] * 1000)
			}
			lo, cLo := 0.0, 0.0
			if i > 0 {
				lo, cLo = h.les[i-1], h.cum[i-1]
			}
			if c == cLo {
				return ptr(h.les[i] * 1000)
			}
			return ptr((lo + (h.les[i]-lo)*(rank-cLo)/(c-cLo)) * 1000)
		}
	}
	return nil
}

// above: requisições com duração maior que s (interpolando dentro do bucket que contém s).
func (h histogram) above(s float64) (float64, bool) {
	if h.total <= 0 {
		return 0, false
	}
	lo, cLo := 0.0, 0.0
	for i, le := range h.les {
		if s <= le {
			if math.IsInf(le, 1) {
				return h.total - cLo, true
			}
			below := cLo + (h.cum[i]-cLo)*(s-lo)/(le-lo)
			return math.Max(0, h.total-below), true
		}
		lo, cLo = le, h.cum[i]
	}
	return h.total - cLo, true
}

// ---------------------------------------------------------------------------
// Formato texto do Prometheus (só o necessário: linhas "nome{labels} valor [timestamp]")
// ---------------------------------------------------------------------------

func parsePromText(r io.Reader, fn func(name string, labels map[string]string, value float64)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		name, lbl, rest, err := splitPromLine(line)
		if err != nil {
			continue // linha que não entendemos não invalida o resto
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		v, err := parseFloat(fields[0])
		if err != nil || math.IsNaN(v) {
			continue
		}
		fn(name, lbl, v)
	}
	return sc.Err()
}

func splitPromLine(line string) (name string, lbl map[string]string, rest string, err error) {
	i := strings.IndexAny(line, "{ \t")
	if i <= 0 {
		return "", nil, "", fmt.Errorf("linha sem valor")
	}
	name = line[:i]
	if line[i] != '{' {
		return name, nil, line[i:], nil
	}
	lbl = map[string]string{}
	j := i + 1
	for {
		for j < len(line) && (line[j] == ' ' || line[j] == ',') {
			j++
		}
		if j >= len(line) {
			return "", nil, "", fmt.Errorf("labels sem fim")
		}
		if line[j] == '}' {
			return name, lbl, line[j+1:], nil
		}
		eq := strings.IndexByte(line[j:], '=')
		if eq < 0 || j+eq+1 >= len(line) || line[j+eq+1] != '"' {
			return "", nil, "", fmt.Errorf("label inválido")
		}
		key := strings.TrimSpace(line[j : j+eq])
		k := j + eq + 2
		var sb strings.Builder
		for ; k < len(line) && line[k] != '"'; k++ {
			if line[k] == '\\' && k+1 < len(line) {
				k++
				switch line[k] {
				case 'n':
					sb.WriteByte('\n')
				default:
					sb.WriteByte(line[k])
				}
				continue
			}
			sb.WriteByte(line[k])
		}
		if k >= len(line) {
			return "", nil, "", fmt.Errorf("valor de label sem fim")
		}
		lbl[key] = sb.String()
		j = k + 1
	}
}

func parseFloat(s string) (float64, error) {
	switch s {
	case "+Inf", "Inf":
		return math.Inf(1), nil
	case "-Inf":
		return math.Inf(-1), nil
	}
	return strconv.ParseFloat(s, 64)
}

// seriesID: nome + labels em ordem (a chave dos contadores entre duas coletas). Só os labels que o agente usa:
// path e method do nginx multiplicariam as séries sem mudar o resultado.
var keptLabels = map[string]bool{"namespace": true, "ingress": true, "service": true, "host": true, "status": true,
	"code": true, "le": true}

func seriesID(name string, lbl map[string]string) string {
	keys := make([]string, 0, len(lbl))
	for k := range lbl {
		if keptLabels[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var sb strings.Builder
	sb.WriteString(name)
	for _, k := range keys {
		sb.WriteByte('\x00')
		sb.WriteString(k)
		sb.WriteByte('=')
		sb.WriteString(lbl[k])
	}
	return sb.String()
}

func splitSeriesID(id string) (string, map[string]string) {
	parts := strings.Split(id, "\x00")
	lbl := make(map[string]string, len(parts)-1)
	for _, p := range parts[1:] {
		if k, v, ok := strings.Cut(p, "="); ok {
			lbl[k] = v
		}
	}
	return parts[0], lbl
}
