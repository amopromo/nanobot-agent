package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// gcpLB lê do Cloud Monitoring o tráfego dos load balancers HTTP(S) criados pelo controller de Ingress do GKE (classe
// gce e gce-internal): requisições por classe de status e o histograma da latência total (do load balancer até a
// resposta), por minuto e por URL map. O URL map vem da anotação ingress.kubernetes.io/url-map do Ingress.
//
// Credencial: a service account do pod pelo metadata server (Workload Identity ou a do nó, com o escopo de
// monitoring) ou o JSON de GCP_CREDENTIALS_FILE. Precisa do papel roles/monitoring.viewer no projeto.
//
// O Cloud Monitoring publica os pontos com até ~3 min de atraso: o agente lê o período até 4 min atrás.
type gcpLB struct {
	cfg        *Config
	client     *http.Client
	apiBase    string // https://monitoring.googleapis.com/v3 (testes trocam)
	metaBase   string // http://metadata.google.internal/computeMetadata/v1
	keyFile    string
	disabledAt time.Time // última falha de credencial/projeto: tenta de novo em 10 min

	mu      sync.Mutex
	project string
	token   string
	expires time.Time
	last    map[string]time.Time // tipo do LB -> fim do último período lido
}

const (
	gcpDelay      = 4 * time.Minute
	gcpMaxCatchUp = 15 * time.Minute
	gcpMonScope   = "https://www.googleapis.com/auth/monitoring.read"
)

type gcpLBKind struct {
	name, resource, requests, latency string
}

var gcpLBKinds = []gcpLBKind{
	{"external", "https_lb_rule", "loadbalancing.googleapis.com/https/request_count", "loadbalancing.googleapis.com/https/total_latencies"},
	{"internal", "internal_http_lb_rule", "loadbalancing.googleapis.com/https/internal/request_count",
		"loadbalancing.googleapis.com/https/internal/total_latencies"},
}

func newGCPLB(cfg *Config) *gcpLB {
	return &gcpLB{cfg: cfg, client: &http.Client{Timeout: 30 * time.Second}, project: cfg.GCPProject, keyFile: cfg.GCPCredentials,
		apiBase: "https://monitoring.googleapis.com/v3", metaBase: "http://metadata.google.internal/computeMetadata/v1",
		last: map[string]time.Time{}}
}

// collect lê os minutos fechados desde a última leitura. maps: URL map -> ingress.
func (g *gcpLB) collect(ctx context.Context, now time.Time, maps map[string]ingressKey) ([]IngressSampleRow, error) {
	if !g.disabledAt.IsZero() && now.Sub(g.disabledAt) < 10*time.Minute {
		return nil, nil
	}
	if err := g.auth(ctx); err != nil {
		g.disabledAt = now
		return nil, err
	}
	g.disabledAt = time.Time{}
	names := make([]string, 0, len(maps))
	for m := range maps {
		names = append(names, m)
	}
	sort.Strings(names)
	end := now.Truncate(time.Minute).Add(-gcpDelay)
	var rows []IngressSampleRow
	var firstErr error
	for _, kind := range gcpLBKinds {
		g.mu.Lock()
		start := g.last[kind.name]
		g.mu.Unlock()
		if start.IsZero() || end.Sub(start) > gcpMaxCatchUp {
			start = end.Add(-5 * time.Minute)
		}
		if !end.After(start) {
			continue
		}
		got, err := g.collectKind(ctx, kind, start, end, names, maps)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: %w", kind.name, err)
			}
			continue
		}
		g.mu.Lock()
		g.last[kind.name] = end
		g.mu.Unlock()
		rows = append(rows, got...)
	}
	return rows, firstErr
}

type gcpPointKey struct {
	urlMap string
	ts     time.Time
}

func (g *gcpLB) collectKind(ctx context.Context, kind gcpLBKind, start, end time.Time, names []string,
	maps map[string]ingressKey) ([]IngressSampleRow, error) {
	filter := fmt.Sprintf(`resource.type="%s"`, kind.resource)
	// Sem URL maps conhecidos (GCP_METRICS=true): todos os load balancers do projeto
	var chunks [][]string
	for i := 0; i < len(names); i += 40 {
		chunks = append(chunks, names[i:min(i+40, len(names))])
	}
	if len(chunks) == 0 {
		chunks = [][]string{nil}
	}
	reqs := map[gcpPointKey]*[6]float64{}
	lat := map[gcpPointKey]histogram{}
	means := map[gcpPointKey]float64{}
	for _, chunk := range chunks {
		f := filter
		if len(chunk) > 0 {
			q := make([]string, len(chunk))
			for i, n := range chunk {
				q[i] = strconv.Quote(n)
			}
			f += fmt.Sprintf(` AND resource.label.url_map_name=one_of(%s)`, strings.Join(q, ","))
		}
		series, err := g.timeSeries(ctx, f+fmt.Sprintf(` AND metric.type="%s"`, kind.requests), start, end,
			"resource.label.url_map_name", "metric.label.response_code_class")
		if err != nil {
			return nil, err
		}
		for _, s := range series {
			class, _ := strconv.Atoi(s.Metric.Labels["response_code_class"])
			d := class / 100
			if d < 1 || d > 5 {
				d = 0
			}
			for _, p := range s.Points {
				k := gcpPointKey{s.Resource.Labels["url_map_name"], p.start()}
				if reqs[k] == nil {
					reqs[k] = &[6]float64{}
				}
				reqs[k][d] += p.Value.number()
			}
		}
		series, err = g.timeSeries(ctx, f+fmt.Sprintf(` AND metric.type="%s"`, kind.latency), start, end,
			"resource.label.url_map_name")
		if err != nil {
			return nil, err
		}
		for _, s := range series {
			for _, p := range s.Points {
				if dv := p.Value.Distribution; dv != nil {
					k := gcpPointKey{s.Resource.Labels["url_map_name"], p.start()}
					lat[k] = dv.histogram()
					means[k] = dv.Mean
				}
			}
		}
	}
	cl := g.cfg.ClusterName
	rows := make([]IngressSampleRow, 0, len(reqs))
	for k, st := range reqs {
		total := st[0] + st[1] + st[2] + st[3] + st[4] + st[5]
		if total <= 0 {
			continue
		}
		row := IngressSampleRow{TS: k.ts, Controller: ctrlGCE, IntervalS: 60, Requests: int64(math.Round(total)),
			Status1xx: int64(st[1]), Status2xx: int64(st[2]), Status3xx: int64(st[3]), Status4xx: int64(st[4]), Status5xx: int64(st[5])}
		if ing, ok := maps[k.urlMap]; ok {
			if g.cfg.ExcludeNS[ing.ns] {
				continue
			}
			row.NamespaceID, row.IngressID, row.Ingress = ptr(namespaceID(cl, ing.ns)), ptr(ingressID(cl, ing.ns, ing.name)), ptr(ing.name)
		} else {
			row.Service = strPtr("urlmap:" + k.urlMap) // load balancer sem Ingress no cluster (GCP_METRICS=true)
		}
		if h, ok := lat[k]; ok && h.total > 0 {
			row.LatencyAvgMS = ptr(means[k])
			row.P50MS, row.P95MS, row.P99MS = h.quantileMS(0.50), h.quantileMS(0.95), h.quantileMS(0.99)
			if slow, ok := h.above(g.cfg.SlowSeconds); ok {
				row.SlowRequests = ptr(int64(math.Round(slow)))
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// ---------------------------------------------------------------------------
// API do Cloud Monitoring (projects.timeSeries.list)
// ---------------------------------------------------------------------------

type gcpSeries struct {
	Metric struct {
		Labels map[string]string `json:"labels"`
	} `json:"metric"`
	Resource struct {
		Labels map[string]string `json:"labels"`
	} `json:"resource"`
	Points []gcpPoint `json:"points"`
}

type gcpPoint struct {
	Interval struct {
		StartTime time.Time `json:"startTime"`
		EndTime   time.Time `json:"endTime"`
	} `json:"interval"`
	Value gcpValue `json:"value"`
}

// start: o minuto do ponto (o ALIGN_DELTA de 60s cobre do fim menos 60s até o fim).
func (p gcpPoint) start() time.Time { return p.Interval.EndTime.UTC().Add(-time.Minute) }

type gcpValue struct {
	Int64Value   *string          `json:"int64Value"`
	DoubleValue  *float64         `json:"doubleValue"`
	Distribution *gcpDistribution `json:"distributionValue"`
}

func (v gcpValue) number() float64 {
	if v.Int64Value != nil {
		n, _ := strconv.ParseFloat(*v.Int64Value, 64)
		return n
	}
	if v.DoubleValue != nil {
		return *v.DoubleValue
	}
	return 0
}

type gcpDistribution struct {
	Count         string   `json:"count"`
	Mean          float64  `json:"mean"`
	BucketCounts  []string `json:"bucketCounts"`
	BucketOptions struct {
		Linear *struct {
			NumFiniteBuckets int     `json:"numFiniteBuckets"`
			Width            float64 `json:"width"`
			Offset           float64 `json:"offset"`
		} `json:"linearBuckets"`
		Exponential *struct {
			NumFiniteBuckets int     `json:"numFiniteBuckets"`
			GrowthFactor     float64 `json:"growthFactor"`
			Scale            float64 `json:"scale"`
		} `json:"exponentialBuckets"`
		Explicit *struct {
			Bounds []float64 `json:"bounds"`
		} `json:"explicitBuckets"`
	} `json:"bucketOptions"`
}

// upper: o limite superior do bucket i (em ms; +Inf no de overflow).
func (d *gcpDistribution) upper(i int) float64 {
	o := d.BucketOptions
	switch {
	case o.Explicit != nil:
		if i < len(o.Explicit.Bounds) {
			return o.Explicit.Bounds[i]
		}
	case o.Exponential != nil:
		if i <= o.Exponential.NumFiniteBuckets {
			return o.Exponential.Scale * math.Pow(o.Exponential.GrowthFactor, float64(i))
		}
	case o.Linear != nil:
		if i <= o.Linear.NumFiniteBuckets {
			return o.Linear.Offset + o.Linear.Width*float64(i)
		}
	}
	return math.Inf(1)
}

// histogram converte para o formato do Prometheus (le em segundos, contagens cumulativas). bucketCounts pode vir
// mais curto que o número de buckets (os do fim, vazios, são omitidos).
func (d *gcpDistribution) histogram() histogram {
	buckets := map[float64]float64{}
	cum := 0.0
	for i, s := range d.BucketCounts {
		n, _ := strconv.ParseFloat(s, 64)
		cum += n
		le := d.upper(i)
		if !math.IsInf(le, 1) {
			le /= 1000
		}
		buckets[le] = cum
	}
	buckets[math.Inf(1)] = cum
	return newHistogram(buckets)
}

func (g *gcpLB) timeSeries(ctx context.Context, filter string, start, end time.Time, groupBy ...string) ([]gcpSeries, error) {
	g.mu.Lock()
	project, token := g.project, g.token
	g.mu.Unlock()
	var out []gcpSeries
	pageToken := ""
	for page := 0; page < 50; page++ {
		q := url.Values{}
		q.Set("filter", filter)
		q.Set("interval.startTime", start.UTC().Format(time.RFC3339))
		q.Set("interval.endTime", end.UTC().Format(time.RFC3339))
		q.Set("aggregation.alignmentPeriod", "60s")
		q.Set("aggregation.perSeriesAligner", "ALIGN_DELTA")
		q.Set("aggregation.crossSeriesReducer", "REDUCE_SUM")
		for _, f := range groupBy {
			q.Add("aggregation.groupByFields", f)
		}
		if pageToken != "" {
			q.Set("pageToken", pageToken)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet,
			fmt.Sprintf("%s/projects/%s/timeSeries?%s", g.apiBase, url.PathEscape(project), q.Encode()), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		var body struct {
			TimeSeries    []gcpSeries `json:"timeSeries"`
			NextPageToken string      `json:"nextPageToken"`
		}
		if err := g.doJSON(req, &body); err != nil {
			return nil, err
		}
		out = append(out, body.TimeSeries...)
		if body.NextPageToken == "" {
			break
		}
		pageToken = body.NextPageToken
	}
	return out, nil
}

func (g *gcpLB) doJSON(req *http.Request, dst any) error {
	resp, err := g.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
			Desc string `json:"error_description"`
		}
		_ = json.Unmarshal(raw, &e)
		msg := e.Error.Message
		if msg == "" {
			msg = e.Desc
		}
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncate(msg, 300))
	}
	return json.Unmarshal(raw, dst)
}

// ---------------------------------------------------------------------------
// Credencial: metadata server ou JSON de service account (JWT assinado, sem biblioteca do Google)
// ---------------------------------------------------------------------------

type gcpKey struct {
	ClientEmail string `json:"client_email"`
	PrivateKey  string `json:"private_key"`
	TokenURI    string `json:"token_uri"`
	ProjectID   string `json:"project_id"`
}

func (g *gcpLB) auth(ctx context.Context) error {
	g.mu.Lock()
	valid := g.token != "" && time.Until(g.expires) > 2*time.Minute && g.project != ""
	g.mu.Unlock()
	if valid {
		return nil
	}
	var token, project string
	var ttl time.Duration
	var err error
	if g.keyFile != "" {
		token, project, ttl, err = g.keyToken(ctx)
	} else {
		token, project, ttl, err = g.metadataToken(ctx)
	}
	if err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.token, g.expires = token, time.Now().Add(ttl)
	if g.project == "" {
		g.project = project
	}
	if g.project == "" {
		return fmt.Errorf("projeto do GCP desconhecido: defina GCP_PROJECT")
	}
	return nil
}

func (g *gcpLB) metadataToken(ctx context.Context) (string, string, time.Duration, error) {
	get := func(path string) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.metaBase+path, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Metadata-Flavor", "Google")
		resp, err := g.client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err == nil && resp.StatusCode != http.StatusOK {
			err = fmt.Errorf("metadata server: HTTP %d", resp.StatusCode)
		}
		return raw, err
	}
	raw, err := get("/instance/service-accounts/default/token?scopes=" + url.QueryEscape(gcpMonScope))
	if err != nil {
		return "", "", 0, fmt.Errorf("token do metadata server (fora do GCP? use GCP_CREDENTIALS_FILE): %w", err)
	}
	var t struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &t); err != nil || t.AccessToken == "" {
		return "", "", 0, fmt.Errorf("token do metadata server inválido")
	}
	project := ""
	if g.project == "" {
		if p, err := get("/project/project-id"); err == nil {
			project = strings.TrimSpace(string(p))
		}
	}
	return t.AccessToken, project, time.Duration(t.ExpiresIn) * time.Second, nil
}

func (g *gcpLB) keyToken(ctx context.Context) (string, string, time.Duration, error) {
	raw, err := os.ReadFile(g.keyFile)
	if err != nil {
		return "", "", 0, err
	}
	var k gcpKey
	if err := json.Unmarshal(raw, &k); err != nil || k.ClientEmail == "" || k.PrivateKey == "" {
		return "", "", 0, fmt.Errorf("GCP_CREDENTIALS_FILE não é o JSON de uma service account")
	}
	if k.TokenURI == "" {
		k.TokenURI = "https://oauth2.googleapis.com/token"
	}
	assertion, err := signJWT(k, time.Now())
	if err != nil {
		return "", "", 0, err
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {assertion}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, k.TokenURI, strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var t struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := g.doJSON(req, &t); err != nil {
		return "", "", 0, fmt.Errorf("token da service account: %w", err)
	}
	return t.AccessToken, k.ProjectID, time.Duration(t.ExpiresIn) * time.Second, nil
}

func signJWT(k gcpKey, now time.Time) (string, error) {
	block, _ := pem.Decode([]byte(k.PrivateKey))
	if block == nil {
		return "", fmt.Errorf("private_key inválida")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		if parsed, err = x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
			return "", fmt.Errorf("private_key inválida: %w", err)
		}
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return "", fmt.Errorf("private_key não é RSA")
	}
	enc := base64.RawURLEncoding
	header := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims, _ := json.Marshal(map[string]any{"iss": k.ClientEmail, "scope": gcpMonScope, "aud": k.TokenURI,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
	unsigned := header + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(unsigned))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return unsigned + "." + enc.EncodeToString(sig), nil
}
