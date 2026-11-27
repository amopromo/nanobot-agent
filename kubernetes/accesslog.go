package main

import (
	"encoding/json"
	"math"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// clientStats soma as requisições por IP e minuto a partir do access log dos pods dos ingress controllers (nginx e
// traefik), para detectar DDoS, força bruta e varreduras. Só os agregados vão para o storage (ingress_clients); as
// linhas em si seguem as regras dos logs (LOG_NAMESPACES/LOG_EXCLUDE_NAMESPACES).
//
// O IP é o $remote_addr do nginx / ClientHost do traefik: atrás de um load balancer que não preserva o IP de origem
// (externalTrafficPolicy: Cluster sem PROXY protocol nem use-forwarded-headers), é o IP do load balancer ou do nó.
//
// Num ataque com muitos IPs, a memória fica limitada: além de INGRESS_CLIENT_MAX_IPS IPs no minuto, os novos entram
// somados em "other"; na gravação, só os INGRESS_CLIENT_TOP_IPS IPs com mais requisições do minuto (o resto, "other").
type clientStats struct {
	cfg      *Config
	resolver func() *serviceResolver
	geo      *geoDB // nil: sem GeoIP
	visitors *visitors
	paths    *pathStats

	mu      sync.Mutex
	minutes map[time.Time]*clientMinute
}

type clientKey struct {
	ctrl, ns, ingress, service, ip string
}

type clientAcc struct {
	requests, s4xx, s5xx, bytes int64
	latSum, latMax              float64
	latN                        int64
	paths                       map[string]int
	ua                          string
}

type clientMinute struct {
	ips  map[string]bool // IPs diferentes por controller+ip (limite de memória)
	accs map[clientKey]*clientAcc
}

const (
	clientOther       = "other"
	clientMaxPaths    = 50
	clientMaxPathLen  = 200
	clientMaxUALen    = 300
	clientLateMinutes = 2 // linhas chegam com atraso (stream reconectando): o minuto só fecha depois disso
)

func newClientStats(cfg *Config, resolver func() *serviceResolver) *clientStats {
	return &clientStats{cfg: cfg, resolver: resolver, minutes: map[time.Time]*clientMinute{}, visitors: newVisitors(cfg.VisitorsMax),
		paths: newPathStats(cfg)}
}

type accessEntry struct {
	ip, method, path, ua, upstream, router string
	status                                 int
	bytes                                  int64
	latencyMS                              *float64
}

// observe registra uma linha do access log (as que não são de acesso são ignoradas).
func (cs *clientStats) observe(ctrl string, ts time.Time, msg string) {
	e, ok := parseAccessLog(ctrl, msg)
	if !ok {
		return
	}
	r := cs.resolver()
	var ns, svc, ing string
	switch {
	case e.upstream != "":
		if n, s, found := r.upstream(e.upstream); found {
			ns, svc = n, s
			ing = r.ingressFor(ctrl, n, s)
		}
	case e.router != "":
		// traefik (format common): o router de um Ingress é "<ns>-<ingress>-<host>-<path>@kubernetes"
		if k, found := r.router(e.router); found {
			ns, ing = k.ns, k.name
			svc = r.single[k]
		}
	}
	if ns != "" && cs.cfg.ExcludeNS[ns] {
		return
	}
	cs.visitors.observe(clientKey{ctrl: ctrl, ns: ns, ingress: ing, service: svc}, ts, e.ip, e.ua)
	cs.paths.observe(pathKey{ctrl: ctrl, ns: ns, ingress: ing, service: svc, path: e.path}, ts, e)
	minute := ts.UTC().Truncate(time.Minute)
	cs.mu.Lock()
	defer cs.mu.Unlock()
	m := cs.minutes[minute]
	if m == nil {
		m = &clientMinute{ips: map[string]bool{}, accs: map[clientKey]*clientAcc{}}
		cs.minutes[minute] = m
	}
	ip := e.ip
	if !m.ips[ctrl+"|"+ip] {
		if len(m.ips) >= cs.cfg.ClientMaxIPs {
			ip = clientOther
		} else {
			m.ips[ctrl+"|"+ip] = true
		}
	}
	k := clientKey{ctrl: ctrl, ns: ns, ingress: ing, service: svc, ip: ip}
	a := m.accs[k]
	if a == nil {
		a = &clientAcc{paths: map[string]int{}}
		m.accs[k] = a
	}
	a.requests++
	switch e.status / 100 {
	case 4:
		a.s4xx++
	case 5:
		a.s5xx++
	}
	a.bytes += e.bytes
	if e.latencyMS != nil {
		a.latSum += *e.latencyMS
		a.latN++
		a.latMax = math.Max(a.latMax, *e.latencyMS)
	}
	if p := e.path; p != "" {
		if _, seen := a.paths[p]; seen || len(a.paths) < clientMaxPaths {
			a.paths[p]++
		}
	}
	if e.ua != "" {
		a.ua = e.ua
	}
}

// flush devolve as linhas dos minutos já fechados (até now - clientLateMinutes) e os tira da memória.
func (cs *clientStats) flush(now time.Time) []IngressClientRow {
	limit := now.UTC().Truncate(time.Minute).Add(-clientLateMinutes * time.Minute)
	cs.mu.Lock()
	var closed []time.Time
	for t := range cs.minutes {
		if !t.After(limit) {
			closed = append(closed, t)
		}
	}
	taken := make(map[time.Time]*clientMinute, len(closed))
	for _, t := range closed {
		taken[t] = cs.minutes[t]
		delete(cs.minutes, t)
	}
	cs.mu.Unlock()

	cl := cs.cfg.ClusterName
	// O mesmo IP aparece em vários minutos e services: uma consulta por IP no flush
	geoCache := map[string]geoInfo{}
	geoOf := func(ip string) geoInfo {
		g, ok := geoCache[ip]
		if !ok {
			if internalIP(ip) {
				g = geoInfo{country: internalCountry, org: internalOrg}
			} else {
				g = cs.geo.lookup(ip)
			}
			geoCache[ip] = g
		}
		return g
	}
	var rows []IngressClientRow
	for minute, m := range taken {
		// Por controller: os IPs com mais requisições; o resto somado em "other"
		byCtrl := map[string][]clientKey{}
		for k := range m.accs {
			byCtrl[k.ctrl] = append(byCtrl[k.ctrl], k)
		}
		for _, keys := range byCtrl {
			perIP := map[string]int64{}
			for _, k := range keys {
				perIP[k.ip] += m.accs[k].requests
			}
			ips := make([]string, 0, len(perIP))
			for ip := range perIP {
				ips = append(ips, ip)
			}
			sort.Slice(ips, func(i, j int) bool {
				return perIP[ips[i]] > perIP[ips[j]] || (perIP[ips[i]] == perIP[ips[j]] && ips[i] < ips[j])
			})
			top := map[string]bool{}
			for _, ip := range ips {
				if len(top) >= cs.cfg.ClientTopIPs {
					break
				}
				if ip != clientOther {
					top[ip] = true
				}
			}
			merged := map[clientKey]*clientAcc{}
			for _, k := range keys {
				a := m.accs[k]
				if !top[k.ip] {
					k.ip = clientOther
				}
				dst := merged[k]
				if dst == nil {
					merged[k] = a
					continue
				}
				dst.requests += a.requests
				dst.s4xx += a.s4xx
				dst.s5xx += a.s5xx
				dst.bytes += a.bytes
				dst.latSum += a.latSum
				dst.latN += a.latN
				dst.latMax = math.Max(dst.latMax, a.latMax)
				for p, n := range a.paths {
					if _, seen := dst.paths[p]; seen || len(dst.paths) < clientMaxPaths {
						dst.paths[p] += n
					}
				}
			}
			for k, a := range merged {
				row := IngressClientRow{TS: minute, Controller: k.ctrl, Ingress: strPtr(k.ingress), Service: strPtr(k.service),
					IP: k.ip, Requests: a.requests, Status4xx: a.s4xx, Status5xx: a.s5xx, BytesSent: a.bytes,
					Paths: int64(len(a.paths)), UserAgent: strPtr(truncate(a.ua, clientMaxUALen))}
				if k.ns != "" {
					row.NamespaceID = ptr(namespaceID(cl, k.ns))
				}
				if a.latN > 0 {
					row.LatencyAvgMS, row.LatencyMaxMS = ptr(a.latSum/float64(a.latN)), ptr(a.latMax)
				}
				if k.ip != clientOther {
					geo := geoOf(k.ip)
					row.Country, row.Region, row.City, row.ASOrg = strPtr(geo.country), strPtr(geo.region), strPtr(geo.city), strPtr(geo.org)
					if geo.asn > 0 {
						row.ASN = ptr(geo.asn)
					}
				}
				best, bestN := "", 0
				for p, n := range a.paths {
					if n > bestN || (n == bestN && p < best) {
						best, bestN = p, n
					}
				}
				row.TopPath = strPtr(best)
				rows = append(rows, row)
			}
		}
	}
	return rows
}

// ---------------------------------------------------------------------------
// Formatos do access log
// ---------------------------------------------------------------------------

// Começo comum do nginx e do traefik (CLF): IP - usuário [hora] "MÉTODO path protocolo" status bytes "referer" "ua".
// O traefik com forwardedHeaders confiáveis escreve no lugar do IP a lista do X-Forwarded-For ("cliente, proxy1, ...").
const clfPrefix = `^(.+?) - \S* \[[^\]]*\] "([A-Z]+) (\S+)[^"]*" (\d{3}) (\d+|-) "[^"]*" "((?:[^"\\]|\\.)*)"`

// ingress-nginx (log-format-upstream padrão): ... $request_length $request_time [$proxy_upstream_name] ...
var nginxLogRe = regexp.MustCompile(clfPrefix + ` \d+ ([\d.]+) \[([^\]]*)\]`)

// traefik (accessLog com format common): ... <RequestCount> "<RouterName>" "<ServiceURL>" <Duration>ms
var traefikLogRe = regexp.MustCompile(clfPrefix + ` \d+ "([^"]*)" "[^"]*" (\d+)ms`)

func parseAccessLog(ctrl, msg string) (accessEntry, bool) {
	msg = strings.TrimSpace(msg)
	if ctrl == ctrlTraefik && strings.HasPrefix(msg, "{") {
		return parseTraefikJSON(msg)
	}
	var e accessEntry
	switch ctrl {
	case ctrlNginx:
		m := nginxLogRe.FindStringSubmatch(msg)
		if m == nil {
			return e, false
		}
		e = clfEntry(m)
		if v, err := strconv.ParseFloat(m[7], 64); err == nil {
			e.latencyMS = ptr(v * 1000)
		}
		// O upstream "-" ou vazio é do próprio nginx (404 do default backend, redirect, 444 de bloqueio)
		if up := m[8]; up != "" && up != "-" {
			e.upstream = up
		}
	case ctrlTraefik:
		m := traefikLogRe.FindStringSubmatch(msg)
		if m == nil {
			return e, false
		}
		e = clfEntry(m)
		e.router = m[7]
		if v, err := strconv.ParseFloat(m[8], 64); err == nil {
			e.latencyMS = ptr(v)
		}
	default:
		return e, false
	}
	return e, validIP(e.ip)
}

func clfEntry(m []string) accessEntry {
	e := accessEntry{ip: clientIP(m[1]), method: m[2], path: normalizePath(m[3]), ua: strings.ReplaceAll(m[6], `\"`, `"`)}
	e.status, _ = strconv.Atoi(m[4])
	e.bytes, _ = strconv.ParseInt(m[5], 10, 64)
	return e
}

// parseTraefikJSON: accessLog com format json (os campos padrão do traefik).
func parseTraefikJSON(msg string) (accessEntry, bool) {
	var j struct {
		ClientHost            string  `json:"ClientHost"`
		RequestMethod         string  `json:"RequestMethod"`
		RequestPath           string  `json:"RequestPath"`
		DownstreamStatus      int     `json:"DownstreamStatus"`
		DownstreamContentSize int64   `json:"DownstreamContentSize"`
		Duration              float64 `json:"Duration"` // nanossegundos
		RouterName            string  `json:"RouterName"`
		ServiceName           string  `json:"ServiceName"`
		UserAgent             string  `json:"request_User-Agent"`
	}
	if err := json.Unmarshal([]byte(msg), &j); err != nil || j.ClientHost == "" || j.DownstreamStatus == 0 {
		return accessEntry{}, false
	}
	e := accessEntry{ip: clientIP(j.ClientHost), method: j.RequestMethod, path: normalizePath(j.RequestPath), ua: j.UserAgent,
		status: j.DownstreamStatus, bytes: j.DownstreamContentSize, router: j.RouterName, upstream: j.ServiceName}
	if j.Duration > 0 {
		e.latencyMS = ptr(j.Duration / 1e6)
	}
	return e, validIP(e.ip)
}

// normalizePath tira a query string (tokens, ids de sessão) e limita o tamanho.
func normalizePath(p string) string {
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	return truncate(p, clientMaxPathLen)
}

func validIP(s string) bool { return net.ParseIP(s) != nil }

// clientIP: o IP do cliente num campo que pode ser a lista do X-Forwarded-For (o primeiro é quem fez a requisição;
// os seguintes, os proxies) e pode ter a porta.
func clientIP(field string) string {
	for _, part := range strings.Split(field, ",") {
		part = strings.TrimSpace(part)
		if host, _, err := net.SplitHostPort(part); err == nil {
			part = host
		}
		if validIP(part) {
			return part
		}
	}
	return strings.TrimSpace(field)
}
