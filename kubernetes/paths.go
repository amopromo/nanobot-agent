package main

import (
	"math"
	"sort"
	"sync"
	"time"
)

// pathStats soma, por minuto, as requisições de cada ingress por path (sem a query string) a partir do mesmo access
// log de clientStats: quantas, status, bytes, latência e quantos IPs diferentes. Vira a tabela ingress_paths.
//
// Paths têm cardinalidade alta (ids e buscas na URL). A memória fica limitada: além de INGRESS_PATH_MAX paths no
// minuto, os novos entram somados em "other"; na gravação, só os INGRESS_PATH_TOP paths com mais requisições de cada
// ingress no minuto (o resto, "other").
type pathStats struct {
	cfg *Config

	mu      sync.Mutex
	minutes map[time.Time]*pathMinute
}

type pathKey struct {
	ctrl, ns, ingress, service, path string
}

type pathAcc struct {
	requests, s4xx, s5xx, bytes, slow int64
	latSum, latMax                    float64
	latN                              int64
	ips                               map[string]struct{}
}

type pathMinute struct {
	n    int // paths diferentes no minuto (limite de memória)
	accs map[pathKey]*pathAcc
}

const pathMaxIPs = 100 // IPs diferentes contados por path e minuto (clients: "100" quer dizer 100 ou mais)

func newPathStats(cfg *Config) *pathStats {
	if cfg.PathTop <= 0 {
		cfg.PathTop = 200
	}
	if cfg.PathMax <= 0 {
		cfg.PathMax = 5000
	}
	return &pathStats{cfg: cfg, minutes: map[time.Time]*pathMinute{}}
}

func (ps *pathStats) observe(k pathKey, ts time.Time, e accessEntry) {
	if k.path == "" {
		k.path = "/"
	}
	minute := ts.UTC().Truncate(time.Minute)
	ps.mu.Lock()
	defer ps.mu.Unlock()
	m := ps.minutes[minute]
	if m == nil {
		m = &pathMinute{accs: map[pathKey]*pathAcc{}}
		ps.minutes[minute] = m
	}
	a := m.accs[k]
	if a == nil {
		if m.n >= ps.cfg.PathMax {
			k.path = clientOther
			a = m.accs[k]
		}
		if a == nil {
			a = &pathAcc{ips: map[string]struct{}{}}
			m.accs[k] = a
			m.n++
		}
	}
	a.add(e, ps.cfg.SlowSeconds*1000)
}

func (a *pathAcc) add(e accessEntry, slowMS float64) {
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
		if *e.latencyMS >= slowMS {
			a.slow++
		}
	}
	if len(a.ips) < pathMaxIPs {
		a.ips[e.ip] = struct{}{}
	}
}

func (a *pathAcc) merge(b *pathAcc) {
	a.requests += b.requests
	a.s4xx += b.s4xx
	a.s5xx += b.s5xx
	a.bytes += b.bytes
	a.slow += b.slow
	a.latSum += b.latSum
	a.latN += b.latN
	a.latMax = math.Max(a.latMax, b.latMax)
	for ip := range b.ips {
		if len(a.ips) >= pathMaxIPs {
			break
		}
		a.ips[ip] = struct{}{}
	}
}

// flush devolve as linhas dos minutos já fechados (até now - clientLateMinutes) e os tira da memória.
func (ps *pathStats) flush(now time.Time) []IngressPathRow {
	limit := now.UTC().Truncate(time.Minute).Add(-clientLateMinutes * time.Minute)
	ps.mu.Lock()
	taken := map[time.Time]*pathMinute{}
	for t, m := range ps.minutes {
		if !t.After(limit) {
			taken[t] = m
			delete(ps.minutes, t)
		}
	}
	ps.mu.Unlock()

	cl := ps.cfg.ClusterName
	var rows []IngressPathRow
	for minute, m := range taken {
		// Por ingress (controller + ns + ingress + service): os paths com mais requisições; o resto em "other"
		type group struct{ ctrl, ns, ingress, service string }
		byGroup := map[group][]pathKey{}
		for k := range m.accs {
			g := group{k.ctrl, k.ns, k.ingress, k.service}
			byGroup[g] = append(byGroup[g], k)
		}
		for _, keys := range byGroup {
			sort.Slice(keys, func(i, j int) bool {
				ri, rj := m.accs[keys[i]].requests, m.accs[keys[j]].requests
				return ri > rj || (ri == rj && keys[i].path < keys[j].path)
			})
			merged := map[pathKey]*pathAcc{}
			kept := 0
			for _, k := range keys {
				a := m.accs[k]
				if k.path != clientOther && kept < ps.cfg.PathTop {
					kept++
				} else {
					k.path = clientOther
				}
				if dst := merged[k]; dst != nil {
					dst.merge(a)
				} else {
					merged[k] = a
				}
			}
			for k, a := range merged {
				row := IngressPathRow{TS: minute, Controller: k.ctrl, Ingress: strPtr(k.ingress), Service: strPtr(k.service),
					Path: k.path, Requests: a.requests, Status4xx: a.s4xx, Status5xx: a.s5xx, BytesSent: a.bytes,
					Slow: a.slow, Clients: int64(len(a.ips))}
				if k.ns != "" {
					row.NamespaceID = ptr(namespaceID(cl, k.ns))
				}
				if a.latN > 0 {
					row.LatencySumMS, row.LatencyCount, row.LatencyMaxMS = ptr(a.latSum), a.latN, ptr(a.latMax)
				}
				rows = append(rows, row)
			}
		}
	}
	return rows
}
