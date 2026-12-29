package main

import (
	"hash/fnv"
	"regexp"
	"strings"
	"sync"
	"time"
)

// visitors conta os visitantes de cada ingress no último minuto e nos últimos 5 (como o "tempo real" do Google
// Analytics), a partir do access log dos controllers. Visitante = IP + user agent distinto: só o IP subestimaria
// (operadoras de celular põem milhares de pessoas atrás de um IP). Bots, ferramentas (curl, python-requests) e health
// checks ficam de fora da conta de visitantes e vão somados em bots_5m. O dispositivo sai do user agent.
//
// Em memória fica um hash de 64 bits por visitante com o minuto em que foi visto por último; acima de
// INGRESS_VISITORS_MAX visitantes (somando todos os ingresses), os novos não entram e a linha sai com capped = true.
type visitors struct {
	max int

	mu      sync.Mutex
	scopes  map[clientKey]*visitorScope // ip vazio: o escopo é o ingress/service
	total   int
	dropped bool
}

type visitorScope struct {
	seen     map[uint64]visitorSeen
	bots     map[uint64]time.Time
	requests map[time.Time]int64 // requisições por minuto (só os últimos)
}

type visitorSeen struct {
	minute time.Time
	device uint8
}

const visitorWindow = 5 * time.Minute

// Dispositivos (colunas de ingress_visitors)
const (
	devOther uint8 = iota
	devAndroid
	devIOS
	devWindows
	devMacOS
	devLinux
	devCount
)

func newVisitors(max int) *visitors {
	if max <= 0 {
		max = 200000
	}
	return &visitors{max: max, scopes: map[clientKey]*visitorScope{}}
}

func (v *visitors) observe(scope clientKey, ts time.Time, ip, ua string) {
	minute := ts.UTC().Truncate(time.Minute)
	bot := isBot(ua)
	h := fnv.New64a()
	h.Write([]byte(ip))
	h.Write([]byte{0})
	h.Write([]byte(ua))
	key := h.Sum64()
	v.mu.Lock()
	defer v.mu.Unlock()
	s := v.scopes[scope]
	if s == nil {
		s = &visitorScope{seen: map[uint64]visitorSeen{}, bots: map[uint64]time.Time{}, requests: map[time.Time]int64{}}
		v.scopes[scope] = s
	}
	s.requests[minute]++
	if bot {
		if _, ok := s.bots[key]; !ok && v.total >= v.max {
			v.dropped = true
			return
		}
		if _, ok := s.bots[key]; !ok {
			v.total++
		}
		if minute.After(s.bots[key]) {
			s.bots[key] = minute
		}
		return
	}
	cur, ok := s.seen[key]
	if !ok {
		if v.total >= v.max {
			v.dropped = true
			return
		}
		v.total++
		cur.device = deviceOf(ua)
	}
	if minute.After(cur.minute) {
		cur.minute = minute
	}
	s.seen[key] = cur
}

// rows: os visitantes de cada ingress até o minuto now (o minuto em curso conta: o número é "agora"), e tira da memória
// quem não aparece há mais de 5 minutos. Escopos sem ninguém na janela saem.
func (v *visitors) rows(cfg *Config, now time.Time) []IngressVisitorRow {
	cl := cfg.ClusterName
	cur := now.UTC().Truncate(time.Minute)
	from := cur.Add(-visitorWindow + time.Minute) // 5 minutos contando o atual
	v.mu.Lock()
	defer v.mu.Unlock()
	capped := v.dropped
	v.dropped = false
	var out []IngressVisitorRow
	for k, s := range v.scopes {
		row := IngressVisitorRow{TS: cur, Controller: k.ctrl, Ingress: strPtr(k.ingress), Service: strPtr(k.service), Capped: capped}
		if k.ns != "" {
			row.NamespaceID = ptr(namespaceID(cl, k.ns))
			if k.ingress != "" {
				row.IngressID = ptr(ingressID(cl, k.ns, k.ingress))
			}
		}
		var dev [devCount]int64
		for key, seen := range s.seen {
			if seen.minute.Before(from) {
				delete(s.seen, key)
				v.total--
				continue
			}
			row.Visitors5m++
			dev[seen.device]++
			if !seen.minute.Before(cur.Add(-time.Minute)) {
				row.Visitors1m++
			}
		}
		for key, last := range s.bots {
			if last.Before(from) {
				delete(s.bots, key)
				v.total--
				continue
			}
			row.Bots5m++
		}
		for m, n := range s.requests {
			switch {
			case m.Before(from):
				delete(s.requests, m)
			case !m.Before(cur.Add(-time.Minute)) && m.Before(cur):
				row.Requests1m += n // o último minuto fechado (o atual ainda está chegando)
			}
		}
		if len(s.seen) == 0 && len(s.bots) == 0 && len(s.requests) == 0 {
			delete(v.scopes, k)
			continue
		}
		row.Android, row.IOS, row.Windows, row.MacOS, row.Linux, row.OtherDevice =
			dev[devAndroid], dev[devIOS], dev[devWindows], dev[devMacOS], dev[devLinux], dev[devOther]
		out = append(out, row)
	}
	return out
}

// Bots, ferramentas e health checks (não são visitantes)
var botRe = regexp.MustCompile(`(?i)bot\b|bot/|crawl|spider|slurp|scrap|headless|lighthouse|pingdom|uptime|monitor|` +
	`kube-probe|googlehc|elb-healthchecker|health.?check|prometheus|blackbox|zabbix|nagios|datadog|newrelic|` +
	`^curl/|^wget/|python-requests|python-urllib|aiohttp|httpx|go-http-client|java/|apache-httpclient|okhttp/[0-9.]+$|` +
	`postmanruntime|insomnia|axios/|node-fetch|undici|libwww|masscan|zgrab|nmap|nikto|sqlmap|nuclei|httpie`)

var iosRe = regexp.MustCompile(`iphone|ipad|ipod|\bios\b|cfnetwork`)

func isBot(ua string) bool {
	ua = strings.TrimSpace(ua)
	return ua == "" || ua == "-" || botRe.MatchString(ua)
}

// deviceOf: o sistema do user agent. A ordem importa: Android antes de Linux, iOS antes de macOS (o iPad em modo
// desktop diz Macintosh, e fica como macOS). Apps nativos: okhttp (Android), CFNetwork/Darwin (iOS).
func deviceOf(ua string) uint8 {
	u := strings.ToLower(ua)
	switch {
	case strings.Contains(u, "android") || strings.HasPrefix(u, "okhttp") || strings.Contains(u, "dalvik"):
		return devAndroid
	case iosRe.MatchString(u):
		return devIOS
	case strings.Contains(u, "windows"):
		return devWindows
	case strings.Contains(u, "macintosh") || strings.Contains(u, "mac os x"):
		return devMacOS
	case strings.Contains(u, "linux") || strings.Contains(u, "x11") || strings.Contains(u, "cros"):
		return devLinux
	}
	return devOther
}
