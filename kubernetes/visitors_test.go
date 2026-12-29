package main

import (
	"fmt"
	"testing"
	"time"
)

func TestDeviceAndBots(t *testing.T) {
	cases := map[string]uint8{
		"Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36":               devAndroid,
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Version/18.1 Mobile Safari/604.1": devIOS,
		"MeuApp/3.2 CFNetwork/1568.200.51 Darwin/24.1.0":                                                               devIOS,
		"okhttp/4.12.0 MeuApp": devAndroid,
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36":           devWindows,
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/18.1 Safari/605.1.15": devMacOS,
		"Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0":                            devLinux,
		"Sonos/80.1 (ZPS1)": devOther,
	}
	for ua, want := range cases {
		if isBot(ua) {
			t.Fatalf("navegador como bot: %q", ua)
		}
		if got := deviceOf(ua); got != want {
			t.Fatalf("%q: dispositivo %d, esperado %d", ua, got, want)
		}
	}
	for _, ua := range []string{"", "-", "kube-probe/1.31", "GoogleHC/1.0", "ELB-HealthChecker/2.0", "curl/8.5.0",
		"python-requests/2.32", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
		"Mozilla/5.0 (compatible; bingbot/2.0)", "Go-http-client/1.1", "okhttp/4.12.0", "Prometheus/2.53", "sqlmap/1.8"} {
		if !isBot(ua) {
			t.Fatalf("não reconhecido como bot: %q", ua)
		}
	}
}

func TestVisitors(t *testing.T) {
	cfg, _ := testConfig(t)
	v := newVisitors(10)
	api := clientKey{ctrl: ctrlNginx, ns: "prod", ingress: "api", service: "api"}
	now := time.Date(2026, 11, 27, 10, 10, 30, 0, time.UTC)
	android := "Mozilla/5.0 (Linux; Android 14) Chrome/131 Mobile"
	win := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131"
	// Mesmo IP (CGNAT), dois aparelhos: dois visitantes. Mesmo visitante várias vezes: um.
	for range 5 {
		v.observe(api, now.Add(-20*time.Second), "200.1.1.1", android)
	}
	v.observe(api, now.Add(-30*time.Second), "200.1.1.1", win)
	v.observe(api, now.Add(-3*time.Minute), "200.2.2.2", win)  // dentro dos 5 min, fora do último
	v.observe(api, now.Add(-7*time.Minute), "200.3.3.3", win)  // fora da janela: sai da memória
	v.observe(api, now.Add(-70*time.Second), "200.4.4.4", win) // minuto anterior fechado: conta no 1m
	v.observe(api, now.Add(-10*time.Second), "10.0.0.9", "kube-probe/1.31")
	rows := v.rows(cfg, now)
	if len(rows) != 1 {
		t.Fatalf("linhas: %+v", rows)
	}
	r := rows[0]
	if r.Visitors5m != 4 || r.Visitors1m != 3 || r.Bots5m != 1 || r.Android != 1 || r.Windows != 3 || r.Capped ||
		r.IngressID == nil || !r.TS.Equal(now.Truncate(time.Minute)) {
		t.Fatalf("visitantes: %+v", r)
	}
	if r.Requests1m != 1 { // só o minuto fechado anterior (10:09): o visitante de -70s
		t.Fatalf("requisições do último minuto: %d", r.Requests1m)
	}
	if v.total != 5 {
		t.Fatalf("memória: %d visitantes (o de 7 min atrás deveria ter saído)", v.total)
	}
	// Limite: os novos não entram e a linha avisa
	for i := range 20 {
		v.observe(api, now, fmt.Sprintf("201.0.0.%d", i), win)
	}
	if r := v.rows(cfg, now)[0]; !r.Capped || r.Visitors5m != 9 {
		t.Fatalf("limite: %+v", r)
	}
	// Ninguém por mais de 5 minutos: o ingress sai da memória
	if rows := v.rows(cfg, now.Add(10*time.Minute)); len(rows) != 0 || v.total != 0 || len(v.scopes) != 0 {
		t.Fatalf("depois da janela: %+v total=%d", rows, v.total)
	}
}
