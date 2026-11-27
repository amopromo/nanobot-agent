package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func gatewayConfig(t *testing.T) (*Config, *Credentials) {
	cfg, creds := testConfig(t)
	cfg.Gateways, cfg.IngressMetrics, cfg.ClientStats = true, true, true
	cfg.NginxSelector = "app.kubernetes.io/name=ingress-nginx,app.kubernetes.io/component=controller"
	cfg.TraefikSelector = "app.kubernetes.io/name=traefik"
	cfg.NginxPort, cfg.TraefikPort = 10254, 9100
	cfg.SlowSeconds, cfg.ClientTopIPs, cfg.ClientMaxIPs, cfg.VisitorsMax = 1, 500, 20000, 200000
	cfg.PathTop, cfg.PathMax = 200, 5000
	cfg.SampleInterval, cfg.GatewayInterval = time.Minute, 5*time.Minute
	cfg.ExcludeNS = map[string]bool{}
	return cfg, creds
}

func ctrlPod(ns, name, ip string, lbl map[string]string, created time.Time) *corev1.Pod {
	p := mkPod(ns, name, "node-a", corev1.PodRunning, nil, res("100m", "128Mi", "", ""), created)
	p.Labels = lbl
	p.Status.PodIP = ip
	return p
}

func gatewayObjects(created time.Time) []runtime.Object {
	ready := true
	pathType := networkingv1.PathTypePrefix
	nginxClass, traefikClass := "nginx", "traefik"
	backend := func(svc string, port int32) networkingv1.IngressBackend {
		return networkingv1.IngressBackend{Service: &networkingv1.IngressServiceBackend{Name: svc,
			Port: networkingv1.ServiceBackendPort{Number: port}}}
	}
	return []runtime.Object{
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api"},
			Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeClusterIP, ClusterIP: "10.0.0.10",
				Ports: []corev1.ServicePort{{Name: "http", Port: 80, TargetPort: intstr.FromInt(8080), Protocol: corev1.ProtocolTCP}}}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api-admin"},
			Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer, ClusterIP: "10.0.0.11",
				Ports: []corev1.ServicePort{{Port: 443, NodePort: 30443}}},
			Status: corev1.ServiceStatus{LoadBalancer: corev1.LoadBalancerStatus{Ingress: []corev1.LoadBalancerIngress{{IP: "34.1.2.3"}}}}},
		&discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api-abc",
			Labels: map[string]string{discoveryv1.LabelServiceName: "api"}}, AddressType: discoveryv1.AddressTypeIPv4,
			Endpoints: []discoveryv1.Endpoint{
				{Addresses: []string{"10.1.0.1"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready},
					TargetRef: &corev1.ObjectReference{Kind: "Pod", Name: "api-7d9f-x1"}},
				{Addresses: []string{"10.1.0.2"}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Name: "api-7d9f-x2"}},
			}},
		&networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api"},
			Spec: networkingv1.IngressSpec{IngressClassName: &nginxClass,
				TLS: []networkingv1.IngressTLS{{Hosts: []string{"api.example.com"}, SecretName: "tls"}},
				Rules: []networkingv1.IngressRule{{Host: "api.example.com", IngressRuleValue: networkingv1.IngressRuleValue{
					HTTP: &networkingv1.HTTPIngressRuleValue{Paths: []networkingv1.HTTPIngressPath{
						{Path: "/", PathType: &pathType, Backend: backend("api", 80)}}}}}}},
			Status: networkingv1.IngressStatus{LoadBalancer: networkingv1.IngressLoadBalancerStatus{
				Ingress: []networkingv1.IngressLoadBalancerIngress{{IP: "34.9.9.9"}}}}},
		&networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "admin"},
			Spec: networkingv1.IngressSpec{IngressClassName: &traefikClass,
				Rules: []networkingv1.IngressRule{{Host: "admin.example.com", IngressRuleValue: networkingv1.IngressRuleValue{
					HTTP: &networkingv1.HTTPIngressRuleValue{Paths: []networkingv1.HTTPIngressPath{
						{Path: "/", PathType: &pathType, Backend: backend("api-admin", 443)}}}}}}}},
		&networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "site",
			Annotations: map[string]string{gceURLMapAnnotation: "k8s2-um-site", "irrelevant": "x"}},
			Spec: networkingv1.IngressSpec{DefaultBackend: &networkingv1.IngressBackend{Service: &networkingv1.IngressServiceBackend{
				Name: "api", Port: networkingv1.ServiceBackendPort{Name: "http"}}}}},
		ctrlPod("ingress-nginx", "ingress-nginx-controller-abc", "10.2.0.5",
			map[string]string{"app.kubernetes.io/name": "ingress-nginx", "app.kubernetes.io/component": "controller", "extra": "dropped"}, created),
		ctrlPod("kube-system", "traefik-xyz", "10.2.0.6", map[string]string{"app.kubernetes.io/name": "traefik"}, created),
	}
}

func TestGatewayInventory(t *testing.T) {
	cfg, creds := gatewayConfig(t)
	created := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	col, _, _ := newTestCollector(t, cfg, creds, created, gatewayObjects(created)...)
	if col.gw == nil {
		t.Fatal("gateways não ligados")
	}
	svcs, ings := col.gatewayRows(created)
	byName := map[string]ServiceRow{}
	for _, s := range svcs {
		byName[s.Name] = s
	}
	api := byName["api"]
	if api.EndpointsReady != 2 || api.EndpointsTotal != 2 || api.Ports != "http:80->8080/TCP" || api.ClusterIP == nil {
		t.Fatalf("service api: %+v", api)
	}
	if api.WorkloadID == nil || *api.WorkloadID != workloadID(cfg.ClusterName, "prod", "Deployment", "api") {
		t.Fatalf("service api sem o Deployment api: %+v", api.WorkloadID)
	}
	adm := byName["api-admin"]
	if adm.Type != "LoadBalancer" || adm.External == nil || *adm.External != "34.1.2.3" || adm.Ports != "443 (node 30443)/TCP" {
		t.Fatalf("service api-admin: %+v", adm)
	}
	ingBy := map[string]IngressRow{}
	for _, i := range ings {
		ingBy[i.Name] = i
	}
	if i := ingBy["api"]; i.Controller != ctrlNginx || !i.TLS || i.Hosts != "api.example.com" || i.Address == nil ||
		!strings.Contains(i.Rules, `"service":"api","port":"80"`) {
		t.Fatalf("ingress api: %+v", i)
	}
	if i := ingBy["site"]; i.Controller != ctrlGCE || i.GCEURLMap == nil || i.DefaultBackend == nil || *i.DefaultBackend != "api:http" {
		t.Fatalf("ingress site: %+v", i)
	}
	if ingBy["admin"].Controller != ctrlTraefik {
		t.Fatalf("ingress admin: %+v", ingBy["admin"])
	}

	// Pods dos controllers: identificados mesmo no kube-system, com o IP e só os labels do seletor no cache
	nginx, _ := col.pods.Pods("ingress-nginx").Get("ingress-nginx-controller-abc")
	if kind, port := col.ingressController(nginx); kind != ctrlNginx || port != 10254 || nginx.Status.PodIP != "10.2.0.5" {
		t.Fatalf("controller nginx: %s %d %q", kind, port, nginx.Status.PodIP)
	}
	if _, ok := nginx.Labels["extra"]; ok {
		t.Fatal("label fora dos seletores ficou no cache")
	}
	traefik, _ := col.pods.Pods("kube-system").Get("traefik-xyz")
	if kind, port := col.ingressController(traefik); kind != ctrlTraefik || port != 9100 {
		t.Fatalf("controller traefik: %s %d", kind, port)
	}

	r := col.newServiceResolver()
	if ns, svc, ok := r.upstream("prod-api-admin-443"); !ok || ns != "prod" || svc != "api-admin" {
		t.Fatalf("upstream api-admin: %s %s %v", ns, svc, ok)
	}
	if ns, svc, ok := r.upstream("prod-api-http@kubernetes"); !ok || ns != "prod" || svc != "api" {
		t.Fatalf("upstream api: %s %s %v", ns, svc, ok)
	}
	if got := r.ingressFor(ctrlTraefik, "prod", "api-admin"); got != "admin" {
		t.Fatalf("ingress de api-admin: %q", got)
	}
	if k, ok := r.router("prod-admin-admin-example-com-@kubernetes"); !ok || k.name != "admin" || r.single[k] != "api-admin" {
		t.Fatalf("router traefik: %+v %v", k, ok)
	}
	// Ingress com router.entrypoints: o traefik põe o entrypoint na frente do nome
	for _, name := range []string{"websecure-prod-admin-admin-example-com@kubernetes", "web-prod-admin-admin-example-com@kubernetes"} {
		if k, ok := r.router(name); !ok || k.name != "admin" || k.ns != "prod" {
			t.Fatalf("router com entrypoint %s: %+v %v", name, k, ok)
		}
	}
	if _, ok := r.router("websecure-outro-namespace-x@kubernetes"); ok {
		t.Fatal("router de ingress inexistente resolvido")
	}
}

const nginxMetrics = `# HELP nginx_ingress_controller_requests The total number of client requests
# TYPE nginx_ingress_controller_requests counter
nginx_ingress_controller_requests{controller_pod="c",host="api.example.com",ingress="api",method="GET",namespace="prod",path="/",service="api",status="200"} %d
nginx_ingress_controller_requests{controller_pod="c",host="api.example.com",ingress="api",method="POST",namespace="prod",path="/login",service="api",status="200"} %d
nginx_ingress_controller_requests{controller_pod="c",host="api.example.com",ingress="api",method="GET",namespace="prod",path="/",service="api",status="502"} %d
nginx_ingress_controller_request_duration_seconds_bucket{host="api.example.com",ingress="api",namespace="prod",service="api",status="200",le="0.1"} %d
nginx_ingress_controller_request_duration_seconds_bucket{host="api.example.com",ingress="api",namespace="prod",service="api",status="200",le="1"} %d
nginx_ingress_controller_request_duration_seconds_bucket{host="api.example.com",ingress="api",namespace="prod",service="api",status="200",le="+Inf"} %d
nginx_ingress_controller_request_duration_seconds_sum{host="api.example.com",ingress="api",namespace="prod",service="api",status="200"} %g
nginx_ingress_controller_response_size_sum{host="api.example.com",ingress="api",namespace="prod",service="api",status="200"} %d
nginx_ingress_controller_nginx_process_connections{state="active"} 12
`

const traefikMetrics = `traefik_service_requests_total{code="200",method="GET",protocol="http",service="prod-api-admin-443@kubernetes"} %d
traefik_service_requests_total{code="404",method="GET",protocol="http",service="api@internal"} 7
traefik_service_request_duration_seconds_bucket{code="200",method="GET",protocol="http",service="prod-api-admin-443@kubernetes",le="0.3"} %d
traefik_service_request_duration_seconds_bucket{code="200",method="GET",protocol="http",service="prod-api-admin-443@kubernetes",le="1.2"} %d
traefik_service_request_duration_seconds_bucket{code="200",method="GET",protocol="http",service="prod-api-admin-443@kubernetes",le="+Inf"} %d
`

func TestIngressMetrics(t *testing.T) {
	cfg, creds := gatewayConfig(t)
	created := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	col, _, _ := newTestCollector(t, cfg, creds, created, gatewayObjects(created)...)
	m := newIngressMetrics(col)
	step := 0
	m.fetch = func(_ context.Context, url string) (io.ReadCloser, error) {
		var body string
		switch url {
		case "http://10.2.0.5:10254/metrics":
			// 2ª coleta: +600 GET 200, +300 POST 200, +100 502; latência: 500 <=0.1s, 380 <=1s, 20 >1s
			n := []int{1000, 500, 10, 1200, 1450, 1500, 0, 0}
			if step == 1 {
				n = []int{1600, 800, 110, 1700, 2330, 2400}
			}
			sum, size := 90.0, 1_000_000
			if step == 1 {
				sum, size = 90+180, 1_000_000+450_000
			}
			body = fmt.Sprintf(nginxMetrics, n[0], n[1], n[2], n[3], n[4], n[5], sum, size)
		case "http://10.2.0.6:9100/metrics":
			n := []int{100, 80, 95, 100}
			if step == 1 {
				n = []int{150, 120, 140, 150}
			}
			body = fmt.Sprintf(traefikMetrics, n[0], n[1], n[2], n[3])
		default:
			return nil, fmt.Errorf("url inesperada %s", url)
		}
		return io.NopCloser(strings.NewReader(body)), nil
	}
	r := col.newServiceResolver()
	if rows := m.scrape(context.Background(), created, r); len(rows) != 0 {
		t.Fatalf("primeira leitura gravou linhas: %+v", rows)
	}
	step = 1
	rows := m.scrape(context.Background(), created.Add(time.Minute), r)
	var nginx, traefik *IngressSampleRow
	for i := range rows {
		switch rows[i].Controller {
		case ctrlNginx:
			nginx = &rows[i]
		case ctrlTraefik:
			if rows[i].Service != nil && *rows[i].Service == "api-admin" {
				traefik = &rows[i]
			}
		}
	}
	if nginx == nil || traefik == nil {
		t.Fatalf("linhas: %+v", rows)
	}
	if nginx.Requests != 1000 || nginx.Status2xx != 900 || nginx.Status5xx != 100 || nginx.IntervalS != 60 ||
		nginx.Ingress == nil || *nginx.Ingress != "api" || nginx.Host == nil || nginx.IngressID == nil {
		t.Fatalf("nginx: %+v", nginx)
	}
	if nginx.SlowRequests == nil || *nginx.SlowRequests != 20 || nginx.BytesSent == nil || *nginx.BytesSent != 450_000 {
		t.Fatalf("nginx lentas/bytes: %+v", nginx)
	}
	// p50: 500 de 900 no bucket <=0.1s -> 0.1*450/500 = 90ms; p99 (891) cai no bucket +Inf -> limite anterior (1s)
	if nginx.P50MS == nil || math.Abs(*nginx.P50MS-90) > 0.01 || nginx.P99MS == nil || *nginx.P99MS != 1000 {
		t.Fatalf("nginx percentis: p50=%v p99=%v", deref(nginx.P50MS), deref(nginx.P99MS))
	}
	if nginx.LatencyAvgMS == nil || math.Abs(*nginx.LatencyAvgMS-180) > 0.01 {
		t.Fatalf("nginx média: %v", deref(nginx.LatencyAvgMS))
	}
	if traefik.Requests != 50 || traefik.Ingress == nil || *traefik.Ingress != "admin" || traefik.NamespaceID == nil {
		t.Fatalf("traefik: %+v", traefik)
	}
}

func deref(p *float64) any {
	if p == nil {
		return nil
	}
	return *p
}

func TestPromTextParse(t *testing.T) {
	in := `# comentário
a_total 3
b{x="1",y="com \"aspas\" e , vírgula"} 2.5 1700000000
c{le="+Inf"} +Inf
d{bad 1
e{z="1"} NaN
`
	got := map[string]float64{}
	var lbl map[string]string
	err := parsePromText(strings.NewReader(in), func(name string, l map[string]string, v float64) {
		got[name] = v
		if name == "b" {
			lbl = l
		}
	})
	if err != nil || len(got) != 3 || got["a_total"] != 3 || got["b"] != 2.5 || !math.IsInf(got["c"], 1) {
		t.Fatalf("parse: %v %v", got, err)
	}
	if lbl["y"] != `com "aspas" e , vírgula` || lbl["x"] != "1" {
		t.Fatalf("labels: %v", lbl)
	}
}

func TestAccessLogParse(t *testing.T) {
	nginx := `203.0.113.7 - - [27/Nov/2026:10:00:01 +0000] "POST /login?user=a HTTP/1.1" 401 52 "-" "curl/8.0" 512 0.045 [prod-api-80] [] 10.1.0.1:8080 52 0.044 401 abc`
	e, ok := parseAccessLog(ctrlNginx, nginx)
	if !ok || e.ip != "203.0.113.7" || e.path != "/login" || e.status != 401 || e.bytes != 52 || e.upstream != "prod-api-80" ||
		e.ua != "curl/8.0" || e.latencyMS == nil || math.Abs(*e.latencyMS-45) > 0.001 {
		t.Fatalf("nginx: %+v %v", e, ok)
	}
	traefik := `198.51.100.2 - - [27/Nov/2026:10:00:01 +0000] "GET /admin HTTP/2.0" 200 1234 "-" "Mozilla/5.0" 42 "prod-admin-admin-example-com-@kubernetes" "http://10.1.0.3:443" 12ms`
	e, ok = parseAccessLog(ctrlTraefik, traefik)
	if !ok || e.ip != "198.51.100.2" || e.router == "" || e.latencyMS == nil || *e.latencyMS != 12 {
		t.Fatalf("traefik: %+v %v", e, ok)
	}
	// traefik com forwardedHeaders.insecure: a lista do X-Forwarded-For no lugar do IP
	xff := `2001:db8:1::4e5a, fd00::1, 2001:db8:2::283a, 127.0.0.1 - - [27/Nov/2026:03:40:43 +0000] "GET /x HTTP/1.1" 404 19 "-" "kubectl/v1.35.10 (linux/amd64) kubernetes/9fe4751,gzip(gfe)" 1 "-" "-" 0ms`
	e, ok = parseAccessLog(ctrlTraefik, xff)
	if !ok || e.ip != "2001:db8:1::4e5a" || e.status != 404 || !strings.HasPrefix(e.ua, "kubectl/") || e.latencyMS == nil {
		t.Fatalf("traefik xff: %+v %v", e, ok)
	}
	if got := clientIP("203.0.113.9:54321"); got != "203.0.113.9" {
		t.Fatalf("ip com porta: %q", got)
	}
	js := `{"ClientHost":"2001:db8::1","RequestMethod":"GET","RequestPath":"/x?y=1","DownstreamStatus":503,"DownstreamContentSize":10,"Duration":2500000,"RouterName":"r","ServiceName":"prod-api-admin-443@kubernetes"}`
	e, ok = parseAccessLog(ctrlTraefik, js)
	if !ok || e.ip != "2001:db8::1" || e.status != 503 || e.path != "/x" || *e.latencyMS != 2.5 || e.upstream == "" {
		t.Fatalf("traefik json: %+v %v", e, ok)
	}
	for _, line := range []string{"I1127 10:00:01 controller.go:200] reload", `{"level":"info","msg":"x"}`, ""} {
		if _, ok := parseAccessLog(ctrlNginx, line); ok {
			t.Fatalf("linha que não é de acesso: %q", line)
		}
	}
}

func TestClientStatsTraefikEntrypointRouter(t *testing.T) {
	cfg, creds := gatewayConfig(t)
	created := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	col, _, _ := newTestCollector(t, cfg, creds, created, gatewayObjects(created)...)
	r := col.newServiceResolver()
	cs := newClientStats(cfg, func() *serviceResolver { return r })
	line := `10.142.0.20, fd00::1, 127.0.0.1 - - [27/Nov/2026:10:00:01 +0000] "GET / HTTP/2.0" 200 18432 "-" ` +
		`"Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0 Safari/537.36" 65 "websecure-prod-admin-admin-example-com@kubernetes" "http://10.91.6.74:8080" 2ms`
	cs.observe(ctrlTraefik, created.Add(time.Second), line)
	rows := cs.flush(created.Add(5 * time.Minute))
	if len(rows) != 1 || rows[0].Ingress == nil || *rows[0].Ingress != "admin" || rows[0].Service == nil || *rows[0].Service != "api-admin" ||
		rows[0].IP != "10.142.0.20" || rows[0].Country == nil || *rows[0].Country != internalCountry {
		t.Fatalf("linha do traefik: %+v", rows)
	}
	v := cs.visitors.rows(cfg, created.Add(time.Minute))
	if len(v) != 1 || v[0].Ingress == nil || *v[0].Ingress != "admin" || v[0].Visitors5m != 1 || v[0].Linux != 1 {
		t.Fatalf("visitantes: %+v", v)
	}
}

func TestPathStats(t *testing.T) {
	cfg, creds := gatewayConfig(t)
	cfg.PathTop, cfg.PathMax = 2, 3
	created := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	col, _, _ := newTestCollector(t, cfg, creds, created, gatewayObjects(created)...)
	r := col.newServiceResolver()
	cs := newClientStats(cfg, func() *serviceResolver { return r })
	line := func(ip, path string, status int, secs string) string {
		return fmt.Sprintf(`%s - - [x] "GET %s HTTP/1.1" %d 100 "-" "Mozilla/5.0 (X11; Linux x86_64)" 100 %s [prod-api-80] [] 10.1.0.1:8080 100 %s %d id`, ip, path, status, secs, secs, status)
	}
	ts := created.Add(30 * time.Second)
	deep := "/search/results/AAA-BBB-20261213/1/0/0/"
	for i := range 5 {
		cs.observe(ctrlNginx, ts, line(fmt.Sprintf("10.0.0.%d", i), "/", 200, "0.010"))
	}
	cs.observe(ctrlNginx, ts, line("10.0.0.1", deep+"?history=1", 200, "1.500")) // query string removida
	cs.observe(ctrlNginx, ts, line("10.0.0.2", deep, 500, "0.500"))
	cs.observe(ctrlNginx, ts, line("10.0.0.3", "/a", 404, "0.001"))
	cs.observe(ctrlNginx, ts, line("10.0.0.3", "/b", 404, "0.001")) // além de PathMax: entra em other
	rows := cs.paths.flush(created.Add(5 * time.Minute))
	got := map[string]IngressPathRow{}
	for _, r := range rows {
		if r.Ingress == nil || *r.Ingress != "api" || r.NamespaceID == nil {
			t.Fatalf("sem ingress: %+v", r)
		}
		got[r.Path] = r
	}
	if len(got) != 3 {
		t.Fatalf("paths: %+v", got)
	}
	if g := got["/"]; g.Requests != 5 || g.Clients != 5 {
		t.Fatalf("/: %+v", g)
	}
	if g := got[deep]; g.Requests != 2 || g.Status5xx != 1 || g.Slow != 1 || g.Clients != 2 || g.LatencyCount != 2 ||
		*g.LatencySumMS != 2000 || *g.LatencyMaxMS != 1500 {
		t.Fatalf("path com query: %+v", g)
	}
	if g := got[clientOther]; g.Requests != 2 || g.Status4xx != 2 { // /a (fora do top 2) + /b (fora do PathMax)
		t.Fatalf("other: %+v", g)
	}
	if len(cs.paths.flush(created.Add(10*time.Minute))) != 0 {
		t.Fatal("minuto gravado duas vezes")
	}
}

func TestClientStats(t *testing.T) {
	cfg, creds := gatewayConfig(t)
	cfg.ClientTopIPs, cfg.ClientMaxIPs = 2, 3
	created := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	col, _, _ := newTestCollector(t, cfg, creds, created, gatewayObjects(created)...)
	r := col.newServiceResolver()
	cs := newClientStats(cfg, func() *serviceResolver { return r })
	line := func(ip, path string, status int) string {
		return fmt.Sprintf(`%s - - [x] "GET %s HTTP/1.1" %d 100 "-" "bot/1" 100 0.200 [prod-api-80] [] 10.1.0.1:8080 100 0.2 %d id`, ip, path, status, status)
	}
	ts := created.Add(30 * time.Second)
	for i := range 50 {
		cs.observe(ctrlNginx, ts, line("203.0.113.1", fmt.Sprintf("/p%d", i), 404)) // varredura: 50 paths
	}
	for range 10 {
		cs.observe(ctrlNginx, ts, line("203.0.113.2", "/", 200))
	}
	cs.observe(ctrlNginx, ts, line("203.0.113.3", "/", 200))
	cs.observe(ctrlNginx, ts, line("203.0.113.4", "/", 500)) // além de ClientMaxIPs: entra em other
	if rows := cs.flush(created.Add(time.Minute)); len(rows) != 0 {
		t.Fatalf("minuto ainda aberto foi gravado: %+v", rows)
	}
	rows := cs.flush(created.Add(5 * time.Minute))
	by := map[string]IngressClientRow{}
	for _, r := range rows {
		by[r.IP] = r
	}
	if len(rows) != 3 {
		t.Fatalf("linhas: %+v", rows)
	}
	scan := by["203.0.113.1"]
	if scan.Requests != 50 || scan.Status4xx != 50 || scan.Paths != 50 || scan.Service == nil || *scan.Service != "api" ||
		scan.Ingress == nil || *scan.Ingress != "api" || scan.LatencyAvgMS == nil || math.Abs(*scan.LatencyAvgMS-200) > 0.01 {
		t.Fatalf("varredura: %+v", scan)
	}
	if o := by[clientOther]; o.Requests != 2 || o.Status5xx != 1 {
		t.Fatalf("other: %+v", o)
	}
	if scan.Country != nil || scan.ASOrg != nil { // IP público sem base de GeoIP: sem localização
		t.Fatalf("localização sem base: %+v", scan)
	}
	cs.observe(ctrlNginx, ts.Add(3*time.Minute), line("10.142.0.20", "/", 200))
	cs.observe(ctrlNginx, ts.Add(3*time.Minute), line("100.64.1.2", "/", 200))
	for _, r := range cs.flush(created.Add(10 * time.Minute)) {
		if r.Country == nil || *r.Country != internalCountry || r.ASOrg == nil || *r.ASOrg != internalOrg || r.City != nil {
			t.Fatalf("rede interna: %+v", r)
		}
	}
	if !scan.TS.Equal(created) {
		t.Fatalf("minuto: %v", scan.TS)
	}
}

func TestGCPLB(t *testing.T) {
	cfg, _ := gatewayConfig(t)
	end := time.Date(2026, 11, 27, 10, 6, 0, 0, time.UTC) // now 10:10 - 4 min
	var filters []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/meta/instance/service-accounts/default/token"):
			if r.Header.Get("Metadata-Flavor") != "Google" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			fmt.Fprint(w, `{"access_token":"tok","expires_in":3600}`)
		case r.URL.Path == "/meta/project/project-id":
			fmt.Fprint(w, "my-project")
		case r.URL.Path == "/api/projects/my-project/timeSeries":
			if r.Header.Get("Authorization") != "Bearer tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			f := r.URL.Query().Get("filter")
			filters = append(filters, f)
			point := func(v string) string {
				return fmt.Sprintf(`{"interval":{"startTime":"%s","endTime":"%s"},"value":%s}`,
					end.Add(-time.Minute).Format(time.RFC3339), end.Format(time.RFC3339), v)
			}
			lbl := `"resource":{"labels":{"url_map_name":"k8s2-um-site"}}`
			switch {
			case strings.Contains(f, "internal"):
				fmt.Fprint(w, `{}`)
			case strings.Contains(f, "request_count"):
				fmt.Fprintf(w, `{"timeSeries":[{"metric":{"labels":{"response_code_class":"200"}},%s,"points":[%s]},
					{"metric":{"labels":{"response_code_class":"500"}},%s,"points":[%s]}]}`,
					lbl, point(`{"int64Value":"90"}`), lbl, point(`{"int64Value":"10"}`))
			case strings.Contains(f, "total_latencies"):
				// explícitos em ms: <100: 0, [100,500): 60, [500,2000): 30, >=2000: 10
				fmt.Fprintf(w, `{"timeSeries":[{%s,"points":[%s]}]}`, lbl,
					point(`{"distributionValue":{"count":"100","mean":420,"bucketOptions":{"explicitBuckets":{"bounds":[100,500,2000]}},"bucketCounts":["0","60","30","10"]}}`))
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	g := newGCPLB(cfg)
	g.apiBase, g.metaBase = srv.URL+"/api", srv.URL+"/meta"
	maps := map[string]ingressKey{"k8s2-um-site": {ns: "prod", name: "site"}}
	rows, err := g.collect(context.Background(), end.Add(gcpDelay), maps)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("linhas: %+v", rows)
	}
	row := rows[0]
	if row.Controller != ctrlGCE || row.Requests != 100 || row.Status2xx != 90 || row.Status5xx != 10 || row.Ingress == nil ||
		*row.Ingress != "site" || !row.TS.Equal(end.Add(-time.Minute)) {
		t.Fatalf("linha: %+v", row)
	}
	// p50: 50 de 60 no bucket [100,500) -> 100 + 400*50/60 = 433ms; lentas (>1s): 30*(1000/1500) do bucket + 10 = 30
	if row.P50MS == nil || math.Abs(*row.P50MS-433.33) > 0.1 || row.SlowRequests == nil || *row.SlowRequests != 30 ||
		row.LatencyAvgMS == nil || *row.LatencyAvgMS != 420 {
		t.Fatalf("latência: p50=%v slow=%v", deref(row.P50MS), row.SlowRequests)
	}
	if !strings.Contains(filters[0], `url_map_name=one_of("k8s2-um-site")`) {
		t.Fatalf("filtro: %s", filters[0])
	}
	// A próxima leitura começa de onde a anterior parou: sem minuto novo, nada
	if rows, _ := g.collect(context.Background(), end.Add(gcpDelay), maps); len(rows) != 0 {
		t.Fatalf("minuto lido duas vezes: %+v", rows)
	}
	raw, _ := json.Marshal(row)
	_ = raw
}

// TestGatewayDemoData grava 2h de dados de gateways (inventário, métricas, visitantes, clientes) em DEMO_OUT para testar
// as telas do Nanobot: DEMO_OUT=/tmp/k8s-demo go test -run TestGatewayDemoData
func TestGatewayDemoData(t *testing.T) {
	out := os.Getenv("DEMO_OUT")
	if out == "" {
		t.Skip("DEMO_OUT não definido")
	}
	ctx := context.Background()
	cfg, _ := gatewayConfig(t)
	cfg.StoragePath, cfg.ClusterName = strings.TrimRight(out, "/"), env("DEMO_CLUSTER", "demo")
	end := time.Now().UTC().Truncate(time.Minute)
	start := end.Add(-2 * time.Hour)
	col, store, now := newTestCollector(t, cfg, nil, start, gatewayObjects(start)...)
	m := newIngressMetrics(col)
	var reqs, r502, b01, b1, binf, sum float64
	m.fetch = func(_ context.Context, url string) (io.ReadCloser, error) {
		if url != "http://10.2.0.5:10254/metrics" {
			return nil, fmt.Errorf("sem métricas")
		}
		return io.NopCloser(strings.NewReader(fmt.Sprintf(nginxMetrics, int(reqs), 0, int(r502), int(b01), int(b1), int(binf), sum, int(reqs)*3000))), nil
	}
	cs := newClientStats(cfg, col.newServiceResolver)
	uas := []string{"Mozilla/5.0 (Linux; Android 14) Chrome/131 Mobile", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) Safari/604.1",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15",
		"Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0", "kube-probe/1.31"}
	line := func(ip, path string, status int, lat float64, ua string) string {
		return fmt.Sprintf(`%s - - [x] "GET %s HTTP/1.1" %d 1500 "-" "%s" 300 %.3f [prod-api-80] [] 10.1.0.1:8080 1500 %.3f %d id`, ip, path, status, ua, lat, lat, status)
	}
	for ts := start; !ts.After(end); ts = ts.Add(time.Minute) {
		*now = ts
		i := int(ts.Sub(start).Minutes())
		wave := (math.Sin(float64(i)/15) + 1) / 2
		attack := i >= 70 && i < 80
		slow := i >= 40 && i < 50
		n := 300 + 400*wave
		if attack {
			n += 3000
		}
		reqs += n
		r502 += map[bool]float64{true: n * 0.08, false: n * 0.002}[slow]
		fast := map[bool]float64{true: 0.3, false: 0.85}[slow]
		b01 += n * fast
		b1 += n * (fast + (1-fast)*0.8)
		binf += n
		sum += n * map[bool]float64{true: 0.9, false: 0.08}[slow]
		if i%5 == 0 {
			svcs, ings := col.gatewayRows(ts)
			store.T.Services.Append(svcs...)
			store.T.Ingresses.Append(ings...)
		}
		store.T.IngressSamples.Append(m.scrape(ctx, ts, col.newServiceResolver())...)
		visitors := 40 + int(80*wave)
		for v := range visitors {
			ip := fmt.Sprintf("189.%d.%d.%d", v%7, v%13, v)
			for k := range 3 {
				cs.observe(ctrlNginx, ts.Add(time.Duration(k*10)*time.Second), line(ip, fmt.Sprintf("/page/%d", k), 200, 0.08, uas[v%5]))
			}
		}
		cs.observe(ctrlNginx, ts, line("10.0.0.1", "/healthz", 200, 0.001, uas[5]))
		if attack {
			for k := range 600 {
				cs.observe(ctrlNginx, ts.Add(time.Duration(k%60)*time.Second), line("45.155.205.10", fmt.Sprintf("/wp-%d.php", k%45), 404, 0.01, "Mozilla/5.0 (Windows NT 10.0)"))
			}
		}
		rows := cs.flush(ts)
		for j := range rows { // sem base de GeoIP no teste: localização de exemplo
			switch {
			case rows[j].IP == "45.155.205.10":
				rows[j].Country, rows[j].Region, rows[j].City, rows[j].ASN, rows[j].ASOrg = ptr("NL"), ptr("North Holland"), ptr("Amsterdam"), ptr(int64(49870)), ptr("Alsycon B.V.")
			case strings.HasPrefix(rows[j].IP, "189."):
				city := [][2]string{{"São Paulo", "São Paulo"}, {"Rio de Janeiro", "Rio de Janeiro"}, {"Minas Gerais", "Belo Horizonte"}}[len(rows[j].IP)%3]
				rows[j].Country, rows[j].Region, rows[j].City = ptr("BR"), ptr(city[0]), ptr(city[1])
			}
		}
		store.T.IngressClients.Append(rows...)
		store.T.IngressPaths.Append(cs.paths.flush(ts)...)
		store.T.Visitors.Append(cs.visitors.rows(cfg, ts.Add(59*time.Second))...)
		if ts.Minute()%30 == 0 {
			if err := store.Flush(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	store.T.IngressClients.Append(cs.flush(end.Add(time.Hour))...)
	store.T.IngressPaths.Append(cs.paths.flush(end.Add(time.Hour))...)
	if err := store.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := store.Maintain(ctx); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("dados de gateways em %s", cfg.ClusterPath())
}
