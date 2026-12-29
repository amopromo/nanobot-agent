package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	corelisters "k8s.io/client-go/listers/core/v1"
	discoverylisters "k8s.io/client-go/listers/discovery/v1"
	networkinglisters "k8s.io/client-go/listers/networking/v1"
)

// Gateways: o inventário de Services e Ingresses (a cada GATEWAY_INTERVAL) e o tráfego dos ingress controllers:
//   - nginx (ingress-nginx) e traefik: o /metrics de cada pod do controller (ingressmetrics.go), a cada SAMPLE_INTERVAL;
//   - gce: o Cloud Monitoring dos load balancers do GCP (gcplb.go), por minuto;
//   - requisições por IP: o access log dos pods do controller (accesslog.go).
//
// Tudo é opcional: sem a permissão de ler services/endpointslices/ingresses (chart anterior), o agente avisa e segue.

const (
	ingressClassAnnotation = "kubernetes.io/ingress.class"
	gceURLMapAnnotation    = "ingress.kubernetes.io/url-map"

	ctrlNginx   = "nginx"
	ctrlTraefik = "traefik"
	ctrlGCE     = "gce"
	ctrlOther   = "other"
)

type gatewayListers struct {
	services  corelisters.ServiceLister
	slices    discoverylisters.EndpointSliceLister
	ingresses networkinglisters.IngressLister
}

// controllerSelectors: os seletores dos pods dos controllers (config), na ordem em que são testados.
type controllerSelector struct {
	kind string
	sel  labels.Selector
	port int
}

func parseControllerSelectors(cfg *Config) ([]controllerSelector, error) {
	var out []controllerSelector
	for _, c := range []struct {
		kind, sel string
		port      int
	}{{ctrlNginx, cfg.NginxSelector, cfg.NginxPort}, {ctrlTraefik, cfg.TraefikSelector, cfg.TraefikPort}} {
		if strings.TrimSpace(c.sel) == "" {
			continue
		}
		sel, err := labels.Parse(c.sel)
		if err != nil {
			return nil, fmt.Errorf("seletor do controller %s inválido (%q): %w", c.kind, c.sel, err)
		}
		out = append(out, controllerSelector{kind: c.kind, sel: sel, port: c.port})
		reqs, _ := sel.Requirements()
		for _, r := range reqs {
			podLabelKeys[r.Key()] = true
		}
	}
	return out, nil
}

// ingressController diz se o pod é de um ingress controller conhecido (nginx, traefik) e a porta do /metrics.
func (c *Collector) ingressController(pod *corev1.Pod) (kind string, port int) {
	for _, s := range c.ctrlSelectors {
		if s.sel.Matches(labels.Set(pod.Labels)) {
			port = s.port
			if v, err := strconv.Atoi(pod.Annotations[promPortAnnotation]); err == nil && v > 0 {
				port = v
			}
			return s.kind, port
		}
	}
	return "", 0
}

// startGateways liga os informers de services, endpointslices e ingresses (antes do factory.Start).
func (c *Collector) startGateways(ctx context.Context) {
	if !c.cfg.Gateways {
		return
	}
	cs := c.cs
	checks := []struct {
		what string
		fn   func() error
	}{
		{"services", func() error { _, err := cs.CoreV1().Services("").List(ctx, metav1.ListOptions{Limit: 1}); return err }},
		{"discovery.k8s.io/v1 endpointslices", func() error {
			_, err := cs.DiscoveryV1().EndpointSlices("").List(ctx, metav1.ListOptions{Limit: 1})
			return err
		}},
		{"networking.k8s.io/v1 ingresses", func() error {
			_, err := cs.NetworkingV1().Ingresses("").List(ctx, metav1.ListOptions{Limit: 1})
			return err
		}},
	}
	for _, ch := range checks {
		if err := ch.fn(); err != nil {
			slog.Warn("gateways não serão coletados (sem acesso a "+ch.what+")", "error", redact(err.Error()))
			return
		}
	}
	c.gw = &gatewayListers{
		services:  c.factory.Core().V1().Services().Lister(),
		slices:    c.factory.Discovery().V1().EndpointSlices().Lister(),
		ingresses: c.factory.Networking().V1().Ingresses().Lister(),
	}
}

// Gateways roda a coleta do inventário, do /metrics dos controllers, do Cloud Monitoring e grava as requisições por IP.
type Gateways struct {
	c       *Collector
	metrics *ingressMetrics
	gcp     *gcpLB
	clients *clientStats

	mu       sync.Mutex
	resolver *serviceResolver
}

func NewGateways(c *Collector) *Gateways {
	g := &Gateways{c: c}
	if c.cfg.IngressMetrics {
		g.metrics = newIngressMetrics(c)
	}
	if c.cfg.GCPMetrics != "false" {
		g.gcp = newGCPLB(c.cfg)
	}
	return g
}

func (g *Gateways) Run(ctx context.Context) {
	if g.c.gw == nil && g.metrics == nil && g.clients == nil {
		return
	}
	g.inventory()
	sampleTick := time.NewTicker(g.c.cfg.SampleInterval)
	invTick := time.NewTicker(g.c.cfg.GatewayInterval)
	minuteTick := time.NewTicker(time.Minute)
	defer sampleTick.Stop()
	defer invTick.Stop()
	defer minuteTick.Stop()
	for {
		select {
		case <-ctx.Done():
			if g.clients != nil {
				g.c.store.T.IngressClients.Append(g.clients.flush(time.Now().Add(time.Hour))...)
				g.c.store.T.IngressPaths.Append(g.clients.paths.flush(time.Now().Add(time.Hour))...)
			}
			return
		case <-invTick.C:
			g.inventory()
		case <-sampleTick.C:
			if g.metrics != nil {
				rows := g.metrics.scrape(ctx, g.c.now().UTC().Truncate(time.Second), g.resolve())
				g.c.store.T.IngressSamples.Append(rows...)
			}
		case <-minuteTick.C:
			if g.clients != nil {
				now := time.Now()
				g.c.store.T.IngressClients.Append(g.clients.flush(now)...)
				g.c.store.T.IngressPaths.Append(g.clients.paths.flush(now)...)
				g.c.store.T.Visitors.Append(g.clients.visitors.rows(g.c.cfg, now)...)
			}
			if g.gcp != nil {
				if maps := g.gceURLMaps(); len(maps) > 0 || g.c.cfg.GCPMetrics == "true" {
					rows, err := g.gcp.collect(ctx, time.Now().UTC(), maps)
					if err != nil {
						slog.Warn("métricas dos load balancers do GCP", "err", redact(err.Error()))
					}
					g.c.store.T.IngressSamples.Append(rows...)
				}
			}
		}
	}
}

func (g *Gateways) resolve() *serviceResolver {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.resolver == nil {
		g.resolver = g.c.newServiceResolver()
	}
	return g.resolver
}

// gceURLMaps liga o URL map de cada Ingress do GCE (anotação do controller) ao ingress.
func (g *Gateways) gceURLMaps() map[string]ingressKey {
	out := map[string]ingressKey{}
	if g.c.gw == nil {
		return out
	}
	ings, err := g.c.gw.ingresses.List(labels.Everything())
	if err != nil {
		return out
	}
	for _, ing := range ings {
		if um := ing.Annotations[gceURLMapAnnotation]; um != "" && !g.c.cfg.ExcludeNS[ing.Namespace] {
			out[um] = ingressKey{ns: ing.Namespace, name: ing.Name}
		}
	}
	return out
}

func (g *Gateways) inventory() {
	r := g.c.newServiceResolver()
	g.mu.Lock()
	g.resolver = r
	g.mu.Unlock()
	if g.c.gw == nil {
		return
	}
	ts := g.c.now().UTC().Truncate(time.Second)
	svcs, ings := g.c.gatewayRows(ts)
	g.c.store.T.Services.Append(svcs...)
	g.c.store.T.Ingresses.Append(ings...)
	slog.Debug("gateways", "services", len(svcs), "ingresses", len(ings))
}

// gatewayRows monta o inventário de Services e Ingresses (namespaces ignorados ficam de fora).
func (c *Collector) gatewayRows(ts time.Time) ([]ServiceRow, []IngressRow) {
	cl := c.cfg.ClusterName
	svcs, err := c.gw.services.List(labels.Everything())
	if err != nil {
		slog.Warn("lista de services", "error", err)
		return nil, nil
	}
	slices, _ := c.gw.slices.List(labels.Everything())
	bySvc := map[string][]*discoveryv1.EndpointSlice{}
	for _, s := range slices {
		if name := s.Labels[discoveryv1.LabelServiceName]; name != "" {
			bySvc[s.Namespace+"/"+name] = append(bySvc[s.Namespace+"/"+name], s)
		}
	}
	svcRows := make([]ServiceRow, 0, len(svcs))
	for _, svc := range svcs {
		if c.cfg.ExcludeNS[svc.Namespace] {
			continue
		}
		row := ServiceRow{TS: ts, ID: serviceID(cl, svc.Namespace, svc.Name), NamespaceID: namespaceID(cl, svc.Namespace),
			Name: svc.Name, Type: string(svc.Spec.Type), Ports: servicePorts(svc)}
		if row.Type == "" {
			row.Type = string(corev1.ServiceTypeClusterIP)
		}
		if ip := svc.Spec.ClusterIP; ip != "" && ip != corev1.ClusterIPNone {
			row.ClusterIP = &ip
		} else if ip == corev1.ClusterIPNone {
			row.ClusterIP = ptr("None")
		}
		row.External = strPtr(strings.Join(externalAddrs(svc), ","))
		if svc.Spec.Type == corev1.ServiceTypeExternalName {
			row.External = strPtr(svc.Spec.ExternalName)
		}
		// Workload: o dos pods atrás do service (o mais comum, se houver mais de um)
		count := map[int64]int{}
		for _, s := range bySvc[svc.Namespace+"/"+svc.Name] {
			for _, ep := range s.Endpoints {
				row.EndpointsTotal++
				if ep.Conditions.Ready == nil || *ep.Conditions.Ready {
					row.EndpointsReady++
				}
				if ep.TargetRef == nil || ep.TargetRef.Kind != "Pod" {
					continue
				}
				if pod, err := c.pods.Pods(svc.Namespace).Get(ep.TargetRef.Name); err == nil {
					if kind, name := c.workloadOf(pod); kind != "" {
						count[workloadID(cl, svc.Namespace, kind, name)]++
					}
				}
			}
		}
		best := 0
		for id, n := range count {
			if n > best || (n == best && row.WorkloadID != nil && id < *row.WorkloadID) {
				best, row.WorkloadID = n, ptr(id)
			}
		}
		svcRows = append(svcRows, row)
	}

	ings, err := c.gw.ingresses.List(labels.Everything())
	if err != nil {
		slog.Warn("lista de ingresses", "error", err)
		return svcRows, nil
	}
	ingRows := make([]IngressRow, 0, len(ings))
	for _, ing := range ings {
		if c.cfg.ExcludeNS[ing.Namespace] {
			continue
		}
		ingRows = append(ingRows, c.ingressRow(ts, ing))
	}
	return svcRows, ingRows
}

func servicePorts(svc *corev1.Service) string {
	parts := make([]string, 0, len(svc.Spec.Ports))
	for _, p := range svc.Spec.Ports {
		s := strconv.Itoa(int(p.Port))
		if p.Name != "" {
			s = p.Name + ":" + s
		}
		if t := p.TargetPort.String(); t != "" && t != "0" && t != strconv.Itoa(int(p.Port)) {
			s += "->" + t
		}
		if p.NodePort > 0 {
			s += fmt.Sprintf(" (node %d)", p.NodePort)
		}
		proto := string(p.Protocol)
		if proto == "" {
			proto = "TCP"
		}
		parts = append(parts, s+"/"+proto)
	}
	return strings.Join(parts, ",")
}

func externalAddrs(svc *corev1.Service) []string {
	var out []string
	for _, i := range svc.Status.LoadBalancer.Ingress {
		if i.IP != "" {
			out = append(out, i.IP)
		} else if i.Hostname != "" {
			out = append(out, i.Hostname)
		}
	}
	return append(out, svc.Spec.ExternalIPs...)
}

type ingressRule struct {
	Host     string `json:"host,omitempty"`
	Path     string `json:"path,omitempty"`
	PathType string `json:"path_type,omitempty"`
	Service  string `json:"service,omitempty"`
	Port     string `json:"port,omitempty"`
}

func backendString(b *networkingv1.IngressBackend) (svc, port string) {
	if b == nil {
		return "", ""
	}
	if b.Service != nil {
		svc = b.Service.Name
		if b.Service.Port.Name != "" {
			port = b.Service.Port.Name
		} else if b.Service.Port.Number > 0 {
			port = strconv.Itoa(int(b.Service.Port.Number))
		}
		return svc, port
	}
	if b.Resource != nil {
		return b.Resource.Kind + "/" + b.Resource.Name, ""
	}
	return "", ""
}

// ingressClass: spec.ingressClassName ou a anotação antiga.
func ingressClass(ing *networkingv1.Ingress) string {
	if ing.Spec.IngressClassName != nil && *ing.Spec.IngressClassName != "" {
		return *ing.Spec.IngressClassName
	}
	return ing.Annotations[ingressClassAnnotation]
}

// controllerOf deduz o controller pela classe (nginx, traefik, gce/gce-internal). Sem classe, o URL map criado pelo
// controller do GCE identifica um Ingress do GKE.
func controllerOf(ing *networkingv1.Ingress) string {
	class := strings.ToLower(ingressClass(ing))
	switch {
	case strings.Contains(class, "nginx"):
		return ctrlNginx
	case strings.Contains(class, "traefik"):
		return ctrlTraefik
	case strings.HasPrefix(class, "gce"):
		return ctrlGCE
	case class == "" && ing.Annotations[gceURLMapAnnotation] != "":
		return ctrlGCE
	}
	return ctrlOther
}

func (c *Collector) ingressRow(ts time.Time, ing *networkingv1.Ingress) IngressRow {
	cl := c.cfg.ClusterName
	row := IngressRow{TS: ts, ID: ingressID(cl, ing.Namespace, ing.Name), NamespaceID: namespaceID(cl, ing.Namespace),
		Name: ing.Name, Class: strPtr(ingressClass(ing)), Controller: controllerOf(ing), TLS: len(ing.Spec.TLS) > 0,
		GCEURLMap: strPtr(ing.Annotations[gceURLMapAnnotation])}
	hosts := map[string]bool{}
	var rules []ingressRule
	for _, r := range ing.Spec.Rules {
		if r.Host != "" {
			hosts[r.Host] = true
		}
		if r.HTTP == nil {
			continue
		}
		for _, p := range r.HTTP.Paths {
			svc, port := backendString(&p.Backend)
			pt := ""
			if p.PathType != nil {
				pt = string(*p.PathType)
			}
			rules = append(rules, ingressRule{Host: r.Host, Path: p.Path, PathType: pt, Service: svc, Port: port})
		}
	}
	for _, t := range ing.Spec.TLS {
		for _, h := range t.Hosts {
			hosts[h] = true
		}
	}
	hl := make([]string, 0, len(hosts))
	for h := range hosts {
		hl = append(hl, h)
	}
	sort.Strings(hl)
	row.Hosts = strings.Join(hl, ",")
	if svc, port := backendString(ing.Spec.DefaultBackend); svc != "" {
		if port != "" {
			svc += ":" + port
		}
		row.DefaultBackend = &svc
	}
	if rules == nil {
		rules = []ingressRule{}
	}
	raw, _ := json.Marshal(rules)
	row.Rules = string(raw)
	var addrs []string
	for _, i := range ing.Status.LoadBalancer.Ingress {
		if i.IP != "" {
			addrs = append(addrs, i.IP)
		} else if i.Hostname != "" {
			addrs = append(addrs, i.Hostname)
		}
	}
	row.Address = strPtr(strings.Join(addrs, ","))
	return row
}

// ---------------------------------------------------------------------------
// Nomes dos controllers -> namespace/service/ingress
// ---------------------------------------------------------------------------

type ingressKey struct{ ns, name string }

// serviceResolver traduz os nomes que os controllers usam para o service (nginx: "<ns>-<service>-<porta>" no
// proxy_upstream_name; traefik: "<ns>-<service>-<porta>@kubernetes") e acha o ingress que aponta para o service.
type serviceResolver struct {
	byPrefix  map[string][2]string    // "<ns>-<service>" -> ns, service
	ingress   map[string][]ingressKey // "ns/service" -> ingresses que apontam para ele
	ctrl      map[ingressKey]string   // ingress -> controller
	ingPrefix map[string]ingressKey   // "<ns>-<ingress>" -> ingress (routers do traefik)
	single    map[ingressKey]string   // ingress com um service só -> o service
}

func (c *Collector) newServiceResolver() *serviceResolver {
	r := &serviceResolver{byPrefix: map[string][2]string{}, ingress: map[string][]ingressKey{}, ctrl: map[ingressKey]string{},
		ingPrefix: map[string]ingressKey{}, single: map[ingressKey]string{}}
	if c.gw == nil {
		return r
	}
	if svcs, err := c.gw.services.List(labels.Everything()); err == nil {
		for _, s := range svcs {
			r.byPrefix[s.Namespace+"-"+s.Name] = [2]string{s.Namespace, s.Name}
		}
	}
	if ings, err := c.gw.ingresses.List(labels.Everything()); err == nil {
		sort.Slice(ings, func(i, j int) bool { return ings[i].Namespace+"/"+ings[i].Name < ings[j].Namespace+"/"+ings[j].Name })
		for _, ing := range ings {
			k := ingressKey{ing.Namespace, ing.Name}
			r.ctrl[k] = controllerOf(ing)
			seen := map[string]bool{}
			add := func(b *networkingv1.IngressBackend) {
				if svc, _ := backendString(b); svc != "" && !strings.Contains(svc, "/") && !seen[svc] {
					seen[svc] = true
					r.ingress[ing.Namespace+"/"+svc] = append(r.ingress[ing.Namespace+"/"+svc], k)
				}
			}
			add(ing.Spec.DefaultBackend)
			for _, rule := range ing.Spec.Rules {
				if rule.HTTP != nil {
					for i := range rule.HTTP.Paths {
						add(&rule.HTTP.Paths[i].Backend)
					}
				}
			}
			r.ingPrefix[ing.Namespace+"-"+ing.Name] = k
			if len(seen) == 1 {
				for svc := range seen {
					r.single[k] = svc
				}
			}
		}
	}
	return r
}

// upstream: "<ns>-<service>-<porta>[@provider]" -> ns, service. A porta (número ou nome) é a última parte; o nome
// do service pode ter hífens, então vale o prefixo que existe no cluster.
func (r *serviceResolver) upstream(name string) (ns, svc string, ok bool) {
	if i := strings.IndexByte(name, '@'); i >= 0 {
		name = name[:i]
	}
	for s := name; ; {
		if v, found := r.byPrefix[s]; found {
			return v[0], v[1], true
		}
		i := strings.LastIndexByte(s, '-')
		if i <= 0 {
			return "", "", false
		}
		s = s[:i]
	}
}

// router: o ingress de um router do traefik ("<ns>-<ingress>-<host>-<path>@kubernetes"), pelo maior prefixo. Com o
// entrypoint na anotação do Ingress (router.entrypoints), o traefik põe o nome dele na frente
// ("websecure-<ns>-<ingress>-..."): sem achar, tenta de novo sem o primeiro segmento.
func (r *serviceResolver) router(name string) (ingressKey, bool) {
	if i := strings.IndexByte(name, '@'); i >= 0 {
		name = name[:i]
	}
	if k, ok := r.routerPrefix(name); ok {
		return k, true
	}
	if i := strings.IndexByte(name, '-'); i > 0 {
		return r.routerPrefix(name[i+1:])
	}
	return ingressKey{}, false
}

func (r *serviceResolver) routerPrefix(name string) (ingressKey, bool) {
	for s := name; ; {
		if k, found := r.ingPrefix[s]; found {
			return k, true
		}
		i := strings.LastIndexByte(s, '-')
		if i <= 0 {
			return ingressKey{}, false
		}
		s = s[:i]
	}
}

// ingressFor: o ingress do controller que aponta para o service (o primeiro em ordem alfabética, se houver vários).
func (r *serviceResolver) ingressFor(ctrl, ns, svc string) string {
	var any string
	for _, k := range r.ingress[ns+"/"+svc] {
		if r.ctrl[k] == ctrl {
			return k.name
		}
		if any == "" {
			any = k.name
		}
	}
	return any
}
