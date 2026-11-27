package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// geoDB: país, estado e cidade (base City) e o ASN/provedor (base ASN) dos IPs de ingress_clients, gravados pelo agente
// para o Nanobot filtrar por eles sem consultar nada. Bases no formato MaxMind DB (.mmdb): GeoLite2/GeoIP2 da MaxMind
// ou as "Lite" do DB-IP (mesmos campos). Cada base vem de um arquivo montado no pod (GEOIP_CITY_DB/GEOIP_ASN_DB) ou de
// uma URL (GEOIP_CITY_URL/GEOIP_ASN_URL: .mmdb, .mmdb.gz ou o .tar.gz da MaxMind), baixada no BUFFER_DIR e atualizada
// a cada GEOIP_REFRESH. A base é lida por memory map (o kernel carrega só as páginas usadas) e só os IPs gravados no
// minuto (até INGRESS_CLIENT_TOP_IPS por controller) são consultados.
type geoDB struct {
	cfg *Config

	mu   sync.RWMutex
	city *maxminddb.Reader
	asn  *maxminddb.Reader
}

type geoInfo struct {
	country, region, city, org string
	asn                        int64
}

type geoCityRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	Subdivisions []struct {
		ISOCode string            `maxminddb:"iso_code"`
		Names   map[string]string `maxminddb:"names"`
	} `maxminddb:"subdivisions"`
	City struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`
}

type geoASNRecord struct {
	Number uint   `maxminddb:"autonomous_system_number"`
	Org    string `maxminddb:"autonomous_system_organization"`
}

const maxGeoDownload = 1 << 30

func newGeoDB(cfg *Config) *geoDB {
	if cfg.GeoCityDB == "" && cfg.GeoCityURL == "" && cfg.GeoASNDB == "" && cfg.GeoASNURL == "" {
		return nil
	}
	return &geoDB{cfg: cfg}
}

// Run abre as bases e, as que vêm de URL, atualiza a cada GEOIP_REFRESH. Sem base (download falhou), as linhas vão
// sem a localização.
func (g *geoDB) Run(ctx context.Context) {
	g.load(ctx)
	if g.cfg.GeoCityURL == "" && g.cfg.GeoASNURL == "" {
		return
	}
	t := time.NewTicker(max(g.cfg.GeoRefresh, time.Hour))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			g.load(ctx)
		}
	}
}

func (g *geoDB) load(ctx context.Context) {
	{
		for _, b := range []struct {
			kind, path, url string
			dst             **maxminddb.Reader
		}{{"city", g.cfg.GeoCityDB, g.cfg.GeoCityURL, &g.city}, {"asn", g.cfg.GeoASNDB, g.cfg.GeoASNURL, &g.asn}} {
			path := b.path
			if path == "" && b.url != "" {
				var err error
				if path, err = g.download(ctx, b.kind, b.url); err != nil {
					slog.Warn("download da base de GeoIP", "base", b.kind, "err", redact(err.Error()))
					continue
				}
			}
			if path == "" {
				continue
			}
			r, err := maxminddb.Open(path)
			if err != nil {
				slog.Warn("base de GeoIP inválida", "base", b.kind, "file", path, "err", err)
				continue
			}
			g.mu.Lock()
			old := *b.dst
			*b.dst = r
			g.mu.Unlock()
			if old != nil {
				old.Close()
			}
			slog.Info("base de GeoIP carregada", "base", b.kind, "type", r.Metadata.DatabaseType,
				"built", time.Unix(int64(r.Metadata.BuildEpoch), 0).UTC().Format("2006-01-02"))
		}
	}
}

// download grava a base em <BUFFER_DIR>/geoip/<kind>-<unix>.mmdb (um arquivo novo a cada vez: o anterior pode estar
// aberto em memory map) e apaga as versões antigas.
func (g *geoDB) download(ctx context.Context, kind, url string) (string, error) {
	dir := filepath.Join(g.cfg.BufferDir, "geoip")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	rctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	dst := filepath.Join(dir, fmt.Sprintf("%s-%d.mmdb", kind, time.Now().UnixNano()))
	if err := writeAtomic(dst, func(w io.Writer) error { return extractMMDB(w, io.LimitReader(resp.Body, maxGeoDownload)) }); err != nil {
		return "", err
	}
	// Versões antigas: a aberta agora é substituída logo depois do Open (no Linux o arquivo apagado continua mapeado)
	old, _ := filepath.Glob(filepath.Join(dir, kind+"-*.mmdb"))
	for _, f := range old {
		if f != dst {
			os.Remove(f)
		}
	}
	return dst, nil
}

// extractMMDB aceita o .mmdb puro, .mmdb.gz ou um .tar.gz com o .mmdb dentro (o download da MaxMind).
func extractMMDB(w io.Writer, r io.Reader) error {
	br := bufio.NewReader(r)
	magic, _ := br.Peek(2)
	if len(magic) < 2 || magic[0] != 0x1f || magic[1] != 0x8b {
		_, err := io.Copy(w, br)
		return err
	}
	gz, err := gzip.NewReader(br)
	if err != nil {
		return err
	}
	defer gz.Close()
	inner := bufio.NewReader(gz)
	// tar: o nome do primeiro arquivo no cabeçalho e "ustar" na posição 257
	head, _ := inner.Peek(262)
	if len(head) == 262 && string(head[257:262]) == "ustar" {
		tr := tar.NewReader(inner)
		for {
			h, err := tr.Next()
			if errors.Is(err, io.EOF) {
				return fmt.Errorf("nenhum .mmdb no arquivo")
			}
			if err != nil {
				return err
			}
			if h.Typeflag == tar.TypeReg && strings.HasSuffix(h.Name, ".mmdb") {
				_, err := io.Copy(w, tr)
				return err
			}
		}
	}
	_, err = io.Copy(w, inner)
	return err
}

// lookup: a localização e o ASN do IP (vazio em IPs privados, sem base ou sem registro).
func (g *geoDB) lookup(ip string) geoInfo {
	var out geoInfo
	if g == nil {
		return out
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() {
		return out
	}
	addr = addr.Unmap()
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.city != nil {
		var rec geoCityRecord
		if res := g.city.Lookup(addr); res.Found() && res.Decode(&rec) == nil {
			out.country = rec.Country.ISOCode
			if len(rec.Subdivisions) > 0 {
				out.region = localName(rec.Subdivisions[0].Names, g.cfg.GeoLang)
				if out.region == "" {
					out.region = rec.Subdivisions[0].ISOCode
				}
			}
			out.city = localName(rec.City.Names, g.cfg.GeoLang)
		}
	}
	if g.asn != nil {
		var rec geoASNRecord
		if res := g.asn.Lookup(addr); res.Found() && res.Decode(&rec) == nil {
			out.asn, out.org = int64(rec.Number), rec.Org
		}
	}
	return out
}

// Rede interna: country = "LAN" (não é um código ISO), sem estado/cidade. Vale também sem base de GeoIP.
const (
	internalCountry = "LAN"
	internalOrg     = "Internal network"
)

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// internalIP: endereço privado (10/8, 172.16/12, 192.168/16, fc00::/7), CGNAT (100.64/10), loopback ou link-local.
func internalIP(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() || cgnat.Contains(addr)
}

func localName(names map[string]string, lang string) string {
	if v := names[lang]; v != "" {
		return v
	}
	return names["en"]
}
