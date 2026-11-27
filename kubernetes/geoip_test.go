package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestExtractMMDB(t *testing.T) {
	payload := []byte("\xab\xcd\xefMaxMind.com fake db")
	var gz, tgz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(payload)
	zw.Close()
	zw = gzip.NewWriter(&tgz)
	tw := tar.NewWriter(zw)
	tw.WriteHeader(&tar.Header{Name: "GeoLite2-City_20261124/LICENSE.txt", Mode: 0o644, Size: 3, Typeflag: tar.TypeReg})
	tw.Write([]byte("lic"))
	tw.WriteHeader(&tar.Header{Name: "GeoLite2-City_20261124/GeoLite2-City.mmdb", Mode: 0o644, Size: int64(len(payload)), Typeflag: tar.TypeReg})
	tw.Write(payload)
	tw.Close()
	zw.Close()
	for name, in := range map[string][]byte{"mmdb": payload, "gz": gz.Bytes(), "tar.gz": tgz.Bytes()} {
		var out bytes.Buffer
		if err := extractMMDB(&out, bytes.NewReader(in)); err != nil || !bytes.Equal(out.Bytes(), payload) {
			t.Fatalf("%s: %q %v", name, out.Bytes(), err)
		}
	}
}

// Com uma base real: GEOIP_TEST_DB=/caminho/GeoIP2-City.mmdb[.gz] GEOIP_TEST_IP=200.147.67.142 go test -run TestGeoIPReal
func TestGeoIPReal(t *testing.T) {
	path, ip := os.Getenv("GEOIP_TEST_DB"), os.Getenv("GEOIP_TEST_IP")
	if path == "" || ip == "" {
		t.Skip("GEOIP_TEST_DB/GEOIP_TEST_IP não definidos")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(raw) }))
	defer srv.Close()
	cfg, _ := testConfig(t)
	cfg.GeoCityURL, cfg.GeoLang = srv.URL+"/db.mmdb.gz", "pt-BR"
	g := newGeoDB(cfg)
	g.load(context.Background())
	info := g.lookup(ip)
	t.Logf("%s -> %+v", ip, info)
	if info.country == "" {
		t.Fatalf("sem país para %s", ip)
	}
	if got := g.lookup("10.0.0.1"); got != (geoInfo{}) {
		t.Fatalf("IP privado com localização: %+v", got)
	}
}
