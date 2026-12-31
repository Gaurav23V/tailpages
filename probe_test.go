package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestHTMLTitle(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{`<html><head><title>Hello &amp; Welcome</title></head></html>`, "Hello & Welcome"},
		{`<TITLE>  Spaced
	 Out </TITLE>`, "Spaced Out"},
		{`<title><b>Bold</b> text</title>`, "Bold text"},
		{`<html><body>no title</body></html>`, ""},
		{`<html><head><script>// before the <title> below\nconst x = "<title>fake";</script><title>Real Title</title></head></html>`, "Real Title"},
		{`<html><head><title>Real</title><script>const a = "<title>fake</title>";</script></head></html>`, "Real"},
	}
	for _, tt := range tests {
		if got := htmlTitle([]byte(tt.in)); got != tt.want {
			t.Errorf("htmlTitle(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func targetForServer(t *testing.T, srv *httptest.Server) probeTarget {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return probeTarget{Scheme: "http", Addr: u.Host, HostHeader: u.Host}
}

func TestProbeKinds(t *testing.T) {
	htmlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(`<!doctype html><html><head><title>Demo Site</title></head><body>hi</body></html>`))
	}))
	defer htmlSrv.Close()

	pdfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", `attachment; filename="Quarterly Report.pdf"`)
		w.Write([]byte("%PDF-1.7\n..."))
	}))
	defer pdfSrv.Close()

	txtSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte("hello"))
	}))
	defer txtSrv.Close()

	cases := []struct {
		srv  *httptest.Server
		kind string
		ttl  string
	}{
		{htmlSrv, "website", "Demo Site"},
		{pdfSrv, "pdf", "Quarterly Report"},
		{txtSrv, "artifact", ""},
	}
	for _, tc := range cases {
		p := newProber()
		res, ok := p.Probe(context.Background(), "test", []probeTarget{targetForServer(t, tc.srv)})
		if !ok {
			t.Fatalf("probe failed for %s", tc.kind)
		}
		if res.Kind != tc.kind || res.Title != tc.ttl {
			t.Errorf("probe = %+v, want kind=%s title=%q", res, tc.kind, tc.ttl)
		}
	}
}

func TestProbeCachesAndFallsBack(t *testing.T) {
	// First target is unreachable; second answers.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<title>Fallback</title>"))
	}))
	defer srv.Close()
	good := targetForServer(t, srv)
	bad := good
	bad.Addr = "127.0.0.1:1"
	p := newProber()
	res, ok := p.Probe(context.Background(), "fallback", []probeTarget{bad, good})
	if !ok || res.Title != "Fallback" {
		t.Fatalf("fallback probe failed: %+v ok=%v", res, ok)
	}
	// Second call should hit cache and still succeed even after server changes.
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<title>Changed</title>"))
	})
	res2, ok := p.Probe(context.Background(), "fallback", []probeTarget{bad, good})
	if !ok || res2.Title != "Fallback" {
		t.Fatalf("expected cached result, got %+v ok=%v", res2, ok)
	}
	time.Sleep(10 * time.Millisecond)
}

func TestProbeRefused(t *testing.T) {
	p := newProber()
	_, ok := p.Probe(context.Background(), "refused", []probeTarget{{Scheme: "http", Addr: "127.0.0.1:1", HostHeader: "127.0.0.1:1"}})
	if ok {
		t.Fatal("expected connection refused to fail")
	}
}
