package main

import (
	"encoding/json"
	"testing"
)

const sampleServeConfig = `{
  "TCP": {
    "443": {"HTTPS": true},
    "8443": {"HTTPS": true},
    "8080": {"HTTP": true}
  },
  "Web": {
    "arch.tail9be44f.ts.net:443": {
      "Handlers": {
        "/app": {"Proxy": "http://localhost:3000"},
        "/docs/": {"Path": "/srv/docs"},
        "/note": {"Text": "hello world"}
      }
    },
    "arch.tail9be44f.ts.net:8443": {
      "Handlers": {
        "/api": {"Proxy": "https+insecure://127.0.0.1:8443"}
      }
    },
    "arch.tail9be44f.ts.net:8080": {
      "Handlers": {
        "/manual.pdf": {"Path": "/srv/files/manual.pdf"}
      }
    }
  },
  "AllowFunnel": {
    "arch.tail9be44f.ts.net:443": true
  }
}`

func TestParseServeEntries(t *testing.T) {
	var cfg map[string]any
	if err := json.Unmarshal([]byte(sampleServeConfig), &cfg); err != nil {
		t.Fatal(err)
	}
	entries := parseServeEntries(cfg)
	if len(entries) != 5 {
		t.Fatalf("got %d entries, want 5: %+v", len(entries), entries)
	}
	byMount := map[string]serveHandler{}
	for _, e := range entries {
		byMount[e.HostPort+e.Mount] = e
	}
	app := byMount["arch.tail9be44f.ts.net:443/app"]
	if app.Proxy != "http://localhost:3000" || !app.Funnel || app.Scheme != "https" {
		t.Errorf("unexpected /app entry: %+v", app)
	}
	if got := publicURL(app); got != "https://arch.tail9be44f.ts.net/app" {
		t.Errorf("publicURL(/app) = %q", got)
	}
	docs := byMount["arch.tail9be44f.ts.net:443/docs/"]
	if docs.Path != "/srv/docs" || publicURL(docs) != "https://arch.tail9be44f.ts.net/docs/" {
		t.Errorf("unexpected /docs/ entry: %+v url=%q", docs, publicURL(docs))
	}
	manual := byMount["arch.tail9be44f.ts.net:8080/manual.pdf"]
	if manual.Scheme != "http" || publicURL(manual) != "http://arch.tail9be44f.ts.net:8080/manual.pdf" {
		t.Errorf("unexpected manual entry: %+v url=%q", manual, publicURL(manual))
	}
	api := byMount["arch.tail9be44f.ts.net:8443/api"]
	if api.Funnel {
		t.Errorf("8443 should not be funnel: %+v", api)
	}
	note := byMount["arch.tail9be44f.ts.net:443/note"]
	if note.Text != "hello world" {
		t.Errorf("unexpected /note entry: %+v", note)
	}
}

func TestParseServeEntriesForeground(t *testing.T) {
	var cfg map[string]any
	if err := json.Unmarshal([]byte(`{
	  "Foreground": {
	    "sess1": {
	      "TCP": {"443": {"HTTPS": true}},
	      "Web": {"arch.tail9be44f.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:4000"}}}}
	    }
	  }
	}`), &cfg); err != nil {
		t.Fatal(err)
	}
	entries := parseServeEntries(cfg)
	if len(entries) != 1 || !entries[0].Foreground || entries[0].Mount != "/" {
		t.Fatalf("unexpected foreground entries: %+v", entries)
	}
}

func TestParseProxyTarget(t *testing.T) {
	tests := []struct {
		in       string
		ok       bool
		host     string
		port     int
		scheme   string
		insecure bool
	}{
		{"http://127.0.0.1:3000", true, "127.0.0.1", 3000, "http", false},
		{"http://localhost:3000/foo", true, "localhost", 3000, "http", false},
		{"https://localhost", true, "localhost", 443, "https", false},
		{"https+insecure://127.0.0.1:8443", true, "127.0.0.1", 8443, "https", true},
		{"http://[::1]:8080", true, "::1", 8080, "http", false},
		{"unix:/tmp/sock", false, "", 0, "", false},
		{"", false, "", 0, "", false},
	}
	for _, tt := range tests {
		got := parseProxyTarget(tt.in)
		if got.OK != tt.ok {
			t.Errorf("parseProxyTarget(%q).OK = %v, want %v", tt.in, got.OK, tt.ok)
			continue
		}
		if !tt.ok {
			continue
		}
		if got.Host != tt.host || got.Port != tt.port || got.Scheme != tt.scheme || got.Insecure != tt.insecure {
			t.Errorf("parseProxyTarget(%q) = %+v", tt.in, got)
		}
	}
}

func TestPublicAndDisplayURL(t *testing.T) {
	h := serveHandler{HostPort: "arch.tail9be44f.ts.net:443", Host: "arch.tail9be44f.ts.net", Port: 443, Scheme: "https", Mount: "/report.pdf"}
	u := publicURL(h)
	if u != "https://arch.tail9be44f.ts.net/report.pdf" {
		t.Fatalf("publicURL = %q", u)
	}
	if got := displayURL(u); got != "arch.tail9be44f.ts.net/report.pdf" {
		t.Errorf("displayURL = %q", got)
	}
	if got := displayURL("http://arch.tail9be44f.ts.net:3773/"); got != "arch.tail9be44f.ts.net:3773" {
		t.Errorf("displayURL root = %q", got)
	}
}

func TestRemoveServeHandlerFromConfig(t *testing.T) {
	load := func() map[string]any {
		var cfg map[string]any
		if err := json.Unmarshal([]byte(sampleServeConfig), &cfg); err != nil {
			t.Fatal(err)
		}
		return cfg
	}

	cfg := load()
	docs := serveHandler{HostPort: "arch.tail9be44f.ts.net:443", Mount: "/docs/", Path: "/srv/docs"}
	gone, err := removeServeHandlerFromConfig(cfg, docs.HostPort, docs.Mount, serveHandlerHash(docs))
	if err != nil || gone {
		t.Fatalf("remove /docs/: gone=%v err=%v", gone, err)
	}
	web := cfg["Web"].(map[string]any)
	host := web["arch.tail9be44f.ts.net:443"].(map[string]any)
	handlers := host["Handlers"].(map[string]any)
	if _, ok := handlers["/docs/"]; ok {
		t.Error("/docs/ still present")
	}
	if _, ok := handlers["/app"]; !ok {
		t.Error("/app was removed too")
	}
	if _, ok := cfg["AllowFunnel"]; !ok {
		t.Error("AllowFunnel should remain while other handlers exist on host:port")
	}
	if _, ok := cfg["TCP"].(map[string]any)["443"]; !ok {
		t.Error("TCP 443 should remain")
	}

	// Removing something that no longer exists reports gone, without mutation.
	gone, err = removeServeHandlerFromConfig(cfg, docs.HostPort, docs.Mount, serveHandlerHash(docs))
	if err != nil || !gone {
		t.Fatalf("second remove: gone=%v err=%v", gone, err)
	}

	// Wrong hash also reports gone and leaves handler intact.
	app := serveHandler{HostPort: "arch.tail9be44f.ts.net:443", Mount: "/app", Proxy: "http://localhost:3000"}
	gone, err = removeServeHandlerFromConfig(cfg, app.HostPort, app.Mount, "deadbeef")
	if err != nil || !gone {
		t.Fatalf("wrong hash: gone=%v err=%v", gone, err)
	}
	if _, ok := handlers["/app"]; !ok {
		t.Error("/app removed despite hash mismatch")
	}

	// Remove remaining handlers on 443: host port and funnel entry disappear,
	// while 8443/8080 keep their TCP entries.
	for _, h := range []serveHandler{
		{HostPort: "arch.tail9be44f.ts.net:443", Mount: "/app", Proxy: "http://localhost:3000"},
		{HostPort: "arch.tail9be44f.ts.net:443", Mount: "/note", Text: "hello world"},
	} {
		gone, err = removeServeHandlerFromConfig(cfg, h.HostPort, h.Mount, serveHandlerHash(h))
		if err != nil || gone {
			t.Fatalf("remove %s: gone=%v err=%v", h.Mount, gone, err)
		}
	}
	if _, ok := web["arch.tail9be44f.ts.net:443"]; ok {
		t.Error("443 web entry still present")
	}
	if _, ok := cfg["AllowFunnel"]; ok {
		t.Error("AllowFunnel should be cleaned up")
	}
	tcp := cfg["TCP"].(map[string]any)
	if _, ok := tcp["443"]; ok {
		t.Error("TCP 443 should be removed")
	}
	if _, ok := tcp["8443"]; !ok {
		t.Error("TCP 8443 should remain")
	}
	if _, ok := tcp["8080"]; !ok {
		t.Error("TCP 8080 should remain")
	}
}

func TestStaticServeMeta(t *testing.T) {
	title, kind, isFile, ok := staticServeMeta(serveHandler{Text: "hello   there from a note", Mount: "/"})
	if !ok || kind != "artifact" || isFile || title != "hello there from a note" {
		t.Errorf("text meta: %q %q %v %v", title, kind, isFile, ok)
	}
	title, kind, isFile, ok = staticServeMeta(serveHandler{Redirect: "https://example.com", Mount: "/go"})
	if !ok || kind != "artifact" || isFile || title != "/go" {
		t.Errorf("redirect meta: %q %q %v %v", title, kind, isFile, ok)
	}
}
