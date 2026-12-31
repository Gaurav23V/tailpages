package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestValidCSRF(t *testing.T) {
	req := func(method string, headers map[string]string) bool {
		r := httptest.NewRequest(method, "http://arch.tail9be44f.ts.net:4173/api/stop", nil)
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		return validCSRF(r)
	}
	good := map[string]string{
		"Content-Type": "application/json",
		"X-Tailpages":  "1",
		"Origin":       "http://arch.tail9be44f.ts.net:4173",
	}
	if !req("POST", good) {
		t.Error("valid request rejected")
	}
	for name, mut := range map[string]func(map[string]string){
		"get":         func(h map[string]string) {},
		"no header":   func(h map[string]string) { delete(h, "X-Tailpages") },
		"bad type":    func(h map[string]string) { h["Content-Type"] = "text/plain" },
		"cross site":  func(h map[string]string) { h["Sec-Fetch-Site"] = "cross-site" },
		"bad origin":  func(h map[string]string) { h["Origin"] = "http://evil.example" },
		"bad xheader": func(h map[string]string) { h["X-Tailpages"] = "0" },
	} {
		h := map[string]string{}
		for k, v := range good {
			h[k] = v
		}
		mut(h)
		method := "POST"
		if name == "get" {
			method = "GET"
		}
		if req(method, h) {
			t.Errorf("%s: expected rejection", name)
		}
	}
}

func TestValidItemID(t *testing.T) {
	good := makeID("listener", "123", "456", "789")
	if !validItemID(good) {
		t.Errorf("generated ID rejected: %q", good)
	}
	for _, bad := range []string{"", "abc", good[:31], good + "0", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"} {
		if validItemID(bad) {
			t.Errorf("bad ID accepted: %q", bad)
		}
	}
}

func TestRemoteIP(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "[fd7a:115c:a1e0::8a2e:f858]:54321"
	if got := remoteIP(r); got != "fd7a:115c:a1e0::8a2e:f858" {
		t.Errorf("remoteIP v6 = %q", got)
	}
	r.RemoteAddr = "100.79.248.87:54321"
	if got := remoteIP(r); got != "100.79.248.87" {
		t.Errorf("remoteIP v4 = %q", got)
	}
	r.RemoteAddr = "bad"
	if got := remoteIP(r); got != "" {
		t.Errorf("remoteIP bad = %q", got)
	}
}

func TestAuthorizerOwnerOnly(t *testing.T) {
	dir := t.TempDir()
	sock := dir + "/tailscaled.sock"
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/localapi/v0/status":
			io.WriteString(w, `{"Self":{"UserID":123},"CurrentTailnet":{"Name":"owner@example.com"}}`)
		case "/localapi/v0/whois":
			if r.URL.Query().Get("addr") == "100.64.0.1" {
				io.WriteString(w, `{"UserProfile":{"ID":123,"LoginName":"owner@example.com"}}`)
			} else {
				io.WriteString(w, `{"UserProfile":{"ID":999,"LoginName":"friend@example.com"}}`)
			}
		default:
			http.NotFound(w, r)
		}
	})}
	go srv.Serve(ln)
	defer srv.Close()

	a := newAuthorizer(NewLocalAPI(sock))
	if !a.IsOwner(context.Background(), "100.64.0.1") {
		t.Error("owner denied")
	}
	if a.IsOwner(context.Background(), "100.64.0.2") {
		t.Error("non-owner allowed")
	}
}
