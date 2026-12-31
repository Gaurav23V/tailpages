package main

import (
	"net"
	"testing"
)

func TestBindExposed(t *testing.T) {
	tail := map[string]bool{"100.79.248.87": true, "fd7a:115c:a1e0::8a2e:f858": true}
	tests := []struct {
		ip   string
		want bool
	}{
		{"0.0.0.0", true},
		{"::", true},
		{"100.79.248.87", true},
		{"fd7a:115c:a1e0::8a2e:f858", true},
		{"127.0.0.1", false},
		{"192.168.1.7", false},
		{"::1", false},
	}
	for _, tt := range tests {
		if got := bindExposed(net.ParseIP(tt.ip), tail); got != tt.want {
			t.Errorf("bindExposed(%s) = %v, want %v", tt.ip, got, tt.want)
		}
	}
}

func TestDirectURL(t *testing.T) {
	if got := directURL("http", "arch.tail9be44f.ts.net", 3773); got != "http://arch.tail9be44f.ts.net:3773/" {
		t.Errorf("directURL = %q", got)
	}
	if got := directURL("http", "arch.tail9be44f.ts.net", 80); got != "http://arch.tail9be44f.ts.net/" {
		t.Errorf("directURL port 80 = %q", got)
	}
	if got := directURL("https", "arch.tail9be44f.ts.net", 443); got != "https://arch.tail9be44f.ts.net/" {
		t.Errorf("directURL https 443 = %q", got)
	}
}

func TestMatchProxyListener(t *testing.T) {
	fqdn := "arch.tail9be44f.ts.net"
	tail := map[string]bool{"100.79.248.87": true}
	loop := listener{Family: 4, Bind: net.ParseIP("127.0.0.1"), Port: 3000, PID: 10}
	wild := listener{Family: 4, Bind: net.ParseIP("0.0.0.0"), Port: 3000, PID: 11}
	tailL := listener{Family: 4, Bind: net.ParseIP("100.79.248.87"), Port: 3001, PID: 12}
	all := []listener{loop, wild, tailL}

	got := matchProxyListener(all, proxyTarget{Host: "127.0.0.1", Port: 3000, Scheme: "http", OK: true}, tail, fqdn, "arch")
	if got == nil || got.PID != 10 {
		t.Errorf("loopback match = %+v, want pid 10", got)
	}
	got = matchProxyListener(all, proxyTarget{Host: "localhost", Port: 3000, Scheme: "http", OK: true}, tail, fqdn, "arch")
	if got == nil || got.PID != 10 {
		t.Errorf("localhost match = %+v, want pid 10", got)
	}
	got = matchProxyListener(all, proxyTarget{Host: "100.79.248.87", Port: 3000, Scheme: "http", OK: true}, tail, fqdn, "arch")
	if got == nil || got.PID != 11 {
		t.Errorf("tailscale ip match = %+v, want wildcard pid 11 (loopback listener is not reachable there)", got)
	}
	got = matchProxyListener(all, proxyTarget{Host: fqdn, Port: 3001, Scheme: "http", OK: true}, tail, fqdn, "arch")
	if got == nil || got.PID != 12 {
		t.Errorf("fqdn match = %+v, want pid 12", got)
	}
	if got = matchProxyListener(all, proxyTarget{Host: "192.168.1.50", Port: 3000}, tail, fqdn, "arch"); got != nil {
		t.Errorf("remote target should not match: %+v", got)
	}
	if got = matchProxyListener(all, proxyTarget{Host: "127.0.0.1", Port: 9999}, tail, fqdn, "arch"); got != nil {
		t.Errorf("missing port should not match: %+v", got)
	}
}
