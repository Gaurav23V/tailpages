package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type serveHandler struct {
	HostPort   string
	Host       string
	Port       int
	Scheme     string // http or https
	Mount      string
	Proxy      string
	Path       string
	Text       string
	Redirect   string
	Funnel     bool
	Foreground bool
}

type proxyTarget struct {
	Host     string
	Port     int
	Scheme   string
	Insecure bool
	OK       bool
}

func asMap(v any) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	return m, ok
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

func asBool(v any) bool {
	b, _ := v.(bool)
	return b
}

func handlerFields(m map[string]any) (proxy, path, text, redirect string) {
	return asString(m["Proxy"]), asString(m["Path"]), asString(m["Text"]), asString(m["Redirect"])
}

// parseServeEntries turns a raw ServeConfig JSON object (top-level or a
// Foreground session) into a flat list of handlers.
func parseServeEntries(cfg map[string]any) []serveHandler {
	var out []serveHandler
	collectServeHandlers(cfg, false, 0, &out)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.HostPort != b.HostPort {
			return a.HostPort < b.HostPort
		}
		if a.Mount != b.Mount {
			return a.Mount < b.Mount
		}
		if a.Proxy != b.Proxy {
			return a.Proxy < b.Proxy
		}
		return a.Path+a.Text+a.Redirect < b.Path+b.Text+b.Redirect
	})
	return out
}

func collectServeHandlers(cfg map[string]any, foreground bool, depth int, out *[]serveHandler) {
	if cfg == nil || depth > 4 {
		return
	}
	type tcpInfo struct{ https, http bool }
	tcp := map[int]tcpInfo{}
	if m, ok := asMap(cfg["TCP"]); ok {
		for k, v := range m {
			port, err := strconv.Atoi(k)
			if err != nil {
				continue
			}
			if pm, ok := asMap(v); ok {
				tcp[port] = tcpInfo{https: asBool(pm["HTTPS"]), http: asBool(pm["HTTP"])}
			}
		}
	}
	funnel := map[string]bool{}
	if m, ok := asMap(cfg["AllowFunnel"]); ok {
		for k, v := range m {
			funnel[strings.ToLower(k)] = asBool(v)
		}
	}
	if web, ok := asMap(cfg["Web"]); ok {
		for hostPort, wv := range web {
			wm, ok := asMap(wv)
			if !ok {
				continue
			}
			handlers, ok := asMap(wm["Handlers"])
			if !ok {
				continue
			}
			host, portText, err := net.SplitHostPort(hostPort)
			if err != nil {
				continue
			}
			port, err := strconv.Atoi(portText)
			if err != nil {
				continue
			}
			scheme := "https"
			if ti, ok := tcp[port]; ok {
				if ti.https {
					scheme = "https"
				} else if ti.http {
					scheme = "http"
				}
			}
			isFunnel := funnel[strings.ToLower(hostPort)]
			for mount, hv := range handlers {
				hm, ok := asMap(hv)
				if !ok {
					continue
				}
				proxy, path, text, redirect := handlerFields(hm)
				if proxy == "" && path == "" && text == "" && redirect == "" {
					continue
				}
				*out = append(*out, serveHandler{
					HostPort:   hostPort,
					Host:       host,
					Port:       port,
					Scheme:     scheme,
					Mount:      mount,
					Proxy:      proxy,
					Path:       path,
					Text:       text,
					Redirect:   redirect,
					Funnel:     isFunnel,
					Foreground: foreground,
				})
			}
		}
	}
	if fg, ok := asMap(cfg["Foreground"]); ok {
		for _, sv := range fg {
			if sub, ok := asMap(sv); ok {
				collectServeHandlers(sub, true, depth+1, out)
			}
		}
	}
}

func parseProxyTarget(proxy string) proxyTarget {
	raw := strings.TrimSpace(proxy)
	// Tailscale's https+insecure:// scheme means HTTPS without verifying the
	// backend certificate.
	normalized := raw
	insecure := false
	if strings.HasPrefix(strings.ToLower(normalized), "https+insecure://") {
		insecure = true
		normalized = "https://" + normalized[len("https+insecure://"):]
	}
	u, err := url.Parse(normalized)
	if err != nil || u.Hostname() == "" {
		return proxyTarget{}
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return proxyTarget{}
	}
	port := 0
	if p := u.Port(); p != "" {
		port, err = strconv.Atoi(p)
		if err != nil {
			return proxyTarget{}
		}
	} else if scheme == "https" {
		port = 443
	} else {
		port = 80
	}
	return proxyTarget{
		Host:     u.Hostname(),
		Port:     port,
		Scheme:   scheme,
		Insecure: insecure,
		OK:       true,
	}
}

func helperHostPort(host, port string, scheme string) string {
	if port == "" {
		return host
	}
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		return host
	}
	return net.JoinHostPort(host, port)
}

func publicURL(h serveHandler) string {
	scheme := h.Scheme
	if scheme == "" {
		scheme = "https"
	}
	host := h.Host
	port := strconv.Itoa(h.Port)
	if host == "" {
		host, port, _ = net.SplitHostPort(h.HostPort)
	}
	mount := h.Mount
	if mount == "" {
		mount = "/"
	}
	if !strings.HasPrefix(mount, "/") {
		mount = "/" + mount
	}
	return scheme + "://" + helperHostPort(host, port, scheme) + mount
}

func displayURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return strings.TrimPrefix(strings.TrimPrefix(raw, "https://"), "http://")
	}
	p := strings.TrimSuffix(u.Path, "/")
	return u.Host + p
}

func serveHandlerHash(h serveHandler) string {
	sum := sha256.Sum256([]byte("path=" + h.Path + "\x00text=" + h.Text + "\x00redirect=" + h.Redirect + "\x00proxy=" + h.Proxy))
	return hex.EncodeToString(sum[:8])
}

func makeID(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:16])
}

// staticServeMeta derives a title and kind for a handler served directly by
// tailscaled (no local port).
func staticServeMeta(h serveHandler) (title, kind string, isFile bool, ok bool) {
	if h.Path != "" {
		info, err := os.Stat(h.Path)
		if err != nil {
			return "", "", false, false
		}
		base := filepath.Base(h.Path)
		if info.IsDir() {
			if base == "." || base == "/" || base == "" {
				base = "site"
			}
			return base, "website", false, true
		}
		ext := strings.ToLower(filepath.Ext(base))
		switch ext {
		case ".pdf":
			return strings.TrimSuffix(base, filepath.Ext(base)), "pdf", true, true
		case ".html", ".htm":
			name := strings.TrimSuffix(base, filepath.Ext(base))
			if b, err := os.ReadFile(h.Path); err == nil {
				if t := htmlTitle(b); t != "" {
					name = t
				}
			}
			return name, "website", true, true
		default:
			return base, "artifact", true, true
		}
	}
	if h.Text != "" {
		text := strings.Join(strings.Fields(h.Text), " ")
		r := []rune(text)
		if len(r) > 40 {
			text = string(r[:40]) + "…"
		}
		if text == "" {
			text = "Text"
		}
		return text, "artifact", false, true
	}
	if h.Redirect != "" {
		mount := h.Mount
		if mount == "" || mount == "/" {
			mount = "/"
		}
		return mount, "artifact", false, true
	}
	return "", "", false, false
}

// removeServeHandlerFromConfig deletes exactly one handler from cfg in place.
// It returns gone=true when the handler is already missing or has changed
// since discovery (so the old item ID no longer refers to it).
func removeServeHandlerFromConfig(cfg map[string]any, hostPort, mount, wantHash string) (gone bool, err error) {
	web, ok := asMap(cfg["Web"])
	if !ok {
		return true, nil
	}
	hostCfg, ok := asMap(web[hostPort])
	if !ok {
		return true, nil
	}
	handlers, ok := asMap(hostCfg["Handlers"])
	if !ok {
		return true, nil
	}
	hv, ok := handlers[mount]
	if !ok {
		return true, nil
	}
	hm, ok := asMap(hv)
	if !ok {
		return true, nil
	}
	proxy, path, text, redirect := handlerFields(hm)
	h := serveHandler{HostPort: hostPort, Mount: mount, Path: path, Text: text, Redirect: redirect, Proxy: proxy}
	if serveHandlerHash(h) != wantHash {
		return true, nil
	}
	delete(handlers, mount)
	if len(handlers) > 0 {
		return false, nil
	}
	delete(web, hostPort)
	if len(web) == 0 {
		delete(cfg, "Web")
	}
	if funnel, ok := asMap(cfg["AllowFunnel"]); ok {
		delete(funnel, hostPort)
		if len(funnel) == 0 {
			delete(cfg, "AllowFunnel")
		}
	}
	// Remove the TCP port only when no remaining Web entry uses it.
	_, portText, err := net.SplitHostPort(hostPort)
	if err == nil {
		used := false
		if w, ok := asMap(cfg["Web"]); ok {
			for hp := range w {
				if _, p, err := net.SplitHostPort(hp); err == nil && p == portText {
					used = true
					break
				}
			}
		}
		if !used {
			if tcp, ok := asMap(cfg["TCP"]); ok {
				delete(tcp, portText)
				if len(tcp) == 0 {
					delete(cfg, "TCP")
				}
			}
		}
	}
	return false, nil
}

func removeServeHandler(ctx context.Context, api *LocalAPI, hostPort, mount, wantHash string) error {
	cfg, etag, err := api.ServeConfig(ctx)
	if err != nil {
		return err
	}
	gone, err := removeServeHandlerFromConfig(cfg, hostPort, mount, wantHash)
	if err != nil {
		return err
	}
	if gone {
		return errGone
	}
	if err := api.SetServeConfig(ctx, cfg, etag); err != nil {
		return err
	}
	return nil
}

func serveTargetDesc(hostPort, mount string) string {
	if mount == "" {
		mount = "/"
	}
	if !strings.HasPrefix(mount, "/") {
		mount = "/" + mount
	}
	return fmt.Sprintf("%s on %s", mount, hostPort)
}
