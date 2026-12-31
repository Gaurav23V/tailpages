package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"html"
	"io"
	"mime"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type probeTarget struct {
	Scheme     string // http or https
	Addr       string // host:port to dial
	HostHeader string // Host header / URL host
	Insecure   bool
}

type probeResult struct {
	Title  string
	Kind   string // website, pdf, artifact
	Size   int64
	Scheme string // scheme that answered
}

type probeCacheEntry struct {
	res probeResult
	ok  bool
	at  time.Time
}

type prober struct {
	mu    sync.Mutex
	cache map[string]probeCacheEntry
}

func newProber() *prober {
	return &prober{cache: make(map[string]probeCacheEntry)}
}

// Probe tries each target in order and caches both successes and failures.
func (p *prober) Probe(ctx context.Context, key string, targets []probeTarget) (probeResult, bool) {
	now := time.Now()
	p.mu.Lock()
	if c, ok := p.cache[key]; ok {
		ttl := 12 * time.Second
		if c.ok {
			ttl = 30 * time.Second
		}
		if now.Sub(c.at) < ttl {
			p.mu.Unlock()
			return c.res, c.ok
		}
	}
	p.mu.Unlock()

	var res probeResult
	ok := false
	for _, t := range targets {
		if r, yes := probeOne(ctx, t); yes {
			res = r
			ok = true
			break
		}
	}

	p.mu.Lock()
	p.cache[key] = probeCacheEntry{res: res, ok: ok, at: time.Now()}
	p.mu.Unlock()
	return res, ok
}

func probeOne(ctx context.Context, t probeTarget) (probeResult, bool) {
	if ctx.Err() != nil {
		return probeResult{}, false
	}
	cctx, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
	defer cancel()

	dialer := &net.Dialer{Timeout: 1200 * time.Millisecond}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", t.Addr)
		},
		TLSClientConfig:        &tls.Config{InsecureSkipVerify: true}, // probe only; never exposes this to clients
		DisableKeepAlives:      true,
		ResponseHeaderTimeout:  1400 * time.Millisecond,
		ExpectContinueTimeout:  100 * time.Millisecond,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 64 << 10,
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   1800 * time.Millisecond,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer tr.CloseIdleConnections()

	host := t.HostHeader
	if host == "" {
		host = t.Addr
	}
	rawURL := t.Scheme + "://" + host + "/"
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return probeResult{}, false
	}
	req.Header.Set("User-Agent", "tailpages/1")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/pdf;q=0.9,*/*;q=0.5")

	resp, err := client.Do(req)
	if err != nil {
		return probeResult{}, false
	}
	defer resp.Body.Close()

	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	isPDF := strings.Contains(ct, "pdf")
	isHTML := strings.Contains(ct, "html")
	ctCD := resp.Header.Get("Content-Disposition")

	var body []byte
	needBody := !isPDF && (isHTML || ct == "" || strings.Contains(ct, "octet-stream") || strings.Contains(ct, "text/plain"))
	if needBody {
		body, _ = io.ReadAll(io.LimitReader(resp.Body, 96<<10))
	}

	if !isPDF && bytes.HasPrefix(bytes.TrimSpace(body), []byte("%PDF")) {
		isPDF = true
		isHTML = false
	}
	if !isPDF && !isHTML && len(body) > 0 && looksLikeHTML(body) {
		isHTML = true
	}

	res := probeResult{Size: resp.ContentLength, Scheme: t.Scheme}
	switch {
	case isPDF:
		res.Kind = "pdf"
	case isHTML:
		res.Kind = "website"
	default:
		res.Kind = "artifact"
	}

	if isHTML {
		res.Title = htmlTitle(body)
		if resp.StatusCode >= 400 {
			lt := strings.ToLower(res.Title)
			if lt == "" || strings.Contains(lt, "not found") || strings.Contains(lt, "error") {
				res.Title = ""
			}
		}
	}
	if res.Title == "" && ctCD != "" {
		if _, params, err := mime.ParseMediaType(ctCD); err == nil {
			if fn := strings.TrimSpace(params["filename"]); fn != "" {
				res.Title = strings.TrimSuffix(fn, fileExt(fn))
			}
		}
	}
	return res, true
}

func fileExt(name string) string {
	i := strings.LastIndex(name, ".")
	if i <= 0 {
		return ""
	}
	return name[i:]
}

var (
	titleRE   = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	scriptRE  = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script>`)
	styleRE   = regexp.MustCompile(`(?is)<style\b[^>]*>.*?</style>`)
	commentRE = regexp.MustCompile(`(?s)<!--.*?-->`)
)

func htmlTitle(body []byte) string {
	body = scriptRE.ReplaceAll(body, nil)
	body = styleRE.ReplaceAll(body, nil)
	body = commentRE.ReplaceAll(body, nil)
	m := titleRE.FindSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	t := string(m[1])
	t = stripTags(t)
	t = html.UnescapeString(t)
	t = strings.Join(strings.Fields(t), " ")
	if utf8.RuneCountInString(t) > 90 {
		r := []rune(t)
		t = string(r[:90])
	}
	return t
}

func stripTags(s string) string {
	var b strings.Builder
	in := false
	for _, r := range s {
		switch r {
		case '<':
			in = true
		case '>':
			in = false
		default:
			if !in {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

func looksLikeHTML(b []byte) bool {
	head := bytes.ToLower(b)
	if len(head) > 2048 {
		head = head[:2048]
	}
	return bytes.Contains(head, []byte("<html")) || bytes.Contains(head, []byte("<!doctype html"))
}
