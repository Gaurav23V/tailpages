package main

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type authCacheEntry struct {
	allowed bool
	exp     time.Time
}

type authorizer struct {
	api        *LocalAPI
	mu         sync.Mutex
	cache      map[string]authCacheEntry
	ownerID    int64
	ownerLogin string
	ownerAt    time.Time
}

func newAuthorizer(api *LocalAPI) *authorizer {
	return &authorizer{api: api, cache: make(map[string]authCacheEntry)}
}

// IsOwner allows only devices belonging to the tailnet's owner user.
func (a *authorizer) IsOwner(ctx context.Context, ip string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	if c, ok := a.cache[ip]; ok && now.Before(c.exp) {
		return c.allowed
	}
	if a.ownerAt.IsZero() || now.Sub(a.ownerAt) > 5*time.Minute {
		if st, err := a.api.Status(ctx); err == nil {
			a.ownerID = st.Self.UserID
			a.ownerLogin = st.CurrentTailnet.Name
			a.ownerAt = now
		}
	}
	allowed := false
	if w, err := a.api.Whois(ctx, ip); err == nil {
		if a.ownerID != 0 {
			allowed = w.UserProfile.ID == a.ownerID
		} else if a.ownerLogin != "" {
			allowed = strings.EqualFold(w.UserProfile.LoginName, a.ownerLogin)
		}
	}
	ttl := 30 * time.Second
	if !allowed {
		ttl = 15 * time.Second
	}
	a.cache[ip] = authCacheEntry{allowed: allowed, exp: now.Add(ttl)}
	return allowed
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return ""
	}
	return ip.String()
}

// validCSRF protects the stop endpoint from cross-site browser requests.
func validCSRF(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if !strings.HasPrefix(ct, "application/json") {
		return false
	}
	if r.Header.Get("X-Tailpages") != "1" {
		return false
	}
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			return false
		}
	}
	return true
}
