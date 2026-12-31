package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// errConflict means the Tailscale Serve config changed while we were editing it.
var errConflict = errors.New("tailscale serve config changed")

// LocalAPI talks to tailscaled over its unix socket.
type LocalAPI struct {
	socket string
	client *http.Client
}

func NewLocalAPI(socket string) *LocalAPI {
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socket)
		},
		DisableKeepAlives: true,
	}
	return &LocalAPI{
		socket: socket,
		client: &http.Client{Transport: tr, Timeout: 5 * time.Second},
	}
}

type TSStatus struct {
	BackendState   string            `json:"BackendState"`
	MagicDNSSuffix string            `json:"MagicDNSSuffix"`
	CertDomains    []string          `json:"CertDomains"`
	TailscaleIPs   []string          `json:"TailscaleIPs"`
	Self           TSNode            `json:"Self"`
	CurrentTailnet TSCurrentTailnet  `json:"CurrentTailnet"`
	User           map[string]TSUser `json:"User"`
}

type TSNode struct {
	HostName     string   `json:"HostName"`
	DNSName      string   `json:"DNSName"`
	TailscaleIPs []string `json:"TailscaleIPs"`
	UserID       int64    `json:"UserID"`
}

type TSCurrentTailnet struct {
	Name            string `json:"Name"`
	MagicDNSSuffix  string `json:"MagicDNSSuffix"`
	MagicDNSEnabled bool   `json:"MagicDNSEnabled"`
}

type TSUser struct {
	ID          int64  `json:"ID"`
	LoginName   string `json:"LoginName"`
	DisplayName string `json:"DisplayName"`
}

type Whois struct {
	UserProfile TSUser `json:"UserProfile"`
}

// FQDN returns this node's MagicDNS name without the trailing dot.
func (s *TSStatus) FQDN() string {
	name := strings.TrimSuffix(s.Self.DNSName, ".")
	if name != "" {
		return name
	}
	host := s.Self.HostName
	suffix := strings.TrimPrefix(strings.TrimSpace(s.MagicDNSSuffix), ".")
	if suffix == "" {
		suffix = strings.TrimPrefix(strings.TrimSpace(s.CurrentTailnet.MagicDNSSuffix), ".")
	}
	if host != "" && suffix != "" {
		return host + "." + suffix
	}
	return host
}

func (l *LocalAPI) get(ctx context.Context, path string, out any) (http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local-tailscaled.sock"+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := l.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return resp.Header, fmt.Errorf("tailscale localapi %s: %s: %s", path, resp.Status, strings.TrimSpace(string(body)))
	}
	if out != nil {
		if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out); err != nil {
			return resp.Header, fmt.Errorf("tailscale localapi %s: %w", path, err)
		}
	}
	return resp.Header, nil
}

func (l *LocalAPI) Status(ctx context.Context) (*TSStatus, error) {
	var st TSStatus
	if _, err := l.get(ctx, "/localapi/v0/status", &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func (l *LocalAPI) Whois(ctx context.Context, ip string) (*Whois, error) {
	var w Whois
	path := "/localapi/v0/whois?addr=" + url.QueryEscape(ip)
	if _, err := l.get(ctx, path, &w); err != nil {
		return nil, err
	}
	return &w, nil
}

// ServeConfig returns the current ServeConfig as a generic map so unknown
// fields survive our read-modify-write cycle untouched, plus its ETag.
func (l *LocalAPI) ServeConfig(ctx context.Context) (map[string]any, string, error) {
	var cfg map[string]any
	h, err := l.get(ctx, "/localapi/v0/serve-config", &cfg)
	if err != nil {
		return nil, "", err
	}
	if cfg == nil {
		cfg = map[string]any{}
	}
	return cfg, h.Get("Etag"), nil
}

func (l *LocalAPI) SetServeConfig(ctx context.Context, cfg map[string]any, etag string) error {
	body, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://local-tailscaled.sock/localapi/v0/serve-config", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if etag != "" {
		req.Header.Set("If-Match", etag)
	}
	resp, err := l.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusPreconditionFailed {
		return errConflict
	}
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("tailscale serve-config write: %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	return nil
}
