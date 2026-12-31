package main

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

const (
	kindWebsite  = "website"
	kindPDF      = "pdf"
	kindArtifact = "artifact"

	tagDirect = "Direct"
	tagServe  = "Tailscale Serve"
	tagFunnel = "Funnel"

	stopLabelService = "Stop service"
	stopLabelShare   = "Remove share"
)

type Item struct {
	ID         string `json:"id"`
	Title      string `json:"title"`
	Kind       string `json:"kind"`
	URL        string `json:"url"`
	DisplayURL string `json:"displayUrl"`
	Tag        string `json:"tag"`
	StopLabel  string `json:"stopLabel"`
	StopText   string `json:"stopText"`
}

type stopTarget struct {
	Kind        string // "process" or "serve"
	PID         int
	StartTime   uint64
	Unit        string
	HostPort    string
	Mount       string
	HandlerHash string
}

type itemEntry struct {
	Item
	Target   stopTarget
	StopKey  string
	Port     int
	ProcName string
}

type snapshot struct {
	Items   []Item
	entries map[string]*itemEntry
	Node    string
	Domain  string
}

type serveBinding struct {
	handler   serveHandler
	publicURL string
	tag       string
	target    probeTarget
}

type serviceDraft struct {
	pid           int
	start         uint64
	port          int
	comm          string
	unit          string
	directTargets []probeTarget
	serve         *serveBinding
}

type Discovery struct {
	api      *LocalAPI
	prober   *prober
	ownPID   int
	ownUnit  string
	uid      uint32
	pingHost string
	logf     func(string, ...any)
}

func NewDiscovery(api *LocalAPI, uid uint32) *Discovery {
	return &Discovery{
		api:     api,
		prober:  newProber(),
		ownPID:  ownPIDValue(),
		ownUnit: ownUnitName(),
		uid:     uid,
	}
}

func (d *Discovery) Discover(ctx context.Context) (*snapshot, error) {
	st, err := d.api.Status(ctx)
	if err != nil {
		return nil, err
	}
	fqdn := st.FQDN()
	tailIPs := make(map[string]bool)
	for _, ip := range append(append([]string{}, st.TailscaleIPs...), st.Self.TailscaleIPs...) {
		if ip = strings.TrimSpace(ip); ip != "" {
			tailIPs[ip] = true
		}
	}

	listeners, err := scanListeners(d.uid)
	if err != nil {
		return nil, err
	}

	all := make([]listener, 0, len(listeners))
	for _, l := range listeners {
		if l.PID <= 0 || l.PID == d.ownPID {
			continue
		}
		if l.Unit != "" && d.ownUnit != "" && l.Unit == d.ownUnit {
			continue
		}
		all = append(all, l)
	}

	services := make(map[string]*serviceDraft)
	for i := range all {
		l := all[i]
		if !bindExposed(l.Bind, tailIPs) {
			continue
		}
		key := fmt.Sprintf("%d:%d", l.PID, l.Port)
		if _, ok := services[key]; ok {
			continue
		}
		services[key] = &serviceDraft{
			pid:           l.PID,
			start:         l.StartTime,
			port:          l.Port,
			comm:          l.Comm,
			unit:          l.Unit,
			directTargets: directProbeTargets(l, fqdn),
		}
	}

	var staticEntries []*itemEntry
	seenStatic := make(map[string]bool)

	if cfg, _, cfgErr := d.api.ServeConfig(ctx); cfgErr == nil {
		handlers := parseServeEntries(cfg)
		for _, h := range handlers {
			if h.Proxy != "" {
				pt := parseProxyTarget(h.Proxy)
				if !pt.OK {
					continue
				}
				l := matchProxyListener(all, pt, tailIPs, fqdn, st.Self.HostName)
				if l == nil {
					continue
				}
				key := fmt.Sprintf("%d:%d", l.PID, l.Port)
				dr := services[key]
				if dr == nil {
					dr = &serviceDraft{
						pid:   l.PID,
						start: l.StartTime,
						port:  l.Port,
						comm:  l.Comm,
						unit:  l.Unit,
					}
					services[key] = dr
				}
				pub := publicURL(h)
				tag := tagServe
				if h.Funnel {
					tag = tagFunnel
				}
				hostHeader := helperHostPort(h.Host, strconv.Itoa(h.Port), h.Scheme)
				b := &serveBinding{
					handler:   h,
					publicURL: pub,
					tag:       tag,
					target: probeTarget{
						Scheme:     pt.Scheme,
						Addr:       net.JoinHostPort(pt.Host, strconv.Itoa(pt.Port)),
						HostHeader: hostHeader,
						Insecure:   pt.Insecure,
					},
				}
				if dr.serve == nil || pub < dr.serve.publicURL {
					dr.serve = b
				}
				continue
			}

			// Static/Text/Redirect handler served directly by tailscaled.
			if h.Foreground {
				// Foreground sessions are managed by the CLI process; removing
				// their handler through the persistent config is not possible.
				continue
			}
			title, kind, isFile, ok := staticServeMeta(h)
			if !ok {
				continue
			}
			hash := serveHandlerHash(h)
			id := makeID("serve", h.HostPort, h.Mount, hash)
			if seenStatic[id] {
				continue
			}
			seenStatic[id] = true
			pub := publicURL(h)
			tag := tagServe
			if h.Funnel {
				tag = tagFunnel
			}
			mountLabel := h.Mount
			if mountLabel == "" {
				mountLabel = "/"
			}
			if !strings.HasPrefix(mountLabel, "/") {
				mountLabel = "/" + mountLabel
			}
			stopText := fmt.Sprintf("Removes %s from Tailscale Serve.", mountLabel)
			if h.Path != "" && isFile {
				stopText = fmt.Sprintf("Removes %s from Tailscale Serve. The file stays on disk.", mountLabel)
			}
			e := &itemEntry{
				Item: Item{
					ID:         id,
					Title:      title,
					Kind:       kind,
					URL:        pub,
					DisplayURL: displayURL(pub),
					Tag:        tag,
					StopLabel:  stopLabelShare,
					StopText:   stopText,
				},
				Target: stopTarget{
					Kind:        "serve",
					HostPort:    h.HostPort,
					Mount:       h.Mount,
					HandlerHash: hash,
				},
				StopKey: "serve:" + h.HostPort + ":" + h.Mount,
			}
			staticEntries = append(staticEntries, e)
		}
	} else if d.logf != nil {
		d.logf("serve config unavailable: %v", cfgErr)
	}

	entries := make([]*itemEntry, 0, len(services)+len(staticEntries))
	for _, dr := range services {
		targets := append([]probeTarget{}, dr.directTargets...)
		if dr.serve != nil {
			targets = append(targets, dr.serve.target)
		}
		key := fmt.Sprintf("svc:%d:%d:%d", dr.pid, dr.start, dr.port)
		res, ok := d.prober.Probe(ctx, key, targets)
		if !ok {
			continue
		}
		title := res.Title
		if title == "" {
			title = dr.comm
			if title == "" {
				title = fmt.Sprintf("port %d", dr.port)
			}
		}
		kind := res.Kind
		if kind == "" {
			kind = kindArtifact
		}
		url := ""
		tag := tagDirect
		if dr.serve != nil {
			url = dr.serve.publicURL
			tag = dr.serve.tag
		} else {
			scheme := res.Scheme
			if scheme == "" {
				scheme = "http"
			}
			url = directURL(scheme, fqdn, dr.port)
		}
		id := makeID("listener", strconv.Itoa(dr.pid), strconv.FormatUint(dr.start, 10), strconv.Itoa(dr.port))
		e := &itemEntry{
			Item: Item{
				ID:         id,
				Title:      title,
				Kind:       kind,
				URL:        url,
				DisplayURL: displayURL(url),
				Tag:        tag,
				StopLabel:  stopLabelService,
			},
			Target: stopTarget{
				Kind:      "process",
				PID:       dr.pid,
				StartTime: dr.start,
				Unit:      dr.unit,
			},
			StopKey:  fmt.Sprintf("pid:%d", dr.pid),
			Port:     dr.port,
			ProcName: dr.comm,
		}
		entries = append(entries, e)
	}
	entries = append(entries, staticEntries...)

	counts := make(map[string]int)
	for _, e := range entries {
		counts[e.StopKey]++
	}
	for _, e := range entries {
		if e.Target.Kind != "process" {
			continue
		}
		others := counts[e.StopKey] - 1
		name := e.Target.Unit
		if name == "" {
			name = e.ProcName
		}
		if name == "" {
			name = "the service"
		}
		switch {
		case others > 0:
			e.StopText = fmt.Sprintf("Stops %s and closes %d other %s. Nothing else changes.", name, others, pluralTab(others))
		case e.Target.Unit != "":
			e.StopText = fmt.Sprintf("Stops %s. Nothing else changes.", name)
		default:
			e.StopText = fmt.Sprintf("Stops %s on port %d. Nothing else changes.", name, e.Port)
		}
	}

	rank := map[string]int{kindWebsite: 0, kindPDF: 1, kindArtifact: 2}
	sort.SliceStable(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if rank[a.Kind] != rank[b.Kind] {
			return rank[a.Kind] < rank[b.Kind]
		}
		ta, tb := strings.ToLower(a.Title), strings.ToLower(b.Title)
		if ta != tb {
			return ta < tb
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.URL < b.URL
	})

	snap := &snapshot{
		Items:   make([]Item, 0, len(entries)),
		entries: make(map[string]*itemEntry, len(entries)),
		Node:    st.Self.HostName,
		Domain:  fqdn,
	}
	for _, e := range entries {
		snap.Items = append(snap.Items, e.Item)
		snap.entries[e.Item.ID] = e
	}
	return snap, nil
}

func pluralTab(n int) string {
	if n == 1 {
		return "tab"
	}
	return "tabs"
}

func bindExposed(ip net.IP, tailIPs map[string]bool) bool {
	if ip == nil {
		return false
	}
	if ip.IsUnspecified() {
		return true
	}
	if ip.IsLoopback() {
		return false
	}
	return tailIPs[ip.String()]
}

func directProbeTargets(l listener, fqdn string) []probeTarget {
	ip := l.Bind
	if ip.IsUnspecified() {
		if l.Family == 6 {
			ip = net.IPv6loopback
		} else {
			ip = net.IPv4(127, 0, 0, 1)
		}
	}
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(l.Port))
	host := fqdn
	if host == "" {
		host = "localhost"
	}
	if l.Port != 80 {
		host = net.JoinHostPort(host, strconv.Itoa(l.Port))
	}
	return []probeTarget{
		{Scheme: "http", Addr: addr, HostHeader: host},
		{Scheme: "https", Addr: addr, HostHeader: host, Insecure: true},
	}
}

func directURL(scheme, fqdn string, port int) string {
	if fqdn == "" {
		fqdn = "localhost"
	}
	host := fqdn
	if !((scheme == "http" && port == 80) || (scheme == "https" && port == 443)) {
		host = net.JoinHostPort(fqdn, strconv.Itoa(port))
	}
	return scheme + "://" + host + "/"
}

func matchProxyListener(all []listener, pt proxyTarget, tailIPs map[string]bool, fqdn, hostName string) *listener {
	target := strings.ToLower(strings.TrimSuffix(pt.Host, "."))
	isLoopback := target == "localhost"
	isTailHost := target == strings.ToLower(fqdn) || target == strings.ToLower(hostName)
	ip := net.ParseIP(target)
	if ip != nil {
		if ip.IsLoopback() {
			isLoopback = true
		} else if tailIPs[ip.String()] {
			isTailHost = true
		} else {
			return nil
		}
	}
	if !isLoopback && !isTailHost {
		return nil
	}

	type candidate struct {
		l     *listener
		score int
	}
	var cands []candidate
	for i := range all {
		l := &all[i]
		if l.Port != pt.Port {
			continue
		}
		score := -1
		if isLoopback {
			switch {
			case ip != nil && l.Bind.Equal(ip):
				score = 0
			case l.Bind.IsLoopback():
				score = 1
			case l.Bind.IsUnspecified():
				score = 2
			}
		} else {
			switch {
			case ip != nil && l.Bind.Equal(ip):
				score = 0
			case l.Bind.IsUnspecified():
				score = 1
			case tailIPs[l.Bind.String()]:
				score = 2
			}
		}
		if score >= 0 {
			cands = append(cands, candidate{l: l, score: score})
		}
	}
	if len(cands) == 0 {
		return nil
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].score != cands[j].score {
			return cands[i].score < cands[j].score
		}
		if cands[i].l.PID != cands[j].l.PID {
			return cands[i].l.PID < cands[j].l.PID
		}
		return cands[i].l.Bind.String() < cands[j].l.Bind.String()
	})
	return cands[0].l
}
