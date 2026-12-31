package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

func main() {
	logger := log.New(os.Stderr, "tailpages: ", log.LstdFlags)
	socket := os.Getenv("TAILSCALE_SOCKET")
	if socket == "" {
		socket = "/run/tailscale/tailscaled.sock"
	}
	port := 4173
	if s := os.Getenv("TAILPAGES_PORT"); s != "" {
		p, err := strconv.Atoi(s)
		if err != nil || p < 1 || p > 65535 {
			logger.Fatalf("invalid TAILPAGES_PORT %q", s)
		}
		port = p
	}

	api := NewLocalAPI(socket)
	disc := NewDiscovery(api, uint32(os.Getuid()))
	disc.logf = logger.Printf
	app := NewApp(api, disc, logger, port)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go app.Run(ctx)

	// Bind only to this machine's Tailscale IPv4 address.
	var ln net.Listener
	for {
		st, err := api.Status(ctx)
		if err == nil {
			if ip := tailscaleIPv4(st); ip != "" {
				addr := net.JoinHostPort(ip, strconv.Itoa(port))
				if l, lerr := net.Listen("tcp", addr); lerr == nil {
					ln = l
					logger.Printf("listening on http://%s/", net.JoinHostPort(st.FQDN(), strconv.Itoa(port)))
					break
				} else {
					logger.Printf("listen %s: %v (retrying)", addr, lerr)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}

	srv := &http.Server{
		Handler:           newHandler(app),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          logger,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()

	exitCode := 0
	select {
	case <-ctx.Done():
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Printf("server: %v", err)
			exitCode = 1
		}
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	os.Exit(exitCode)
}

func tailscaleIPv4(st *TSStatus) string {
	for _, ip := range append(append([]string{}, st.TailscaleIPs...), st.Self.TailscaleIPs...) {
		if p := net.ParseIP(ip); p != nil && p.To4() != nil {
			return ip
		}
	}
	return ""
}
