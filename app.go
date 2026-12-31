package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"sync"
	"time"
)

type App struct {
	api        *LocalAPI
	discovery  *Discovery
	auth       *authorizer
	log        *log.Logger
	port       int
	discoverMu sync.Mutex
	snapMu     sync.RWMutex
	snap       *snapshot
}

func NewApp(api *LocalAPI, discovery *Discovery, logger *log.Logger, port int) *App {
	return &App{
		api:       api,
		discovery: discovery,
		auth:      newAuthorizer(api),
		log:       logger,
		port:      port,
	}
}

func (a *App) discover(ctx context.Context) (*snapshot, error) {
	a.discoverMu.Lock()
	defer a.discoverMu.Unlock()
	return a.discovery.Discover(ctx)
}

func (a *App) snapshot() *snapshot {
	a.snapMu.RLock()
	defer a.snapMu.RUnlock()
	return a.snap
}

func (a *App) setSnapshot(s *snapshot) {
	a.snapMu.Lock()
	a.snap = s
	a.snapMu.Unlock()
}

// Run refreshes discovery in the background until ctx is cancelled.
func (a *App) Run(ctx context.Context) {
	lastErr := ""
	refresh := func() {
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		snap, err := a.discover(cctx)
		if err != nil {
			if msg := err.Error(); msg != lastErr {
				a.log.Printf("discovery: %v", err)
				lastErr = msg
			}
			return
		}
		lastErr = ""
		a.setSnapshot(snap)
	}
	refresh()
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refresh()
		}
	}
}

type itemsResponse struct {
	Node   string `json:"node"`
	Domain string `json:"domain"`
	Items  []Item `json:"items"`
}

func (a *App) handleItems(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	snap := a.snapshot()
	resp := itemsResponse{Items: []Item{}}
	if snap != nil {
		resp.Node = snap.Node
		resp.Domain = snap.Domain
		resp.Items = snap.Items
	}
	writeJSON(w, http.StatusOK, resp)
}

type stopRequest struct {
	ID string `json:"id"`
}

func validItemID(id string) bool {
	if len(id) != 32 {
		return false
	}
	b, err := hex.DecodeString(id)
	return err == nil && len(b) == 16
}

func (a *App) handleStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !validCSRF(r) {
		writeJSONError(w, http.StatusBadRequest, "bad request")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var req stopRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !validItemID(req.ID) {
		writeJSONError(w, http.StatusBadRequest, "bad request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	snap, err := a.discover(ctx)
	if err != nil {
		a.log.Printf("discovery during stop: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "could not inspect services")
		return
	}
	entry, ok := snap.entries[req.ID]
	if !ok {
		writeJSON(w, http.StatusOK, map[string]string{"status": "gone"})
		return
	}
	ip := remoteIP(r)
	a.log.Printf("stop %q (%s) requested by %s", entry.Title, entry.Target.Kind, ip)
	err = executeStop(ctx, a.api, a.discovery.ownUnit, &entry.Target)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]string{"status": "stopped"})
	case errors.Is(err, errGone):
		writeJSON(w, http.StatusOK, map[string]string{"status": "gone"})
	case errors.Is(err, errConflict):
		writeJSONError(w, http.StatusConflict, "serve config changed, try again")
	default:
		a.log.Printf("stop %q failed: %v", entry.Title, err)
		writeJSONError(w, http.StatusInternalServerError, "could not stop service")
	}
	go func() {
		time.Sleep(150 * time.Millisecond)
		cctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if s, err := a.discover(cctx); err == nil {
			a.setSnapshot(s)
		}
	}()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
