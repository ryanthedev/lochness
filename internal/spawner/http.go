package spawner

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"time"
)

//go:embed web/index.html
var portalHTML []byte

// Handler returns the HTTP handler serving the embedded mobile portal and JSON API.
func (m *Manager) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(portalHTML) // drop: HTTP client write error cannot be reported in response
	})
	mux.HandleFunc("GET /api/state", m.handleState)
	mux.HandleFunc("POST /api/launch", m.handleLaunch)
	mux.HandleFunc("POST /api/instances/{id}/extend", m.handleExtend)
	mux.HandleFunc("DELETE /api/instances/{id}", m.handleDestroy)
	return mux
}

func (m *Manager) handleState(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"providers":     m.Providers(),
		"instances":     m.Instances(),
		"max_instances": m.MaxInstances(),
	})
}

func (m *Manager) handleLaunch(w http.ResponseWriter, r *http.Request) {
	if !isJSONContentType(r) {
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	var req struct {
		Provider string `json:"provider"`
		Region   string `json:"region"`
		TTL      string `json:"ttl"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}
	var ttl time.Duration
	if req.TTL != "" {
		var err error
		ttl, err = time.ParseDuration(req.TTL)
		if err != nil {
			http.Error(w, "invalid ttl: "+err.Error(), http.StatusBadRequest)
			return
		}
	}
	inst, err := m.Launch(req.Provider, req.Region, ttl)
	if err != nil {
		m.logf("spawner: http launch from %s (%q/%q) failed: %v", r.RemoteAddr, req.Provider, req.Region, err)
		writeErr(w, err)
		return
	}
	m.logf("spawner: launch %q requested by %s (%s/%s, ttl %v)", inst.Hostname, r.RemoteAddr, inst.Provider, inst.Region, inst.ExpiresAt.Sub(inst.CreatedAt).Round(time.Second))
	writeJSON(w, http.StatusAccepted, inst)
}

func (m *Manager) handleExtend(w http.ResponseWriter, r *http.Request) {
	if !isJSONContentType(r) {
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	id := r.PathValue("id")
	var req struct {
		Delta string `json:"delta"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}
	delta := time.Hour
	if req.Delta != "" {
		var err error
		delta, err = time.ParseDuration(req.Delta)
		if err != nil {
			http.Error(w, "invalid delta: "+err.Error(), http.StatusBadRequest)
			return
		}
	}
	inst, err := m.Extend(id, delta)
	if err != nil {
		m.logf("spawner: http extend %q from %s failed: %v", id, r.RemoteAddr, err)
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, inst)
}

func (m *Manager) handleDestroy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := m.Destroy(ctx, id); err != nil {
		m.logf("spawner: http destroy %q from %s failed: %v", id, r.RemoteAddr, err)
		writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func isJSONContentType(r *http.Request) bool {
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	return err == nil && mt == "application/json"
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v) // drop: HTTP client write error cannot be reported in response
}

func writeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrCapacity):
		http.Error(w, err.Error(), http.StatusTooManyRequests)
	case errors.Is(err, ErrNotFound):
		http.Error(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, ErrBadRequest), errors.Is(err, ErrNoProvider), errors.Is(err, ErrBadRegion):
		http.Error(w, err.Error(), http.StatusBadRequest)
	default:
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
