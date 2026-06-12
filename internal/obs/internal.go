package obs

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
)

type Probe interface {
	Name() string
	Ping(context.Context) error
}

type InternalServer struct {
	server            *http.Server
	postgres          Probe
	clickhouse        Probe
	mitigationEnabled bool
}

func NewInternalServer(addr string, postgres Probe, clickhouse Probe, mitigationEnabled bool) *InternalServer {
	router := chi.NewRouter()
	s := &InternalServer{
		server: &http.Server{
			Addr:              addr,
			Handler:           router,
			ReadHeaderTimeout: 5 * time.Second,
		},
		postgres:          postgres,
		clickhouse:        clickhouse,
		mitigationEnabled: mitigationEnabled,
	}
	router.Get("/healthz", s.healthz)
	router.Get("/readyz", s.readyz)
	router.Get("/metrics", s.metricsPlaceholder)
	return s
}

func (s *InternalServer) ListenAndServe(ctx context.Context) error {
	errCh := make(chan error, 1)
	go func() {
		errCh <- s.server.ListenAndServe()
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-errCh:
		return err
	}
}

func (s *InternalServer) Shutdown(ctx context.Context) error {
	return s.server.Shutdown(ctx)
}

func (s *InternalServer) healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *InternalServer) readyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	checks := map[string]string{}
	status := http.StatusOK
	for _, probe := range []Probe{s.postgres, s.clickhouse} {
		if err := probe.Ping(ctx); err != nil {
			checks[probe.Name()] = err.Error()
			status = http.StatusServiceUnavailable
			continue
		}
		checks[probe.Name()] = "ok"
	}
	if s.mitigationEnabled {
		checks["bgp"] = "pending"
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, map[string]any{"status": http.StatusText(status), "checks": checks})
}

func (s *InternalServer) metricsPlaceholder(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	_, _ = w.Write([]byte("# Prometheus registry is wired in Phase 7.\n"))
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
