package dashboard

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/AzizGharbi07/secgate/internal/model"
	"github.com/AzizGharbi07/secgate/internal/rules"
	"github.com/AzizGharbi07/secgate/internal/storage"
)

//go:embed web/*
var webFS embed.FS

// Server serves the read-only secgate security dashboard, REST API, and Prometheus metrics.
type Server struct {
	store  *storage.ReadOnlyStore
	logger *slog.Logger
	mux    *http.ServeMux

	mu       sync.Mutex
	requests map[string]int64
}

// NewServer constructs a dashboard HTTP server backed by a read-only SQLite store.
func NewServer(store *storage.ReadOnlyStore, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{
		store:    store,
		logger:   logger,
		mux:      http.NewServeMux(),
		requests: make(map[string]int64),
	}
	s.routes()
	return s
}

// Handler returns the wrapped http.Handler with security headers, logging, and request metrics.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		s.mux.ServeHTTP(rec, r)

		key := fmt.Sprintf("%s|%d", normalizeMetricPath(r.URL.Path), rec.status)
		s.mu.Lock()
		s.requests[key]++
		s.mu.Unlock()

		s.logger.Info("http request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}

func (s *Server) routes() {
	sub, err := fs.Sub(webFS, "web")
	if err == nil {
		s.mux.Handle("GET /", http.FileServer(http.FS(sub)))
	}
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /metrics", s.handleMetrics)
	s.mux.HandleFunc("GET /api/v1/rules", s.handleRules)
	s.mux.HandleFunc("GET /api/v1/scans", s.handleListScans)
	s.mux.HandleFunc("GET /api/v1/scans/{id}", s.handleGetScan)
	s.mux.HandleFunc("GET /api/v1/scans/{id}/findings", s.handleListFindings)
	s.mux.HandleFunc("GET /api/v1/scans/{id}/sarif", s.handleGetSARIF)
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleRules(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, rules.All())
}

func (s *Server) handleListScans(w http.ResponseWriter, r *http.Request) {
	scans, err := s.store.ListScans(r.Context(), 50)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if scans == nil {
		scans = []storage.ScanRecord{}
	}
	writeJSON(w, http.StatusOK, scans)
}

func (s *Server) handleGetScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, found, err := s.store.GetScan(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "scan not found"})
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleListFindings(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	q := r.URL.Query()
	findings, err := s.store.ListFindings(r.Context(), id, q.Get("severity"), q.Get("scanner"), q.Get("q"))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, findings)
}

func (s *Server) handleGetSARIF(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sarif, found, err := s.store.GetScanSARIF(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "scan not found"})
		return
	}
	w.Header().Set("Content-Type", "application/sarif+json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.sarif"`, id))
	_, _ = w.Write(sarif)
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	scans, err := s.store.ListScans(r.Context(), 100)
	if err != nil {
		http.Error(w, "metrics error", http.StatusInternalServerError)
		return
	}

	var b strings.Builder
	b.WriteString("# HELP secgate_up Indicates the secgate dashboard server is running.\n")
	b.WriteString("# TYPE secgate_up gauge\n")
	b.WriteString("secgate_up 1\n")

	b.WriteString("# HELP secgate_scans_total Total number of persisted scans.\n")
	b.WriteString("# TYPE secgate_scans_total gauge\n")
	fmt.Fprintf(&b, "secgate_scans_total %d\n", len(scans))

	var latestDur float64
	byScannerSev := map[string]int{}
	if len(scans) > 0 {
		latestDur = float64(scans[0].DurationMs) / 1000.0
		if findings, fErr := s.store.ListFindings(r.Context(), scans[0].ID, "", "", ""); fErr == nil {
			for _, f := range findings {
				key := fmt.Sprintf("%s|%s", f.Scanner, f.Severity)
				byScannerSev[key]++
			}
		}
	}

	b.WriteString("# HELP secgate_latest_scan_duration_seconds Duration of the most recent scan.\n")
	b.WriteString("# TYPE secgate_latest_scan_duration_seconds gauge\n")
	fmt.Fprintf(&b, "secgate_latest_scan_duration_seconds %.4f\n", latestDur)

	b.WriteString("# HELP secgate_findings_total Findings in the latest scan by scanner and severity.\n")
	b.WriteString("# TYPE secgate_findings_total gauge\n")
	for _, sc := range []model.ScannerType{model.ScannerSecrets, model.ScannerContainer, model.ScannerOpenAPI} {
		for _, sev := range []model.Severity{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityInfo} {
			fmt.Fprintf(&b, "secgate_findings_total{scanner=%q,severity=%q} %d\n", sc, sev, byScannerSev[fmt.Sprintf("%s|%s", sc, sev)])
		}
	}

	b.WriteString("# HELP secgate_http_requests_total Total HTTP requests served by path and status.\n")
	b.WriteString("# TYPE secgate_http_requests_total counter\n")
	s.mu.Lock()
	keys := make([]string, 0, len(s.requests))
	for k := range s.requests {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts := strings.SplitN(k, "|", 2)
		fmt.Fprintf(&b, "secgate_http_requests_total{path=%q,status=%q} %d\n", parts[0], parts[1], s.requests[k])
	}
	s.mu.Unlock()

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}

func normalizeMetricPath(p string) string {
	switch {
	case strings.HasPrefix(p, "/api/v1/scans/") && strings.HasSuffix(p, "/findings"):
		return "/api/v1/scans/{id}/findings"
	case strings.HasPrefix(p, "/api/v1/scans/") && strings.HasSuffix(p, "/sarif"):
		return "/api/v1/scans/{id}/sarif"
	case strings.HasPrefix(p, "/api/v1/scans/"):
		return "/api/v1/scans/{id}"
	default:
		return p
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}
