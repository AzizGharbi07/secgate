package dashboard

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AzizGharbi07/secgate/internal/model"
	"github.com/AzizGharbi07/secgate/internal/storage"
)

func TestDashboardEndpointsAndMetrics(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "secgate.db")
	rw, err := storage.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	rep := &model.ScanReport{
		ID:           "scan-dash-1",
		Version:      "0.4.0",
		Target:       "examples/vulnerable-sample",
		StartedAt:    time.Now().UTC(),
		FinishedAt:   time.Now().UTC(),
		DurationMs:   25,
		FilesScanned: 3,
		Scanners:     []model.ScannerType{model.ScannerSecrets, model.ScannerContainer},
		FailOn:       model.SeverityHigh,
		Findings: []model.Finding{
			{
				Fingerprint: "aaaabbbbccccdddd",
				RuleID:      "CNT-001",
				Scanner:     model.ScannerContainer,
				Severity:    model.SeverityHigh,
				Title:       "Container Runs as Root",
				Message:     "Missing non-root USER",
				FilePath:    "Dockerfile",
				StartLine:   1,
				EndLine:     1,
			},
		},
	}
	rep.ComputeSummary()
	if err := rw.SaveScan(ctx, rep); err != nil {
		t.Fatal(err)
	}
	_ = rw.Close()

	ro, err := storage.OpenReadOnly(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()

	srv := httptest.NewServer(NewServer(ro, slog.New(slog.NewJSONHandler(io.Discard, nil))).Handler())
	defer srv.Close()

	check := func(path string, wantCode int, wantSubstr string) {
		t.Helper()
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s failed: %v", path, err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != wantCode {
			t.Fatalf("GET %s status=%d want=%d body=%s", path, resp.StatusCode, wantCode, string(body))
		}
		if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("missing nosniff header on %s", path)
		}
		if !strings.Contains(string(body), wantSubstr) {
			t.Fatalf("GET %s body missing %q: %s", path, wantSubstr, string(body))
		}
	}

	check("/", http.StatusOK, "secgate")
	check("/healthz", http.StatusOK, `"ok"`)
	check("/api/v1/rules", http.StatusOK, `"SEC-001"`)
	check("/api/v1/scans", http.StatusOK, `"scan-dash-1"`)
	check("/api/v1/scans/scan-dash-1", http.StatusOK, `"examples/vulnerable-sample"`)
	check("/api/v1/scans/scan-dash-1/findings?severity=HIGH", http.StatusOK, `"CNT-001"`)
	check("/api/v1/scans/scan-dash-1/sarif", http.StatusOK, `"2.1.0"`)
	check("/metrics", http.StatusOK, `secgate_findings_total{scanner="container",severity="HIGH"} 1`)
	check("/api/v1/scans/does-not-exist", http.StatusNotFound, "not found")
}
