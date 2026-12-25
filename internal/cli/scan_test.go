package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/AzizGharbi07/secgate/internal/report"
)

func TestRunScanEndToEndAndBaseline(t *testing.T) {
	dir := t.TempDir()
	vulnDocker := "FROM alpine:latest\nUSER root\n"
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(vulnDocker), 0o600); err != nil {
		t.Fatal(err)
	}

	outDir := t.TempDir()
	sarifPath := filepath.Join(outDir, "secgate.sarif")
	htmlPath := filepath.Join(outDir, "secgate.html")
	jsonPath := filepath.Join(outDir, "secgate.json")
	dbPath := filepath.Join(outDir, "secgate.db")

	var out, errBuf bytes.Buffer
	code := Run([]string{
		"scan",
		"--scanners", "secrets,container",
		"--fail-on", "high",
		"--sarif", sarifPath,
		"--html", htmlPath,
		"--json", jsonPath,
		"--db", dbPath,
		dir,
	}, &out, &errBuf)
	if code != ExitBlocked {
		t.Fatalf("expected ExitBlocked (2), got %d (stderr=%s)", code, errBuf.String())
	}

	sarifBytes, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatalf("SARIF file missing: %v", err)
	}
	if err := report.ValidateSARIF(sarifBytes); err != nil {
		t.Fatalf("generated SARIF invalid: %v", err)
	}
	for _, p := range []string{htmlPath, jsonPath, dbPath} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected output file %s: %v", p, err)
		}
	}

	// Re-run with baseline suppressing prior findings -> should pass with ExitOK (0).
	out.Reset()
	errBuf.Reset()
	code = Run([]string{
		"scan",
		"--scanners", "secrets,container",
		"--fail-on", "high",
		"--baseline", jsonPath,
		dir,
	}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("expected ExitOK (0) with baseline, got %d (stderr=%s)", code, errBuf.String())
	}
}
