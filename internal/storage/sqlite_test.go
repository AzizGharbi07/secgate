package storage

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/AzizGharbi07/secgate/internal/model"
)

func TestSQLiteMigrationsIdempotencyAndReadOnly(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "secgate.db")

	rw, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer rw.Close()

	rep := &model.ScanReport{
		ID:           "scan-001",
		Version:      "0.3.0",
		Target:       "demo",
		StartedAt:    time.Now().UTC(),
		FinishedAt:   time.Now().UTC(),
		DurationMs:   15,
		FilesScanned: 4,
		Scanners:     []model.ScannerType{model.ScannerSecrets},
		FailOn:       model.SeverityHigh,
		Findings: []model.Finding{
			{
				Fingerprint: "1111222233334444",
				RuleID:      "SEC-003",
				Scanner:     model.ScannerSecrets,
				Severity:    model.SeverityCritical,
				Title:       "GitHub Token",
				Message:     "Detected token: ghp_****...****1234",
				FilePath:    "ci.yml",
				StartLine:   10,
				EndLine:     10,
				CWE:         "CWE-798",
			},
		},
	}
	rep.ComputeSummary()

	// Save twice to verify idempotency.
	if err := rw.SaveScan(ctx, rep); err != nil {
		t.Fatalf("first SaveScan failed: %v", err)
	}
	if err := rw.SaveScan(ctx, rep); err != nil {
		t.Fatalf("second idempotent SaveScan failed: %v", err)
	}

	ro, err := OpenReadOnly(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenReadOnly failed: %v", err)
	}
	defer ro.Close()

	scans, err := ro.ListScans(ctx, 10)
	if err != nil || len(scans) != 1 {
		t.Fatalf("expected 1 scan, got %d (err=%v)", len(scans), err)
	}
	rec, found, err := ro.GetScan(ctx, "scan-001")
	if err != nil || !found || rec.Critical != 1 {
		t.Fatalf("GetScan mismatch: rec=%+v found=%v err=%v", rec, found, err)
	}
	findings, err := ro.ListFindings(ctx, "scan-001", "CRITICAL", "secrets", "ci.yml")
	if err != nil || len(findings) != 1 {
		t.Fatalf("ListFindings mismatch: len=%d err=%v", len(findings), err)
	}
	sarif, found, err := ro.GetScanSARIF(ctx, "scan-001")
	if err != nil || !found || len(sarif) == 0 {
		t.Fatalf("GetScanSARIF mismatch: found=%v len=%d err=%v", found, len(sarif), err)
	}

	// Verify read-only enforcement rejects writes.
	if err := ro.Exec(ctx, "DELETE FROM scans"); err == nil {
		t.Fatal("expected read-only SQLite connection to reject DELETE")
	}
}
