package bench

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AzizGharbi07/secgate/internal/model"
	"github.com/AzizGharbi07/secgate/internal/report"
	"github.com/AzizGharbi07/secgate/internal/scanner/container"
	"github.com/AzizGharbi07/secgate/internal/scanner/secrets"
	"github.com/AzizGharbi07/secgate/internal/walker"
)

func buildSyntheticRepo(b *testing.B, fileCount int) (string, int64) {
	b.Helper()
	dir := b.TempDir()
	var totalBytes int64
	padding := strings.Repeat("# clean configuration line with non-secret application setting\n", 120) // ~7.5 KiB/file

	for i := 0; i < fileCount; i++ {
		var name, body string
		switch i % 10 {
		case 0:
			name = fmt.Sprintf("svc-%03d/Dockerfile", i)
			body = "FROM alpine:3.21\nUSER 65532:65532\n" + padding
		case 1:
			name = fmt.Sprintf("svc-%03d/docker-compose.yml", i)
			body = "services:\n  app:\n    image: nginx:1.27-alpine\n" + padding
		case 2:
			name = fmt.Sprintf("svc-%03d/settings.env", i)
			body = "APP_ENV=production\nSERVICE_PASSWORD=\"DemoBench_" + fmt.Sprintf("%04d", i) + "_Key!\"\n" + padding
		default:
			name = fmt.Sprintf("svc-%03d/module.go", i)
			body = "package svc\n// synthetic benchmark source file\n" + padding
		}
		full := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			b.Fatal(err)
		}
		totalBytes += int64(len(body))
	}
	return dir, totalBytes
}

func BenchmarkWorkerPoolScaling(b *testing.B) {
	const fileCount = 200
	dir, totalBytes := buildSyntheticRepo(b, fileCount)
	secSc := secrets.New(4.5, nil)
	cntSc := container.New(nil)

	for _, workers := range []int{1, 2, 4, 8} {
		b.Run(fmt.Sprintf("workers=%d", workers), func(b *testing.B) {
			b.SetBytes(totalBytes)
			b.ResetTimer()
			var lastElapsed time.Duration
			for i := 0; i < b.N; i++ {
				t0 := time.Now()
				res, err := walker.Run(context.Background(), walker.Options{
					Root:         dir,
					Workers:      workers,
					MaxFileBytes: 2 * 1024 * 1024,
				}, secSc, cntSc)
				lastElapsed = time.Since(t0)
				if err != nil {
					b.Fatal(err)
				}
				if res.FilesScanned != fileCount {
					b.Fatalf("expected %d files scanned, got %d", fileCount, res.FilesScanned)
				}
			}
			sec := lastElapsed.Seconds()
			if sec > 0 {
				b.ReportMetric(float64(fileCount)/sec, "files/s")
			}
		})
	}
}

func BenchmarkSARIFRender(b *testing.B) {
	findings := make([]model.Finding, 0, 200)
	for i := 0; i < 200; i++ {
		findings = append(findings, model.Finding{
			Fingerprint: fmt.Sprintf("%016x", i),
			RuleID:      "SEC-005",
			Scanner:     model.ScannerSecrets,
			Severity:    model.SeverityHigh,
			Title:       "Generic Hardcoded Secret Assignment",
			Message:     "Detected hardcoded credential: Demo****...****Key!",
			FilePath:    fmt.Sprintf("svc-%03d/settings.env", i),
			StartLine:   2,
			EndLine:     2,
			CWE:         "CWE-798",
		})
	}
	rep := &model.ScanReport{
		ID:           "bench-sarif",
		Version:      "1.0.0",
		Target:       "synthetic-200",
		StartedAt:    time.Now().UTC(),
		FinishedAt:   time.Now().UTC(),
		FilesScanned: 200,
		Scanners:     []model.ScannerType{model.ScannerSecrets, model.ScannerContainer},
		FailOn:       model.SeverityHigh,
		Findings:     findings,
	}
	rep.ComputeSummary()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, err := report.RenderSARIF(rep)
		if err != nil {
			b.Fatal(err)
		}
		b.SetBytes(int64(len(out)))
	}
}
