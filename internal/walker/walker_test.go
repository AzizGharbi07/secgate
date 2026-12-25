package walker

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/AzizGharbi07/secgate/internal/model"
)

type recordingScanner struct{}

func (recordingScanner) ScanFile(f File) []model.Finding {
	return []model.Finding{
		{
			Fingerprint: model.ComputeFingerprint("TEST-1", f.RelPath, 1, "abc"),
			RuleID:      "TEST-1",
			Scanner:     model.ScannerSecrets,
			Severity:    model.SeverityLow,
			FilePath:    f.RelPath,
			StartLine:   1,
		},
	}
}

func TestWalkerFiltersAndDeterminism(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel string, data []byte) {
		t.Helper()
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("a.go", []byte("package a\n"))
	mustWrite("sub/b.yml", []byte("k: v\n"))
	mustWrite("node_modules/pkg/index.js", []byte("skip\n"))
	mustWrite("testdata/fixture.txt", []byte("skip\n"))
	mustWrite("ignored.txt", []byte("skip\n"))
	mustWrite("binary.bin", []byte{0x01, 0x00, 0x02, 0x03})
	mustWrite(".secgateignore", []byte("ignored.txt\n"))

	res, err := Run(context.Background(), Options{
		Root:         dir,
		Workers:      4,
		MaxFileBytes: 1024 * 1024,
		ExcludePaths: []string{"testdata/**"},
	}, recordingScanner{})
	if err != nil {
		t.Fatalf("walker.Run failed: %v", err)
	}
	if res.FilesScanned != 3 { // .secgateignore, a.go, sub/b.yml
		t.Fatalf("expected 3 scanned files, got %d (findings: %+v)", res.FilesScanned, res.Findings)
	}
	if len(res.Findings) != 3 {
		t.Fatalf("expected 3 findings, got %d", len(res.Findings))
	}
	if res.Findings[0].FilePath != ".secgateignore" || res.Findings[1].FilePath != "a.go" || res.Findings[2].FilePath != "sub/b.yml" {
		t.Fatalf("findings not deterministically sorted: %+v", res.Findings)
	}
}
