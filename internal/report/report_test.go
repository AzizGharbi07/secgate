package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/AzizGharbi07/secgate/internal/model"
)

func sampleReport() *model.ScanReport {
	r := &model.ScanReport{
		ID:           "scan-test-1",
		Version:      "0.3.0",
		Target:       ".",
		StartedAt:    time.Now().UTC(),
		FinishedAt:   time.Now().UTC(),
		DurationMs:   42,
		FilesScanned: 5,
		Scanners:     []model.ScannerType{model.ScannerSecrets, model.ScannerContainer},
		FailOn:       model.SeverityHigh,
		Findings: []model.Finding{
			{
				Fingerprint: "abcdef1234567890",
				RuleID:      "SEC-001",
				Scanner:     model.ScannerSecrets,
				Severity:    model.SeverityCritical,
				Title:       "AWS Access Key ID",
				Message:     `Detected key <script>alert(1)</script>: AKIA****...****MPLE`,
				FilePath:    "app/config.py",
				StartLine:   3,
				EndLine:     3,
				Snippet:     `aws_key = "AKIA****...****MPLE"`,
				Remediation: "Rotate key immediately.",
				CWE:         "CWE-798",
			},
		},
	}
	r.ComputeSummary()
	return r
}

func TestSARIFHTMLJSONTerminal(t *testing.T) {
	rep := sampleReport()

	sarif, err := RenderSARIF(rep)
	if err != nil {
		t.Fatalf("RenderSARIF failed: %v", err)
	}
	if err := ValidateSARIF(sarif); err != nil {
		t.Fatalf("ValidateSARIF failed: %v", err)
	}

	htmlOut, err := RenderHTML(rep)
	if err != nil {
		t.Fatalf("RenderHTML failed: %v", err)
	}
	if strings.Contains(string(htmlOut), "<script>alert(1)</script>") {
		t.Fatal("HTML report failed to escape untrusted message content")
	}
	if !strings.Contains(string(htmlOut), "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatal("expected escaped script tag in HTML report")
	}

	jsonOut, err := RenderJSON(rep)
	if err != nil || !strings.Contains(string(jsonOut), `"SEC-001"`) {
		t.Fatalf("RenderJSON unexpected: err=%v out=%s", err, string(jsonOut))
	}

	var buf bytes.Buffer
	if err := WriteTerminal(rep, &buf); err != nil {
		t.Fatalf("WriteTerminal failed: %v", err)
	}
	if !strings.Contains(buf.String(), "BLOCKED") || !strings.Contains(buf.String(), "SEC-001") {
		t.Fatalf("unexpected terminal output: %s", buf.String())
	}
}
