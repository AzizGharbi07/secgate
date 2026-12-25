package model

import "testing"

func TestParseSeverityAndMappings(t *testing.T) {
	tests := []struct {
		in      string
		want    Severity
		rank    int
		sarif   string
		score   string
		wantErr bool
	}{
		{"critical", SeverityCritical, 5, "error", "9.5", false},
		{"HIGH", SeverityHigh, 4, "error", "7.5", false},
		{"med", SeverityMedium, 3, "warning", "5.5", false},
		{"low", SeverityLow, 2, "note", "3.0", false},
		{"info", SeverityInfo, 1, "note", "1.0", false},
		{"none", SeverityNone, 0, "note", "1.0", false},
		{"bogus", "", 0, "", "", true},
	}

	for _, tc := range tests {
		got, err := ParseSeverity(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("ParseSeverity(%q): expected error, got nil", tc.in)
			}
			continue
		}
		if err != nil {
			t.Fatalf("ParseSeverity(%q): unexpected error: %v", tc.in, err)
		}
		if got != tc.want || got.Rank() != tc.rank || got.SARIFLevel() != tc.sarif || got.SecurityScore() != tc.score {
			t.Fatalf("Severity(%q) mismatch: got=%v rank=%d sarif=%s score=%s", tc.in, got, got.Rank(), got.SARIFLevel(), got.SecurityScore())
		}
	}
}

func TestParseScannerType(t *testing.T) {
	if got, err := ParseScannerType("secret"); err != nil || got != ScannerSecrets {
		t.Fatalf("got %v, %v", got, err)
	}
	if got, err := ParseScannerType("compose"); err != nil || got != ScannerContainer {
		t.Fatalf("got %v, %v", got, err)
	}
	if got, err := ParseScannerType("api"); err != nil || got != ScannerOpenAPI {
		t.Fatalf("got %v, %v", got, err)
	}
	if _, err := ParseScannerType("unknown"); err == nil {
		t.Fatal("expected error for unknown scanner")
	}
}

func TestFingerprintAndSummary(t *testing.T) {
	fp1 := ComputeFingerprint("SEC-001", "./sub\\config.yml", 12, HashToken("tok-a"))
	fp2 := ComputeFingerprint("SEC-001", "sub/config.yml", 12, HashToken("tok-a"))
	if fp1 != fp2 {
		t.Fatalf("expected normalized fingerprints to match: %s != %s", fp1, fp2)
	}
	if len(fp1) != 16 {
		t.Fatalf("expected 16-char fingerprint, got %d", len(fp1))
	}

	report := ScanReport{
		FailOn: SeverityHigh,
		Findings: []Finding{
			{RuleID: "SEC-001", Scanner: ScannerSecrets, Severity: SeverityCritical, FilePath: "b.go", StartLine: 1, Fingerprint: "2"},
			{RuleID: "CNT-006", Scanner: ScannerContainer, Severity: SeverityLow, FilePath: "a.go", StartLine: 5, Fingerprint: "1"},
		},
	}
	SortFindings(report.Findings)
	if report.Findings[0].FilePath != "a.go" {
		t.Fatalf("expected deterministic sort with a.go first, got %s", report.Findings[0].FilePath)
	}
	report.ComputeSummary()
	if report.Summary.Total != 2 || report.Summary.BySeverity[SeverityCritical] != 1 || report.GatePassed {
		t.Fatalf("unexpected summary/gate: %+v passed=%v", report.Summary, report.GatePassed)
	}
	if !report.Passed(SeverityNone) {
		t.Fatal("expected gate to pass when failOn is NONE")
	}
}
