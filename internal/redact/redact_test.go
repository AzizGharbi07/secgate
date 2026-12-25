package redact

import (
	"strings"
	"testing"
)

func TestMaskSecret(t *testing.T) {
	if got := MaskSecret("short123"); got != "****" {
		t.Fatalf("expected full mask for short secret, got %q", got)
	}

	token := "ghp_" + "ABCDEF1234567890xyz9"
	got := MaskSecret(token)
	if got != "ghp_****...****xyz9" {
		t.Fatalf("unexpected partial mask: %q", got)
	}
	if strings.Contains(got, "ABCDEF1234567890") {
		t.Fatalf("raw middle leaked in %q", got)
	}
}

func TestMaskLine(t *testing.T) {
	secret := "AKIA1234567890EXAMPLE"
	line := `  aws_access_key_id = "` + secret + `"  `
	got := MaskLine(line, secret)
	if strings.Contains(got, secret) {
		t.Fatalf("raw secret leaked in masked line: %q", got)
	}
	if !strings.Contains(got, "AKIA****...****MPLE") {
		t.Fatalf("expected masked token in line: %q", got)
	}

	long := strings.Repeat("x", 260)
	truncated := MaskLine(long, "")
	if len(truncated) != 200 || !strings.HasSuffix(truncated, "...") {
		t.Fatalf("expected truncated 200-char line, got len=%d", len(truncated))
	}
}
