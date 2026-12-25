package secrets

import (
	"strings"
	"testing"
)

func TestSecretRulesAndZeroLeakage(t *testing.T) {
	sc := New(4.5, nil)

	// Construct synthetic credentials dynamically to avoid triggering push protection or self-scans.
	awsKey := "AKIA" + "IOSFODNN7" + "Q9X2K1P"
	awsSecret := "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "z9Q8k7L6m5"
	ghToken := "ghp_" + "9xKm2PqR7vLn4WtZ8cYb1JdF6hG3sN"
	pemHeader := "-----BEGIN " + "RSA PRIVATE KEY-----"
	stripeKey := "sk_live_" + "51H9xKm2PqR7vLn4WtZ8cYb1Jd"
	dbURI := "postgres://admin:" + "Pr0dSup3rS3cr3t!" + "@db.internal.corp:5432/prod"
	jwtTok := "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0" + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	genericPass := "Zr9!kP2@mQ8#wL5$xV"
	highEntVal := "X9aB2cD4eF6gH8iJ0kL2mN4pQ6rS8tU0"

	content := strings.Join([]string{
		`aws_access_key_id = "` + awsKey + `"`,
		`aws_secret_access_key = "` + awsSecret + `"`,
		`github_token = "` + ghToken + `"`,
		pemHeader,
		`stripe = "` + stripeKey + `"`,
		`DATABASE_URL="` + dbURI + `"`,
		`token = "` + jwtTok + `"`,
		`service_password = "` + genericPass + `"`,
		`custom_auth_val = "` + highEntVal + `"`,
		`ignored_secret = "` + genericPass + `" // secgate:ignore SEC-005`,
	}, "\n")

	findings := sc.ScanContent("app/config.py", []byte(content))
	gotRules := map[string]bool{}
	rawSecrets := []string{awsKey, awsSecret, ghToken, pemHeader, stripeKey, "Pr0dSup3rS3cr3t!", jwtTok, genericPass, highEntVal}

	for _, f := range findings {
		gotRules[f.RuleID] = true
		for _, raw := range rawSecrets {
			if strings.Contains(f.Message, raw) || strings.Contains(f.Snippet, raw) {
				t.Fatalf("RAW SECRET LEAKED in rule %s: msg=%q snippet=%q", f.RuleID, f.Message, f.Snippet)
			}
		}
	}

	for _, want := range []string{"SEC-001", "SEC-002", "SEC-003", "SEC-004", "SEC-005", "SEC-006", "SEC-007", "SEC-008", "SEC-009"} {
		if !gotRules[want] {
			t.Fatalf("expected rule %s to trigger; got=%v", want, gotRules)
		}
	}

	// Ensure ignored line (line 10) did not trigger SEC-005.
	for _, f := range findings {
		if f.StartLine == 10 && f.RuleID == "SEC-005" {
			t.Fatalf("expected line 10 to be suppressed by secgate:ignore")
		}
	}
}

func TestFalsePositiveFilters(t *testing.T) {
	sc := New(4.5, nil)
	clean := strings.Join([]string{
		`api_key = "${OPENAI_API_KEY}"`,
		`password = "your_password_here"`,
		`secret = "change-me-local"`,
		`uuid_token = "550e8400-e29b-41d4-a716-446655440000"`,
		`sha_key = "a3f5c8e9d1b2048f6e7d8c9b0a1f2e3d4c5b6a79"`,
		`DATABASE_URL=postgresql://smard_app:smard_dev_password@localhost:5432/smard_elt`,
	}, "\n")

	if got := sc.ScanContent("config.env", []byte(clean)); len(got) != 0 {
		t.Fatalf("expected 0 false positives on clean config, got %+v", got)
	}

	if got := sc.ScanContent(".env.example", []byte(`service_password = "NotARealTemplateValue987!"`)); len(got) != 0 { // secgate:ignore SEC-005
		t.Fatalf("expected .env.example to skip generic assignment, got %+v", got)
	}
}

func TestEntropyHelper(t *testing.T) {
	if low := ShannonEntropy("aaaaaaaaaa"); low != 0 {
		t.Fatalf("expected 0 entropy for constant string, got %f", low)
	}
	if high := ShannonEntropy("aB3$dE6^gH9*jK2!mN5@"); high < 4.0 {
		t.Fatalf("expected high entropy >= 4.0, got %f", high)
	}
}
