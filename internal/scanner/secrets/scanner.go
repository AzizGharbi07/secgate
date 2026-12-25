package secrets

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/AzizGharbi07/secgate/internal/model"
	"github.com/AzizGharbi07/secgate/internal/redact"
	"github.com/AzizGharbi07/secgate/internal/rules"
	"github.com/AzizGharbi07/secgate/internal/walker"
)

var (
	reAWSAccessKey = regexp.MustCompile(`\b((?:AKIA|ASIA)[0-9A-Z]{16})\b`)
	reAWSSecretKey = regexp.MustCompile(`(?i)\baws_?secret_?access_?key\b\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?`)
	reGitHubToken  = regexp.MustCompile(`\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{22,255})\b`)
	rePrivateKey   = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`)
	reSaaSKey      = regexp.MustCompile(`\b(sk-(?:proj-)?[A-Za-z0-9_-]{24,}|sk_live_[0-9A-Za-z]{20,}|xox[baprs]-[0-9A-Za-z-]{20,}|AIza[0-9A-Za-z_-]{35})\b`)
	reConnURI      = regexp.MustCompile(`\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis(?:s)?|amqp(?:s)?)://[^\s"'` + "`" + `<>]+:[^\s"'` + "`" + `<>@]+@[^\s"'` + "`" + `<>/:]+(?::[0-9]+)?)`)
	reJWT          = regexp.MustCompile(`\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b`)
	reGenericAssgn = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:password|passwd|secret|api_?key|access_?token|auth_?token|client_?secret|private_?token)[a-z0-9_.-]*)\b\s*[:=]\s*["']([^"'\r\n]{8,})["']`)
	reEntropyAssgn = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:token|secret|key|auth|credential|passwd)[a-z0-9_.-]*)\b\s*[:=]\s*["']?([A-Za-z0-9+/=_-]{20,})["']?`)
)

var localDevPasswords = map[string]bool{
	"postgres":           true,
	"password":           true,
	"dev":                true,
	"dev_password":       true,
	"test":               true,
	"test_password":      true,
	"local":              true,
	"secret":             true,
	"change_me":          true,
	"change-me":          true,
	"changeme":           true,
	"smard_dev_password": true,
	"smard_ro_password":  true,
	"agent_ops_password": true,
}

// Scanner detects hardcoded credentials and high-entropy secrets using regex and Shannon entropy.
type Scanner struct {
	EntropyThreshold float64
	AllowRules       map[string]bool
}

// New returns a configured secret Scanner.
func New(entropyThreshold float64, allowRules []string) *Scanner {
	if entropyThreshold <= 0 {
		entropyThreshold = 4.5
	}
	allow := make(map[string]bool, len(allowRules))
	for _, r := range allowRules {
		allow[strings.ToUpper(strings.TrimSpace(r))] = true
	}
	return &Scanner{
		EntropyThreshold: entropyThreshold,
		AllowRules:       allow,
	}
}

// ScanFile inspects a single text file and returns sanitized secret findings.
func (s *Scanner) ScanFile(file walker.File) []model.Finding {
	return s.ScanContent(file.RelPath, file.Content)
}

// ScanContent scans arbitrary text content attributed to relPath.
func (s *Scanner) ScanContent(relPath string, content []byte) []model.Finding {
	lines := strings.Split(string(content), "\n")
	isTemplateFile := IsExampleEnvFile(relPath)
	var findings []model.Finding

	for idx, rawLine := range lines {
		lineNum := idx + 1
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}

		// High-confidence signature rules always apply unless inline-ignored.
		if !s.AllowRules["SEC-001"] && !IsIgnoredLine(line, "SEC-001") {
			for _, m := range reAWSAccessKey.FindAllStringSubmatch(line, -1) {
				if !IsPlaceholder(m[1]) {
					findings = append(findings, buildFinding("SEC-001", relPath, lineNum, line, m[1], "Detected hardcoded AWS Access Key ID"))
				}
			}
		}

		if !s.AllowRules["SEC-002"] && !IsIgnoredLine(line, "SEC-002") {
			for _, m := range reAWSSecretKey.FindAllStringSubmatch(line, -1) {
				if !IsPlaceholder(m[1]) {
					findings = append(findings, buildFinding("SEC-002", relPath, lineNum, line, m[1], "Detected hardcoded AWS Secret Access Key"))
				}
			}
		}

		if !s.AllowRules["SEC-003"] && !IsIgnoredLine(line, "SEC-003") {
			for _, m := range reGitHubToken.FindAllStringSubmatch(line, -1) {
				if !IsPlaceholder(m[1]) {
					findings = append(findings, buildFinding("SEC-003", relPath, lineNum, line, m[1], "Detected hardcoded GitHub access token"))
				}
			}
		}

		if !s.AllowRules["SEC-004"] && !IsIgnoredLine(line, "SEC-004") {
			if m := rePrivateKey.FindString(line); m != "" {
				findings = append(findings, buildFinding("SEC-004", relPath, lineNum, line, m, "Detected PEM-encoded private key material"))
			}
		}

		if !s.AllowRules["SEC-006"] && !IsIgnoredLine(line, "SEC-006") {
			for _, m := range reSaaSKey.FindAllStringSubmatch(line, -1) {
				if !IsPlaceholder(m[1]) {
					findings = append(findings, buildFinding("SEC-006", relPath, lineNum, line, m[1], "Detected hardcoded SaaS/Cloud API key"))
				}
			}
		}

		if !s.AllowRules["SEC-008"] && !IsIgnoredLine(line, "SEC-008") {
			for _, m := range reJWT.FindAllStringSubmatch(line, -1) {
				if !IsPlaceholder(m[1]) {
					findings = append(findings, buildFinding("SEC-008", relPath, lineNum, line, m[1], "Detected hardcoded JSON Web Token (JWT)"))
				}
			}
		}

		if !s.AllowRules["SEC-007"] && !IsIgnoredLine(line, "SEC-007") {
			for _, m := range reConnURI.FindAllStringSubmatch(line, -1) {
				uri := m[1]
				if isSafeDevURI(uri) {
					continue
				}
				f := buildFinding("SEC-007", relPath, lineNum, line, uri, "Detected connection URI containing embedded credentials")
				if isLocalhostURI(uri) && isTemplateFile {
					f.Severity = model.SeverityInfo
				}
				findings = append(findings, f)
			}
		}

		if isTemplateFile {
			continue
		}

		matchedGeneric := false
		if !s.AllowRules["SEC-005"] && !IsIgnoredLine(line, "SEC-005") {
			for _, m := range reGenericAssgn.FindAllStringSubmatch(line, -1) {
				key, val := m[1], m[2]
				if IsPlaceholder(val) || strings.HasPrefix(strings.ToLower(val), "postgres://") {
					continue
				}
				if strings.EqualFold(val, key) || localDevPasswords[strings.ToLower(val)] {
					continue
				}
				// Skip values that were already caught as AWS/GitHub/SaaS/JWT.
				if reAWSAccessKey.MatchString(val) || reGitHubToken.MatchString(val) || reSaaSKey.MatchString(val) || reJWT.MatchString(val) {
					matchedGeneric = true
					continue
				}
				findings = append(findings, buildFinding("SEC-005", relPath, lineNum, line, val, fmt.Sprintf("Detected hardcoded credential assigned to %q", key)))
				matchedGeneric = true
			}
		}

		if !matchedGeneric && !s.AllowRules["SEC-009"] && !IsIgnoredLine(line, "SEC-009") {
			for _, m := range reEntropyAssgn.FindAllStringSubmatch(line, -1) {
				key, val := m[1], m[2]
				if IsPlaceholder(val) || IsHexDigest(val) || isAlreadySignatureMatched(val) {
					continue
				}
				entropy := ShannonEntropy(val)
				if entropy >= s.EntropyThreshold {
					f := buildFinding("SEC-009", relPath, lineNum, line, val,
						fmt.Sprintf("Detected high-entropy value (H=%.2f) assigned to %q", entropy, key))
					f.Metadata = map[string]string{
						"entropy": fmt.Sprintf("%.2f", entropy),
					}
					findings = append(findings, f)
				}
			}
		}
	}

	return findings
}

func isAlreadySignatureMatched(val string) bool {
	return reAWSAccessKey.MatchString(val) || reGitHubToken.MatchString(val) || reSaaSKey.MatchString(val) || reJWT.MatchString(val)
}

func isLocalhostURI(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func isSafeDevURI(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return true
	}
	pass, hasPass := u.User.Password()
	if !hasPass || IsPlaceholder(pass) {
		return true
	}
	if isLocalhostURI(raw) && (localDevPasswords[strings.ToLower(pass)] || strings.Contains(strings.ToLower(pass), "dev") || strings.Contains(strings.ToLower(pass), "change")) {
		return true
	}
	return false
}

func buildFinding(ruleID, relPath string, lineNum int, line, rawSecret, prefix string) model.Finding {
	meta, _ := rules.ByID(ruleID)
	masked := redact.MaskSecret(rawSecret)
	snippet := redact.MaskLine(line, rawSecret)
	return model.Finding{
		Fingerprint: model.ComputeFingerprint(ruleID, relPath, lineNum, model.HashToken(rawSecret)),
		RuleID:      ruleID,
		Scanner:     model.ScannerSecrets,
		Severity:    meta.Severity,
		Title:       meta.Name,
		Message:     fmt.Sprintf("%s: %s", prefix, masked),
		FilePath:    model.NormalizePath(relPath),
		StartLine:   lineNum,
		EndLine:     lineNum,
		Snippet:     snippet,
		Remediation: meta.Remediation,
		CWE:         meta.CWE,
		OWASP:       meta.OWASP,
	}
}
