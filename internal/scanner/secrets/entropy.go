package secrets

import (
	"math"
	"regexp"
	"strings"
)

var (
	uuidPattern    = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hexOnlyPattern = regexp.MustCompile(`(?i)^[0-9a-f]{20,}$`)
	envVarPattern  = regexp.MustCompile(`^\$\{[^}]+\}$|^\$[A-Z_][A-Z0-9_]*$|^%[^%]+%$`)
	ignorePattern  = regexp.MustCompile(`(?i)secgate\s*:\s*ignore(?:\s+([A-Z0-9,\s_-]+))?`)
)

var placeholderFragments = []string{
	"example",
	"changeme",
	"change_me",
	"change-me",
	"placeholder",
	"replace_me",
	"replace-me",
	"your_",
	"your-",
	"dummy",
	"sample",
	"fake_",
	"mock_",
	"xxxx",
	"todo",
	"<your",
	"insert_",
	"redacted",
}

// ShannonEntropy computes Shannon entropy in bits per character.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := make(map[rune]float64, len(s))
	var total float64
	for _, r := range s {
		freq[r]++
		total++
	}
	var entropy float64
	for _, c := range freq {
		p := c / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// IsPlaceholder reports whether val looks like a template, placeholder, or non-secret identifier.
func IsPlaceholder(val string) bool {
	trimmed := strings.TrimSpace(strings.Trim(val, `"'`))
	if trimmed == "" {
		return true
	}
	if envVarPattern.MatchString(trimmed) {
		return true
	}
	if strings.Contains(trimmed, "${") && strings.Contains(trimmed, "}") {
		return true
	}
	if strings.Contains(trimmed, "` +") || strings.Contains(trimmed, "+ `") {
		return true
	}
	if strings.HasPrefix(trimmed, "<") && strings.HasSuffix(trimmed, ">") {
		return true
	}
	if strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://") {
		return true
	}
	if uuidPattern.MatchString(trimmed) {
		return true
	}
	lower := strings.ToLower(trimmed)
	for _, frag := range placeholderFragments {
		if strings.Contains(lower, frag) {
			return true
		}
	}
	return isRepeatedChar(lower)
}

func isRepeatedChar(s string) bool {
	if len(s) < 4 {
		return false
	}
	first := s[0]
	for i := 1; i < len(s); i++ {
		if s[i] != first {
			return false
		}
	}
	return true
}

// IsHexDigest reports whether s is a pure hex digest such as a git SHA or SHA-256 checksum.
func IsHexDigest(s string) bool {
	return hexOnlyPattern.MatchString(strings.TrimSpace(s))
}

// IsExampleEnvFile returns true for template files like .env.example or .env.sample.
func IsExampleEnvFile(relPath string) bool {
	lower := strings.ToLower(relPath)
	return strings.HasSuffix(lower, ".env.example") ||
		strings.HasSuffix(lower, ".env.sample") ||
		strings.HasSuffix(lower, ".env.template") ||
		strings.HasSuffix(lower, "package-lock.json") ||
		strings.HasSuffix(lower, "go.sum") ||
		strings.HasSuffix(lower, "uv.lock") ||
		strings.HasSuffix(lower, "poetry.lock") ||
		strings.HasSuffix(lower, "yarn.lock") ||
		strings.HasSuffix(lower, "pnpm-lock.yaml")
}

// IsIgnoredLine reports whether a line suppresses ruleID via `secgate:ignore [RULE_ID]`.
func IsIgnoredLine(line, ruleID string) bool {
	m := ignorePattern.FindStringSubmatch(line)
	if m == nil {
		return false
	}
	if len(m) < 2 || strings.TrimSpace(m[1]) == "" {
		return true
	}
	for _, tok := range strings.FieldsFunc(m[1], func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	}) {
		if strings.EqualFold(tok, ruleID) || strings.EqualFold(tok, "ALL") {
			return true
		}
	}
	return false
}
