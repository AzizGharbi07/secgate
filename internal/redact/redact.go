package redact

import "strings"

const minPartialMaskLen = 12

// MaskSecret redacts a sensitive token so raw secrets are never persisted or printed.
// Values shorter than 12 characters are masked completely as "****".
// Longer values keep at most the first 4 and last 4 characters.
func MaskSecret(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < minPartialMaskLen {
		return "****"
	}
	return trimmed[:4] + "****...****" + trimmed[len(trimmed)-4:]
}

// MaskLine replaces every occurrence of secret within line with its redacted form.
// Long snippets are capped at 200 characters after redaction.
func MaskLine(line, secret string) string {
	sanitized := strings.TrimSpace(line)
	if secret != "" {
		sanitized = strings.ReplaceAll(sanitized, secret, MaskSecret(secret))
	}
	if len(sanitized) > 200 {
		return sanitized[:197] + "..."
	}
	return sanitized
}
