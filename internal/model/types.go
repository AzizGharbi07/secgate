package model

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"
)

// Severity represents the normalized risk level of a security finding.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
	SeverityNone     Severity = "NONE"
)

// Rank returns a numeric ordering where higher values indicate greater severity.
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// ParseSeverity parses a case-insensitive severity string.
func ParseSeverity(raw string) (Severity, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL":
		return SeverityCritical, nil
	case "HIGH":
		return SeverityHigh, nil
	case "MEDIUM", "MED":
		return SeverityMedium, nil
	case "LOW":
		return SeverityLow, nil
	case "INFO", "INFORMATIONAL":
		return SeverityInfo, nil
	case "NONE", "OFF":
		return SeverityNone, nil
	default:
		return "", fmt.Errorf("invalid severity %q (expected critical, high, medium, low, info, or none)", raw)
	}
}

// SARIFLevel maps Severity to OASIS SARIF 2.1.0 result levels.
func (s Severity) SARIFLevel() string {
	switch s {
	case SeverityCritical, SeverityHigh:
		return "error"
	case SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

// SecurityScore returns a CVSS-compatible numeric string for GitHub Code Scanning.
func (s Severity) SecurityScore() string {
	switch s {
	case SeverityCritical:
		return "9.5"
	case SeverityHigh:
		return "7.5"
	case SeverityMedium:
		return "5.5"
	case SeverityLow:
		return "3.0"
	default:
		return "1.0"
	}
}

// ScannerType identifies which engine produced a rule or finding.
type ScannerType string

const (
	ScannerSecrets   ScannerType = "secrets"
	ScannerContainer ScannerType = "container"
	ScannerOpenAPI   ScannerType = "openapi"
)

// ParseScannerType parses a case-insensitive scanner identifier.
func ParseScannerType(raw string) (ScannerType, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "secrets", "secret":
		return ScannerSecrets, nil
	case "container", "containers", "docker", "compose":
		return ScannerContainer, nil
	case "openapi", "api":
		return ScannerOpenAPI, nil
	default:
		return "", fmt.Errorf("invalid scanner %q (expected secrets, container, or openapi)", raw)
	}
}

// Rule describes static metadata for a built-in security check.
type Rule struct {
	ID          string      `json:"id" yaml:"id"`
	Name        string      `json:"name" yaml:"name"`
	Scanner     ScannerType `json:"scanner" yaml:"scanner"`
	Severity    Severity    `json:"severity" yaml:"severity"`
	Description string      `json:"description" yaml:"description"`
	Remediation string      `json:"remediation" yaml:"remediation"`
	CWE         string      `json:"cwe,omitempty" yaml:"cwe,omitempty"`
	OWASP       string      `json:"owasp,omitempty" yaml:"owasp,omitempty"`
	Tags        []string    `json:"tags,omitempty" yaml:"tags,omitempty"`
}

// Finding represents a single sanitized security issue.
// Raw secrets must never be stored in Title, Message, Snippet, or Metadata.
type Finding struct {
	Fingerprint string            `json:"fingerprint"`
	RuleID      string            `json:"rule_id"`
	Scanner     ScannerType       `json:"scanner"`
	Severity    Severity          `json:"severity"`
	Title       string            `json:"title"`
	Message     string            `json:"message"`
	FilePath    string            `json:"file_path"`
	StartLine   int               `json:"start_line"`
	EndLine     int               `json:"end_line"`
	Column      int               `json:"column,omitempty"`
	Snippet     string            `json:"snippet,omitempty"`
	Remediation string            `json:"remediation,omitempty"`
	CWE         string            `json:"cwe,omitempty"`
	OWASP       string            `json:"owasp,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// NormalizePath converts OS separators to forward slashes and cleans relative paths.
func NormalizePath(p string) string {
	slash := strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	clean := path.Clean(slash)
	clean = strings.TrimPrefix(clean, "./")
	if clean == "" {
		return "."
	}
	return clean
}

// ComputeFingerprint returns a deterministic 16-char SHA-256 hex fingerprint.
func ComputeFingerprint(ruleID, filePath string, line int, normalizedTokenHash string) string {
	payload := fmt.Sprintf("%s|%s|%d|%s", ruleID, NormalizePath(filePath), line, normalizedTokenHash)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])[:16]
}

// HashToken returns a one-way SHA-256 hex digest for deduplicating values without storing plaintext.
func HashToken(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// ScanSummary aggregates counts across findings in a ScanReport.
type ScanSummary struct {
	Total      int                 `json:"total"`
	BySeverity map[Severity]int    `json:"by_severity"`
	ByScanner  map[ScannerType]int `json:"by_scanner"`
}

// ScanReport is the top-level output of a secgate scan run.
type ScanReport struct {
	ID           string        `json:"id"`
	Version      string        `json:"version"`
	Target       string        `json:"target"`
	StartedAt    time.Time     `json:"started_at"`
	FinishedAt   time.Time     `json:"finished_at"`
	DurationMs   int64         `json:"duration_ms"`
	FilesScanned int           `json:"files_scanned"`
	Scanners     []ScannerType `json:"scanners"`
	FailOn       Severity      `json:"fail_on"`
	GatePassed   bool          `json:"gate_passed"`
	Findings     []Finding     `json:"findings"`
	Summary      ScanSummary   `json:"summary"`
}

// ComputeSummary populates Summary and GatePassed from Findings and FailOn.
func (r *ScanReport) ComputeSummary() {
	bySev := map[Severity]int{
		SeverityCritical: 0,
		SeverityHigh:     0,
		SeverityMedium:   0,
		SeverityLow:      0,
		SeverityInfo:     0,
	}
	byScanner := map[ScannerType]int{
		ScannerSecrets:   0,
		ScannerContainer: 0,
		ScannerOpenAPI:   0,
	}
	for _, f := range r.Findings {
		bySev[f.Severity]++
		byScanner[f.Scanner]++
	}
	r.Summary = ScanSummary{
		Total:      len(r.Findings),
		BySeverity: bySev,
		ByScanner:  byScanner,
	}
	r.GatePassed = r.Passed(r.FailOn)
}

// Passed reports whether no finding meets or exceeds failOn.
func (r *ScanReport) Passed(failOn Severity) bool {
	if failOn == "" || failOn == SeverityNone {
		return true
	}
	threshold := failOn.Rank()
	for _, f := range r.Findings {
		if f.Severity.Rank() >= threshold {
			return false
		}
	}
	return true
}

// SortFindings orders findings deterministically by path, line, rule ID, and fingerprint.
func SortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.FilePath != b.FilePath {
			return a.FilePath < b.FilePath
		}
		if a.StartLine != b.StartLine {
			return a.StartLine < b.StartLine
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Fingerprint < b.Fingerprint
	})
}
