package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/AzizGharbi07/secgate/internal/model"
	"github.com/AzizGharbi07/secgate/internal/rules"
	"github.com/AzizGharbi07/secgate/internal/version"
)

const sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"

// SARIFDocument represents an OASIS SARIF 2.1.0 log file compatible with GitHub Code Scanning.
type SARIFDocument struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

// SARIFRun represents one tool execution inside a SARIF log.
type SARIFRun struct {
	Tool    SARIFTool     `json:"tool"`
	Results []SARIFResult `json:"results"`
}

// SARIFTool identifies the analysis tool and its rules.
type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

// SARIFDriver describes secgate metadata and rule descriptors.
type SARIFDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []SARIFRule `json:"rules"`
}

// SARIFRule defines metadata for a single rule in SARIF format.
type SARIFRule struct {
	ID               string          `json:"id"`
	Name             string          `json:"name"`
	ShortDescription SARIFMessage    `json:"shortDescription"`
	FullDescription  SARIFMessage    `json:"fullDescription"`
	Help             SARIFMessage    `json:"help"`
	Properties       map[string]any  `json:"properties"`
	DefaultConfig    SARIFDefaultCfg `json:"defaultConfiguration"`
}

// SARIFDefaultCfg specifies default reporting severity level.
type SARIFDefaultCfg struct {
	Level string `json:"level"`
}

// SARIFResult represents a single finding in SARIF format.
type SARIFResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             SARIFMessage      `json:"message"`
	Locations           []SARIFLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
}

// SARIFMessage holds human-readable text.
type SARIFMessage struct {
	Text string `json:"text"`
}

// SARIFLocation wraps a physical location.
type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation `json:"physicalLocation"`
}

// SARIFPhysicalLocation identifies a file and line region.
type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
	Region           SARIFRegion           `json:"region"`
}

// SARIFArtifactLocation identifies a relative POSIX URI.
type SARIFArtifactLocation struct {
	URI string `json:"uri"`
}

// SARIFRegion identifies line/column span (>= 1).
type SARIFRegion struct {
	StartLine int           `json:"startLine"`
	EndLine   int           `json:"endLine,omitempty"`
	Snippet   *SARIFMessage `json:"snippet,omitempty"`
}

// BuildSARIF converts a ScanReport into a SARIF 2.1.0 document.
func BuildSARIF(r *model.ScanReport) SARIFDocument {
	usedRuleIDs := map[string]bool{}
	for _, f := range r.Findings {
		usedRuleIDs[f.RuleID] = true
	}

	sarifRules := make([]SARIFRule, 0, len(usedRuleIDs))
	ids := make([]string, 0, len(usedRuleIDs))
	for id := range usedRuleIDs {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	for _, id := range ids {
		meta, ok := rules.ByID(id)
		if !ok {
			meta = model.Rule{
				ID:          id,
				Name:        id,
				Severity:    model.SeverityMedium,
				Description: id,
				Remediation: "Review and remediate finding.",
			}
		}
		tags := append([]string{"security"}, meta.Tags...)
		if meta.CWE != "" {
			tags = append(tags, "external/cwe/"+meta.CWE)
		}
		if meta.OWASP != "" {
			tags = append(tags, "owasp/"+meta.OWASP)
		}
		sarifRules = append(sarifRules, SARIFRule{
			ID:               meta.ID,
			Name:             meta.Name,
			ShortDescription: SARIFMessage{Text: meta.Name},
			FullDescription:  SARIFMessage{Text: meta.Description},
			Help:             SARIFMessage{Text: meta.Remediation},
			DefaultConfig:    SARIFDefaultCfg{Level: meta.Severity.SARIFLevel()},
			Properties: map[string]any{
				"tags":              tags,
				"precision":         "high",
				"security-severity": meta.Severity.SecurityScore(),
			},
		})
	}

	results := make([]SARIFResult, 0, len(r.Findings))
	for _, f := range r.Findings {
		startLine := f.StartLine
		if startLine < 1 {
			startLine = 1
		}
		endLine := f.EndLine
		if endLine < startLine {
			endLine = startLine
		}
		reg := SARIFRegion{
			StartLine: startLine,
			EndLine:   endLine,
		}
		if f.Snippet != "" {
			reg.Snippet = &SARIFMessage{Text: f.Snippet}
		}
		results = append(results, SARIFResult{
			RuleID:  f.RuleID,
			Level:   f.Severity.SARIFLevel(),
			Message: SARIFMessage{Text: f.Message},
			Locations: []SARIFLocation{
				{
					PhysicalLocation: SARIFPhysicalLocation{
						ArtifactLocation: SARIFArtifactLocation{
							URI: sanitizeSARIFURI(f.FilePath),
						},
						Region: reg,
					},
				},
			},
			PartialFingerprints: map[string]string{
				"primaryLocationLineHash": f.Fingerprint,
			},
		})
	}

	ver := r.Version
	if ver == "" {
		ver = version.Version
	}

	return SARIFDocument{
		Schema:  sarifSchema,
		Version: "2.1.0",
		Runs: []SARIFRun{
			{
				Tool: SARIFTool{
					Driver: SARIFDriver{
						Name:           "secgate",
						Version:        ver,
						InformationURI: "https://github.com/AzizGharbi07/secgate",
						Rules:          sarifRules,
					},
				},
				Results: results,
			},
		},
	}
}

// RenderSARIF marshals a ScanReport to pretty-printed SARIF 2.1.0 JSON.
func RenderSARIF(r *model.ScanReport) ([]byte, error) {
	doc := BuildSARIF(r)
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// WriteSARIF writes a SARIF 2.1.0 report to path, creating parent directories if needed.
func WriteSARIF(r *model.ScanReport, path string) error {
	data, err := RenderSARIF(r)
	if err != nil {
		return err
	}
	if err := ValidateSARIF(data); err != nil {
		return err
	}
	return writeFileAtomic(path, data)
}

// ValidateSARIF checks essential OASIS SARIF 2.1.0 invariants required by GitHub Code Scanning.
func ValidateSARIF(data []byte) error {
	var doc SARIFDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("invalid SARIF JSON: %w", err)
	}
	if doc.Version != "2.1.0" {
		return fmt.Errorf("SARIF version must be 2.1.0 (got %q)", doc.Version)
	}
	if len(doc.Runs) == 0 {
		return fmt.Errorf("SARIF document must contain at least one run")
	}
	for ri, run := range doc.Runs {
		if run.Tool.Driver.Name == "" {
			return fmt.Errorf("run[%d] missing tool.driver.name", ri)
		}
		ruleSet := map[string]bool{}
		for _, rule := range run.Tool.Driver.Rules {
			if rule.ID == "" {
				return fmt.Errorf("run[%d] contains rule with empty id", ri)
			}
			ruleSet[rule.ID] = true
		}
		for i, res := range run.Results {
			if res.RuleID == "" || !ruleSet[res.RuleID] {
				return fmt.Errorf("run[%d].results[%d] references unknown ruleId %q", ri, i, res.RuleID)
			}
			if res.Level != "error" && res.Level != "warning" && res.Level != "note" {
				return fmt.Errorf("run[%d].results[%d] has invalid level %q", ri, i, res.Level)
			}
			if len(res.Locations) == 0 {
				return fmt.Errorf("run[%d].results[%d] missing physicalLocation", ri, i)
			}
			loc := res.Locations[0].PhysicalLocation
			if loc.ArtifactLocation.URI == "" {
				return fmt.Errorf("run[%d].results[%d] has empty artifactLocation.uri", ri, i)
			}
			if strings.ContainsAny(loc.ArtifactLocation.URI, " \t\r\n") {
				return fmt.Errorf("run[%d].results[%d] artifactLocation.uri contains whitespace: %q", ri, i, loc.ArtifactLocation.URI)
			}
			if loc.Region.StartLine < 1 {
				return fmt.Errorf("run[%d].results[%d] startLine must be >= 1", ri, i)
			}
			if res.PartialFingerprints["primaryLocationLineHash"] == "" {
				return fmt.Errorf("run[%d].results[%d] missing primaryLocationLineHash fingerprint", ri, i)
			}
		}
	}
	return nil
}

func sanitizeSARIFURI(raw string) string {
	norm := model.NormalizePath(raw)
	norm = strings.ReplaceAll(norm, "://", "/")
	norm = strings.ReplaceAll(norm, ":", "_")
	norm = strings.ReplaceAll(norm, " ", "/")
	norm = strings.TrimLeft(norm, "/")
	for strings.Contains(norm, "//") {
		norm = strings.ReplaceAll(norm, "//", "/")
	}
	if norm == "" {
		return "unknown"
	}
	return norm
}

func writeFileAtomic(target string, data []byte) error {
	dir := filepath.Dir(target)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	return os.WriteFile(target, data, 0o600)
}
