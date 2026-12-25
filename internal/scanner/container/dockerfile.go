package container

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/AzizGharbi07/secgate/internal/model"
	"github.com/AzizGharbi07/secgate/internal/redact"
	"github.com/AzizGharbi07/secgate/internal/rules"
	"github.com/AzizGharbi07/secgate/internal/scanner/secrets"
	"github.com/AzizGharbi07/secgate/internal/walker"
)

var (
	rePipeShell   = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:sh|bash|ash|zsh)\b`)
	reChmod777    = regexp.MustCompile(`(?i)\bchmod\s+(?:-[A-Za-z]+\s+)*0?777\b`)
	reInstallSudo = regexp.MustCompile(`(?i)\b(?:apt-get|apt|apk|yum|dnf)\s+(?:install|add)\b[^\n;&]*\bsudo\b`)
	reSecretKey   = regexp.MustCompile(`(?i)(?:password|passwd|secret|token|api_?key|private_?key|access_?key)`)
	reIgnoreLine  = regexp.MustCompile(`(?i)secgate\s*:\s*ignore(?:\s+([A-Z0-9,\s_-]+))?`)
)

type dockerInstruction struct {
	cmd       string
	args      string
	startLine int
	endLine   int
	raw       string
}

type dockerStage struct {
	baseImage   string
	alias       string
	fromLine    int
	userSet     string
	userLine    int
	healthcheck bool
}

// Scanner inspects Dockerfiles and Docker Compose YAML manifests.
type Scanner struct {
	AllowRules map[string]bool
}

// New returns a configured container Scanner.
func New(allowRules []string) *Scanner {
	allow := make(map[string]bool, len(allowRules))
	for _, r := range allowRules {
		allow[strings.ToUpper(strings.TrimSpace(r))] = true
	}
	return &Scanner{AllowRules: allow}
}

// ScanFile dispatches Dockerfiles and Compose files to their respective analyzers.
func (s *Scanner) ScanFile(file walker.File) []model.Finding {
	base := strings.ToLower(path.Base(file.RelPath))
	switch {
	case IsDockerfileName(base):
		return s.ScanDockerfile(file.RelPath, file.Content)
	case IsComposeName(base):
		return s.ScanCompose(file.RelPath, file.Content)
	default:
		return nil
	}
}

// IsDockerfileName reports whether base matches common Dockerfile naming patterns.
func IsDockerfileName(base string) bool {
	lower := strings.ToLower(base)
	return lower == "dockerfile" || strings.HasPrefix(lower, "dockerfile.") || strings.HasSuffix(lower, ".dockerfile")
}

// IsComposeName reports whether base matches common Docker Compose filenames.
func IsComposeName(base string) bool {
	lower := strings.ToLower(base)
	if !strings.HasSuffix(lower, ".yml") && !strings.HasSuffix(lower, ".yaml") {
		return false
	}
	return strings.HasPrefix(lower, "docker-compose") || lower == "compose.yml" || lower == "compose.yaml" || strings.HasPrefix(lower, "compose.")
}

// ScanDockerfile parses multi-stage Dockerfiles and evaluates CNT-001 through CNT-007.
func (s *Scanner) ScanDockerfile(relPath string, content []byte) []model.Finding {
	lines := strings.Split(string(content), "\n")
	instructions := parseDockerfileInstructions(lines)
	var (
		stages   []dockerStage
		aliases  = map[string]bool{}
		findings []model.Finding
	)

	lineIgnored := func(lineIdx int, ruleID string) bool {
		if lineIdx >= 1 && lineIdx <= len(lines) && isContainerIgnored(lines[lineIdx-1], ruleID) {
			return true
		}
		if lineIdx >= 2 && lineIdx <= len(lines) && isContainerIgnored(lines[lineIdx-2], ruleID) {
			return true
		}
		return false
	}

	for _, inst := range instructions {
		switch inst.cmd {
		case "FROM":
			img, alias := parseFrom(inst.args)
			st := dockerStage{baseImage: img, alias: alias, fromLine: inst.startLine}
			stages = append(stages, st)
			if !s.AllowRules["CNT-002"] && !lineIgnored(inst.startLine, "CNT-002") {
				if isUnpinnedImage(img, aliases) {
					findings = append(findings, containerFinding("CNT-002", relPath, inst.startLine, inst.raw,
						fmt.Sprintf("Base image %q is not pinned to an immutable tag or digest", img)))
				}
			}
			if alias != "" {
				aliases[strings.ToLower(alias)] = true
			}

		case "USER":
			if len(stages) > 0 {
				stages[len(stages)-1].userSet = strings.TrimSpace(inst.args)
				stages[len(stages)-1].userLine = inst.startLine
			}

		case "HEALTHCHECK":
			if len(stages) > 0 && !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(inst.args)), "NONE") {
				stages[len(stages)-1].healthcheck = true
			}

		case "ENV", "ARG":
			if s.AllowRules["CNT-003"] || lineIgnored(inst.startLine, "CNT-003") {
				continue
			}
			for _, kv := range parseKeyValues(inst.args) {
				if reSecretKey.MatchString(kv.key) && kv.value != "" && !secrets.IsPlaceholder(kv.value) {
					masked := redact.MaskSecret(kv.value)
					snippet := redact.MaskLine(inst.raw, kv.value)
					f := containerFinding("CNT-003", relPath, inst.startLine, snippet,
						fmt.Sprintf("%s defines hardcoded sensitive variable %q: %s", inst.cmd, kv.key, masked))
					findings = append(findings, f)
				}
			}

		case "RUN":
			if !s.AllowRules["CNT-004"] && !lineIgnored(inst.startLine, "CNT-004") && rePipeShell.MatchString(inst.args) {
				findings = append(findings, containerFinding("CNT-004", relPath, inst.startLine, inst.raw,
					"RUN pipes remote script output directly into a shell"))
			}
			if !s.AllowRules["CNT-007"] && !lineIgnored(inst.startLine, "CNT-007") {
				if reChmod777.MatchString(inst.args) {
					findings = append(findings, containerFinding("CNT-007", relPath, inst.startLine, inst.raw,
						"RUN applies overly permissive chmod 777 permissions"))
				} else if reInstallSudo.MatchString(inst.args) {
					findings = append(findings, containerFinding("CNT-007", relPath, inst.startLine, inst.raw,
						"RUN installs sudo inside the container image"))
				}
			}

		case "ADD":
			if !s.AllowRules["CNT-005"] && !lineIgnored(inst.startLine, "CNT-005") {
				src := firstNonFlagArg(inst.args)
				if src != "" && (strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") || !isArchivePath(src)) {
					findings = append(findings, containerFinding("CNT-005", relPath, inst.startLine, inst.raw,
						fmt.Sprintf("Use COPY instead of ADD for %q", src)))
				}
			}
		}
	}

	if len(stages) > 0 {
		final := stages[len(stages)-1]
		if !s.AllowRules["CNT-001"] && !lineIgnored(final.fromLine, "CNT-001") && isRootUser(final.userSet) {
			line := final.fromLine
			msg := "Final Dockerfile stage runs as root (missing non-root USER instruction)"
			if final.userSet != "" {
				line = final.userLine
				msg = fmt.Sprintf("Final Dockerfile stage explicitly runs as root (USER %s)", final.userSet)
			}
			findings = append(findings, containerFinding("CNT-001", relPath, line, "USER "+final.userSet, msg))
		}

		if !s.AllowRules["CNT-006"] && !lineIgnored(final.fromLine, "CNT-006") && !final.healthcheck && !isDistrolessOrScratch(final.baseImage) {
			findings = append(findings, containerFinding("CNT-006", relPath, final.fromLine, "FROM "+final.baseImage,
				"Final Dockerfile stage is missing a HEALTHCHECK instruction"))
		}
	}

	return findings
}

func parseDockerfileInstructions(lines []string) []dockerInstruction {
	var out []dockerInstruction
	var buf strings.Builder
	startLine := 0

	for i, raw := range lines {
		lineNum := i + 1
		trimmed := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if startLine == 0 {
			startLine = lineNum
		}
		if strings.HasSuffix(trimmed, "\\") {
			buf.WriteString(strings.TrimSpace(strings.TrimSuffix(trimmed, "\\")))
			buf.WriteByte(' ')
			continue
		}
		buf.WriteString(trimmed)
		full := strings.TrimSpace(buf.String())
		buf.Reset()
		if full == "" {
			startLine = 0
			continue
		}
		parts := strings.SplitN(full, " ", 2)
		cmd := strings.ToUpper(parts[0])
		args := ""
		if len(parts) == 2 {
			args = strings.TrimSpace(parts[1])
		}
		out = append(out, dockerInstruction{
			cmd:       cmd,
			args:      args,
			startLine: startLine,
			endLine:   lineNum,
			raw:       full,
		})
		startLine = 0
	}
	return out
}

func parseFrom(args string) (image, alias string) {
	tokens := strings.Fields(args)
	var filtered []string
	for _, t := range tokens {
		if strings.HasPrefix(t, "--") {
			continue
		}
		filtered = append(filtered, t)
	}
	if len(filtered) == 0 {
		return "", ""
	}
	image = filtered[0]
	if len(filtered) >= 3 && strings.EqualFold(filtered[1], "AS") {
		alias = filtered[2]
	}
	return image, alias
}

func isUnpinnedImage(image string, stageAliases map[string]bool) bool {
	if image == "" {
		return false
	}
	lower := strings.ToLower(image)
	if lower == "scratch" || stageAliases[lower] || strings.Contains(image, "$") {
		return false
	}
	if strings.Contains(image, "@sha256:") {
		return false
	}
	lastSlash := strings.LastIndex(image, "/")
	lastColon := strings.LastIndex(image, ":")
	if lastColon <= lastSlash {
		return true
	}
	tag := lower[lastColon+1:]
	return tag == "" || tag == "latest"
}

func isRootUser(user string) bool {
	trimmed := strings.TrimSpace(user)
	if trimmed == "" {
		return true
	}
	userPart := strings.SplitN(trimmed, ":", 2)[0]
	return strings.EqualFold(userPart, "root") || userPart == "0"
}

func isDistrolessOrScratch(image string) bool {
	lower := strings.ToLower(image)
	return lower == "scratch" || strings.Contains(lower, "distroless")
}

type kvPair struct {
	key   string
	value string
}

func parseKeyValues(args string) []kvPair {
	var out []kvPair
	fields := strings.Fields(args)
	if len(fields) == 0 {
		return out
	}
	// Legacy ENV KEY VALUE syntax (no '=' in first token)
	if !strings.Contains(fields[0], "=") {
		if len(fields) >= 2 {
			out = append(out, kvPair{
				key:   fields[0],
				value: strings.Trim(strings.Join(fields[1:], " "), `"'`),
			})
		}
		return out
	}
	for _, f := range fields {
		idx := strings.IndexByte(f, '=')
		if idx <= 0 {
			continue
		}
		out = append(out, kvPair{
			key:   f[:idx],
			value: strings.Trim(f[idx+1:], `"'`),
		})
	}
	return out
}

func firstNonFlagArg(args string) string {
	for _, tok := range strings.Fields(args) {
		if strings.HasPrefix(tok, "--") {
			continue
		}
		return tok
	}
	return ""
}

func isArchivePath(src string) bool {
	lower := strings.ToLower(src)
	for _, ext := range []string{".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".gz", ".bz2", ".xz"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func isContainerIgnored(line, ruleID string) bool {
	m := reIgnoreLine.FindStringSubmatch(line)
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

func containerFinding(ruleID, relPath string, line int, snippet, msg string) model.Finding {
	meta, _ := rules.ByID(ruleID)
	if line < 1 {
		line = 1
	}
	return model.Finding{
		Fingerprint: model.ComputeFingerprint(ruleID, relPath, line, model.HashToken(msg)),
		RuleID:      ruleID,
		Scanner:     model.ScannerContainer,
		Severity:    meta.Severity,
		Title:       meta.Name,
		Message:     msg,
		FilePath:    model.NormalizePath(relPath),
		StartLine:   line,
		EndLine:     line,
		Snippet:     redact.MaskLine(snippet, ""),
		Remediation: meta.Remediation,
		CWE:         meta.CWE,
		OWASP:       meta.OWASP,
	}
}
