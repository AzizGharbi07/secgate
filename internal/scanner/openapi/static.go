package openapi

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/AzizGharbi07/secgate/internal/model"
	"github.com/AzizGharbi07/secgate/internal/rules"
)

var sensitiveFields = map[string]bool{
	"password":      true,
	"password_hash": true,
	"passwd":        true,
	"secret":        true,
	"api_secret":    true,
	"client_secret": true,
	"private_key":   true,
	"ssn":           true,
	"credit_card":   true,
	"card_number":   true,
	"cvv":           true,
}

var paginationParams = map[string]bool{
	"limit":     true,
	"size":      true,
	"page":      true,
	"page_size": true,
	"per_page":  true,
	"cursor":    true,
	"offset":    true,
	"top":       true,
}

// ScanStatic evaluates offline OWASP API Top 10 checks (API-001..API-005) against a parsed spec.
func ScanStatic(spec *Spec, allowRules map[string]bool) []model.Finding {
	if spec == nil {
		return nil
	}
	src := spec.Source
	if src == "" {
		src = "openapi.json"
	}
	var findings []model.Finding

	// API-002: insecure http:// server URLs (non-localhost)
	if !allowRules["API-002"] {
		for _, srv := range spec.Servers {
			if isInsecureRemoteHTTP(srv.URL) {
				findings = append(findings, apiFinding("API-002", src, 1,
					fmt.Sprintf("Server URL %q uses unencrypted HTTP", srv.URL), srv.URL))
			}
		}
	}

	ops := spec.Operations()
	sort.Slice(ops, func(i, j int) bool {
		if ops[i].Path != ops[j].Path {
			return ops[i].Path < ops[j].Path
		}
		return ops[i].Method < ops[j].Method
	})

	for _, op := range ops {
		route := op.Method + " " + op.Path
		isPublic := isPublicHealthRoute(op.Path)

		// API-001: missing security requirement on non-health routes
		if !allowRules["API-001"] && !isPublic && !op.HasSecurity {
			findings = append(findings, apiFinding("API-001", src, 1,
				fmt.Sprintf("Operation %s does not declare an authentication/security requirement", route), route))
		}

		// API-005: unauthenticated debug/internal/admin/dev-token endpoints
		if !allowRules["API-005"] && !op.HasSecurity && isSensitiveRouteName(op.Path) {
			findings = append(findings, apiFinding("API-005", src, 1,
				fmt.Sprintf("Sensitive debug/admin route %s lacks authentication metadata", route), route))
		}

		// Inspect 2xx responses for API-003 and API-004
		for status, resp := range op.Responses {
			if !strings.HasPrefix(status, "2") {
				continue
			}
			for _, rawSchema := range responseSchemas(resp) {
				resolved := spec.ResolveSchema(rawSchema, 0)
				if resolved == nil {
					continue
				}

				if !allowRules["API-003"] {
					var leaked []string
					collectSensitiveProps(spec, resolved, map[string]bool{}, &leaked, 0)
					if len(leaked) > 0 {
						sort.Strings(leaked)
						findings = append(findings, apiFinding("API-003", src, 1,
							fmt.Sprintf("Operation %s (%s response) exposes sensitive field(s): %s", route, status, strings.Join(leaked, ", ")), route))
					}
				}

				if !allowRules["API-004"] && op.Method == http.MethodGet && resolved.Type == "array" && resolved.MaxItems == 0 {
					if !hasPaginationParam(op.Parameters) {
						findings = append(findings, apiFinding("API-004", src, 1,
							fmt.Sprintf("Collection endpoint %s returns an unbounded array without pagination parameters", route), route))
					}
				}
			}
		}
	}

	return findings
}

func isInsecureRemoteHTTP(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return false
	}
	return true
}

func isPublicHealthRoute(p string) bool {
	lower := strings.ToLower(p)
	return lower == "/health" ||
		lower == "/healthz" ||
		lower == "/readyz" ||
		lower == "/livez" ||
		lower == "/metrics" ||
		lower == "/openapi.json" ||
		strings.HasSuffix(lower, "/health") ||
		strings.HasSuffix(lower, "/healthz") ||
		strings.HasPrefix(lower, "/health/")
}

func isSensitiveRouteName(p string) bool {
	lower := strings.ToLower(p)
	for _, frag := range []string{"/debug", "/internal", "/dev-token", "/admin", "/swagger-ui"} {
		if strings.Contains(lower, frag) {
			return true
		}
	}
	return false
}

func responseSchemas(resp Response) []*Schema {
	var out []*Schema
	if resp.Schema != nil {
		out = append(out, resp.Schema)
	}
	for _, mt := range resp.Content {
		if mt.Schema != nil {
			out = append(out, mt.Schema)
		}
	}
	return out
}

func collectSensitiveProps(spec *Spec, sc *Schema, visited map[string]bool, out *[]string, depth int) {
	if sc == nil || depth > 5 {
		return
	}
	if sc.Ref != "" {
		if visited[sc.Ref] {
			return
		}
		visited[sc.Ref] = true
		sc = spec.ResolveSchema(sc, 0)
		if sc == nil {
			return
		}
	}
	if sc.Items != nil {
		collectSensitiveProps(spec, sc.Items, visited, out, depth+1)
	}
	for name, prop := range sc.Properties {
		lower := strings.ToLower(name)
		if sensitiveFields[lower] {
			*out = append(*out, name)
		}
		p := prop
		collectSensitiveProps(spec, &p, visited, out, depth+1)
	}
}

func hasPaginationParam(params []Parameter) bool {
	for _, p := range params {
		if paginationParams[strings.ToLower(p.Name)] {
			return true
		}
	}
	return false
}

func apiFinding(ruleID, filePath string, line int, msg, snippet string) model.Finding {
	meta, _ := rules.ByID(ruleID)
	if line < 1 {
		line = 1
	}
	return model.Finding{
		Fingerprint: model.ComputeFingerprint(ruleID, filePath, line, model.HashToken(msg)),
		RuleID:      ruleID,
		Scanner:     model.ScannerOpenAPI,
		Severity:    meta.Severity,
		Title:       meta.Name,
		Message:     msg,
		FilePath:    model.NormalizePath(filePath),
		StartLine:   line,
		EndLine:     line,
		Snippet:     snippet,
		Remediation: meta.Remediation,
		CWE:         meta.CWE,
		OWASP:       meta.OWASP,
	}
}
