package openapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/AzizGharbi07/secgate/internal/model"
	"github.com/AzizGharbi07/secgate/internal/scanner/secrets"
)

const (
	maxRespBytes = 1 * 1024 * 1024 // 1 MiB
	evilOrigin   = "https://evil.secgate.invalid"
)

var stackTraceMarkers = []string{
	"traceback (most recent call last)",
	"java.lang.",
	"exception in thread",
	"sqlstate[",
	"syntax error at or near",
	"goroutine ",
	"at object.<anonymous>",
}

var defaultAllowedHosts = map[string]bool{
	"localhost":     true,
	"127.0.0.1":     true,
	"::1":           true,
	"demo-vuln-api": true,
}

// DynamicOptions configures safe active probing against a live OpenAPI server.
type DynamicOptions struct {
	TargetURL      string
	SpecURL        string
	Spec           *Spec
	AllowHosts     []string
	AllowRules     map[string]bool
	RateLimitBurst int
	TimeoutSeconds int
}

// ValidateTargetAllowed enforces the SSRF / accidental external-scan safety guardrail.
func ValidateTargetAllowed(rawTarget string, extraAllowHosts []string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawTarget))
	if err != nil {
		return nil, fmt.Errorf("invalid target URL %q: %w", rawTarget, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("target URL scheme must be http or https (got %q)", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("target URL %q is missing host", rawTarget)
	}
	if defaultAllowedHosts[host] {
		return u, nil
	}
	for _, allowed := range extraAllowHosts {
		if strings.EqualFold(strings.TrimSpace(allowed), host) {
			return u, nil
		}
	}
	return nil, fmt.Errorf("target host %q is blocked by safety guardrail; pass --allow-host %s to opt in", host, host)
}

// ScanDynamic runs bounded OWASP API Top 10 live probes (API-101..API-106) against opts.TargetURL.
func ScanDynamic(ctx context.Context, opts DynamicOptions) ([]model.Finding, *Spec, error) {
	targetURL, err := ValidateTargetAllowed(opts.TargetURL, opts.AllowHosts)
	if err != nil {
		return nil, nil, err
	}
	client := newHTTPClient(opts.TimeoutSeconds)
	base := strings.TrimRight(targetURL.String(), "/")

	spec := opts.Spec
	if spec == nil {
		spec, err = FetchFromTarget(ctx, client, base, opts.SpecURL)
		if err != nil {
			return nil, nil, err
		}
	}

	burst := opts.RateLimitBurst
	if burst <= 0 {
		burst = 12
	}

	ops := spec.Operations()
	sort.Slice(ops, func(i, j int) bool {
		if ops[i].Path != ops[j].Path {
			return ops[i].Path < ops[j].Path
		}
		return ops[i].Method < ops[j].Method
	})

	algNoneToken := forgeAlgNoneJWT()
	secSc := secrets.New(4.5, nil)

	var (
		findings         []model.Finding
		firstGetEndpoint string
		traceChecked     bool
		headerChecked    bool
	)

	for _, op := range ops {
		if strings.Contains(op.Path, "{") {
			continue // skip templated paths without safe sample IDs
		}
		endpoint := base + op.Path
		route := op.Method + " " + op.Path
		isPublic := isPublicHealthRoute(op.Path)

		if op.Method == http.MethodGet && firstGetEndpoint == "" && !isPublic {
			firstGetEndpoint = endpoint
		}

		// API-102: unauthenticated access probe
		status, headers, body, reqErr := doProbe(ctx, client, op.Method, endpoint, map[string]string{
			"Origin": evilOrigin,
		})
		if reqErr != nil {
			continue
		}

		if !opts.AllowRules["API-102"] && !isPublic && (op.HasSecurity || op.Method != http.MethodGet) && status >= 200 && status < 300 {
			findings = append(findings, apiFinding("API-102", route, 1,
				fmt.Sprintf("Endpoint %s returned HTTP %d without any Authorization header", route, status), route))
		}

		// API-103: security headers and CORS reflection (checked once on first non-health response, plus any CORS reflection)
		if !opts.AllowRules["API-103"] {
			acao := headers.Get("Access-Control-Allow-Origin")
			acac := strings.EqualFold(headers.Get("Access-Control-Allow-Credentials"), "true")
			if (acao == evilOrigin || acao == "*") && acac {
				f := apiFinding("API-103", route, 1,
					fmt.Sprintf("Endpoint %s reflects untrusted Origin %q with Access-Control-Allow-Credentials: true", route, evilOrigin),
					"Access-Control-Allow-Origin: "+acao)
				f.Severity = model.SeverityHigh
				findings = append(findings, f)
			} else if !headerChecked && !isPublic {
				headerChecked = true
				var missing []string
				if headers.Get("X-Content-Type-Options") == "" {
					missing = append(missing, "X-Content-Type-Options")
				}
				if headers.Get("X-Frame-Options") == "" && headers.Get("Content-Security-Policy") == "" {
					missing = append(missing, "X-Frame-Options/CSP")
				}
				if len(missing) > 0 {
					findings = append(findings, apiFinding("API-103", route, 1,
						fmt.Sprintf("Endpoint %s is missing defensive security headers: %s", route, strings.Join(missing, ", ")), route))
				}
			}
		}

		// API-105: live response leaks (secrets, stack traces, sensitive JSON keys)
		if !opts.AllowRules["API-105"] && len(body) > 0 {
			findings = append(findings, inspectBodyLeaks(route, body, secSc)...)
		}

		// API-101: JWT alg:none probe on protected endpoints
		if !opts.AllowRules["API-101"] && !isPublic && op.HasSecurity {
			algStatus, _, algBody, algErr := doProbe(ctx, client, op.Method, endpoint, map[string]string{
				"Authorization": "Bearer " + algNoneToken,
			})
			if algErr == nil && algStatus >= 200 && algStatus < 300 {
				findings = append(findings, apiFinding("API-101", route, 1,
					fmt.Sprintf("Endpoint %s accepted a forged JWT using alg:none (HTTP %d)", route, algStatus),
					"Authorization: Bearer <alg:none>"))
				if !opts.AllowRules["API-105"] && len(algBody) > 0 {
					findings = append(findings, inspectBodyLeaks(route, algBody, secSc)...)
				}
			}
		}

		// API-106: HTTP TRACE check (once)
		if !traceChecked && !opts.AllowRules["API-106"] && !isPublic {
			traceChecked = true
			trStatus, _, _, trErr := doProbe(ctx, client, http.MethodTrace, endpoint, nil)
			if trErr == nil && trStatus == http.StatusOK {
				findings = append(findings, apiFinding("API-106", route, 1,
					fmt.Sprintf("Endpoint %s responded HTTP 200 to TRACE method", route), "TRACE "+op.Path))
			}
		}
	}

	// API-104: bounded rate-limit absence check
	if !opts.AllowRules["API-104"] && firstGetEndpoint != "" {
		sawRateLimit := false
		for i := 0; i < burst; i++ {
			st, hdr, _, reqErr := doProbe(ctx, client, http.MethodGet, firstGetEndpoint, nil)
			if reqErr != nil {
				break
			}
			if st == http.StatusTooManyRequests ||
				hdr.Get("X-RateLimit-Limit") != "" ||
				hdr.Get("RateLimit-Limit") != "" ||
				hdr.Get("X-RateLimit-Remaining") != "" {
				sawRateLimit = true
				break
			}
		}
		if !sawRateLimit {
			u, _ := url.Parse(firstGetEndpoint)
			route := "GET " + u.Path
			findings = append(findings, apiFinding("API-104", route, 1,
				fmt.Sprintf("No HTTP 429 or rate-limit headers detected on %s after %d rapid requests", route, burst), route))
		}
	}

	return findings, spec, nil
}

func doProbe(ctx context.Context, client *http.Client, method, target string, headers map[string]string) (int, http.Header, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, nil)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("User-Agent", "secgate-scanner/1.0")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxRespBytes))
	return resp.StatusCode, resp.Header, body, nil
}

func inspectBodyLeaks(route string, body []byte, secSc *secrets.Scanner) []model.Finding {
	var out []model.Finding
	lower := strings.ToLower(string(body))

	for _, marker := range stackTraceMarkers {
		if strings.Contains(lower, marker) {
			out = append(out, apiFinding("API-105", route, 1,
				fmt.Sprintf("Live response from %s exposed server stack trace marker %q", route, marker), route))
			return out
		}
	}

	// Check JSON response keys for sensitive fields
	var parsed any
	if json.Unmarshal(body, &parsed) == nil {
		keys := map[string]bool{}
		collectJSONKeys(parsed, keys, 0)
		var leaked []string
		for k := range keys {
			if sensitiveFields[strings.ToLower(k)] {
				leaked = append(leaked, k)
			}
		}
		if len(leaked) > 0 {
			sort.Strings(leaked)
			out = append(out, apiFinding("API-105", route, 1,
				fmt.Sprintf("Live response from %s exposed sensitive JSON field(s): %s", route, strings.Join(leaked, ", ")), route))
		}
	}

	// Re-use secret scanner for leaked credentials inside live API bodies (always masked!)
	for _, sf := range secSc.ScanContent(route, body) {
		out = append(out, apiFinding("API-105", route, 1,
			fmt.Sprintf("Live response from %s leaked credential pattern (%s)", route, sf.RuleID), sf.Snippet))
	}
	return out
}

func collectJSONKeys(v any, keys map[string]bool, depth int) {
	if depth > 5 {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			keys[k] = true
			collectJSONKeys(val, keys, depth+1)
		}
	case []any:
		for _, item := range t {
			collectJSONKeys(item, keys, depth+1)
		}
	}
}

func forgeAlgNoneJWT() string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"secgate-probe","role":"admin"}`))
	return hdr + "." + pay + "."
}
