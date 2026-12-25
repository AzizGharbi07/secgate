package openapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const maxSpecBytes = 5 * 1024 * 1024 // 5 MiB

// Spec represents the subset of an OpenAPI 3.x (or Swagger 2.0) document used for security analysis.
type Spec struct {
	OpenAPI     string                    `json:"openapi" yaml:"openapi"`
	Swagger     string                    `json:"swagger" yaml:"swagger"`
	Info        SpecInfo                  `json:"info" yaml:"info"`
	Servers     []Server                  `json:"servers" yaml:"servers"`
	Security    []map[string][]string     `json:"security" yaml:"security"`
	Paths       map[string]map[string]any `json:"paths" yaml:"paths"`
	Components  Components                `json:"components" yaml:"components"`
	Definitions map[string]Schema         `json:"definitions" yaml:"definitions"`
	Source      string                    `json:"-" yaml:"-"`
}

// SpecInfo holds API metadata.
type SpecInfo struct {
	Title   string `json:"title" yaml:"title"`
	Version string `json:"version" yaml:"version"`
}

// Server describes a declared server URL.
type Server struct {
	URL string `json:"url" yaml:"url"`
}

// Components holds OpenAPI 3.x reusable schemas.
type Components struct {
	Schemas map[string]Schema `json:"schemas" yaml:"schemas"`
}

// Schema represents a JSON Schema object subset.
type Schema struct {
	Ref        string            `json:"$ref" yaml:"$ref"`
	Type       string            `json:"type" yaml:"type"`
	MaxItems   int               `json:"maxItems" yaml:"maxItems"`
	Items      *Schema           `json:"items" yaml:"items"`
	Properties map[string]Schema `json:"properties" yaml:"properties"`
}

// Operation represents a parsed HTTP operation from Paths.
type Operation struct {
	Path           string
	Method         string
	HasSecurity    bool
	ExplicitPublic bool
	Parameters     []Parameter
	Responses      map[string]Response
}

// Parameter describes an OpenAPI operation parameter.
type Parameter struct {
	Name string `json:"name" yaml:"name"`
	In   string `json:"in" yaml:"in"`
}

// Response describes an OpenAPI operation response object.
type Response struct {
	Content map[string]MediaType `json:"content" yaml:"content"`
	Schema  *Schema              `json:"schema" yaml:"schema"` // Swagger 2.0
}

// MediaType wraps a schema under a content type.
type MediaType struct {
	Schema *Schema `json:"schema" yaml:"schema"`
}

// LoadFile reads and parses a local JSON or YAML OpenAPI specification.
func LoadFile(path string) (*Spec, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- spec path is supplied explicitly by caller
	if err != nil {
		return nil, fmt.Errorf("read OpenAPI spec %q: %w", path, err)
	}
	return Parse(data, path)
}

// FetchFromTarget downloads an OpenAPI spec from specURL or probes standard paths under baseURL.
func FetchFromTarget(ctx context.Context, client *http.Client, baseURL, specURL string) (*Spec, error) {
	var candidates []string
	if strings.TrimSpace(specURL) != "" {
		candidates = []string{strings.TrimSpace(specURL)}
	} else {
		base := strings.TrimRight(baseURL, "/")
		candidates = []string{
			base + "/openapi.json",
			base + "/v3/api-docs",
			base + "/swagger.json",
		}
	}

	var lastErr error
	for _, u := range candidates {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "secgate-scanner/1.0")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxSpecBytes))
		_ = resp.Body.Close()
		if readErr != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
			lastErr = fmt.Errorf("GET %s returned status %d", u, resp.StatusCode)
			continue
		}
		spec, parseErr := Parse(body, u)
		if parseErr != nil {
			lastErr = parseErr
			continue
		}
		return spec, nil
	}
	return nil, fmt.Errorf("could not fetch OpenAPI spec: %w", lastErr)
}

// Parse parses JSON or YAML bytes into a Spec.
func Parse(data []byte, source string) (*Spec, error) {
	var spec Spec
	trimmed := strings.TrimSpace(string(data))
	if strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal(data, &spec); err != nil {
			return nil, fmt.Errorf("parse OpenAPI JSON %q: %w", source, err)
		}
	} else {
		if err := yaml.Unmarshal(data, &spec); err != nil {
			return nil, fmt.Errorf("parse OpenAPI YAML %q: %w", source, err)
		}
	}
	if spec.OpenAPI == "" && spec.Swagger == "" && len(spec.Paths) == 0 {
		return nil, fmt.Errorf("invalid OpenAPI document %q: missing openapi/swagger version and paths", source)
	}
	spec.Source = source
	return &spec, nil
}

// Operations flattens Paths into typed Operation entries.
func (s *Spec) Operations() []Operation {
	globalSec := len(s.Security) > 0
	var out []Operation
	for p, item := range s.Paths {
		for method, rawOp := range item {
			upper := strings.ToUpper(method)
			switch upper {
			case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			default:
				continue
			}
			opBytes, err := json.Marshal(rawOp)
			if err != nil {
				continue
			}
			var decoded struct {
				Security   []map[string][]string `json:"security"`
				Parameters []Parameter           `json:"parameters"`
				Responses  map[string]Response   `json:"responses"`
			}
			if err := json.Unmarshal(opBytes, &decoded); err != nil {
				continue
			}
			hasSec := globalSec
			explicitPublic := false
			if decoded.Security != nil {
				if len(decoded.Security) == 0 {
					hasSec = false
					explicitPublic = true
				} else {
					hasSec = true
				}
			}
			out = append(out, Operation{
				Path:           p,
				Method:         upper,
				HasSecurity:    hasSec,
				ExplicitPublic: explicitPublic,
				Parameters:     decoded.Parameters,
				Responses:      decoded.Responses,
			})
		}
	}
	return out
}

// ResolveSchema resolves local #/components/schemas/... and #/definitions/... references.
func (s *Spec) ResolveSchema(sc *Schema, depth int) *Schema {
	if sc == nil || depth > 5 {
		return nil
	}
	if sc.Ref == "" {
		return sc
	}
	const v3Prefix = "#/components/schemas/"
	const v2Prefix = "#/definitions/"
	if strings.HasPrefix(sc.Ref, v3Prefix) {
		name := strings.TrimPrefix(sc.Ref, v3Prefix)
		if target, ok := s.Components.Schemas[name]; ok {
			return s.ResolveSchema(&target, depth+1)
		}
	}
	if strings.HasPrefix(sc.Ref, v2Prefix) {
		name := strings.TrimPrefix(sc.Ref, v2Prefix)
		if target, ok := s.Definitions[name]; ok {
			return s.ResolveSchema(&target, depth+1)
		}
	}
	return sc
}

func newHTTPClient(timeoutSeconds int) *http.Client {
	if timeoutSeconds <= 0 {
		timeoutSeconds = 5
	}
	return &http.Client{
		Timeout: time.Duration(timeoutSeconds) * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
