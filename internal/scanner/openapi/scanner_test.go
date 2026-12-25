package openapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/AzizGharbi07/secgate/internal/demoapi"
)

func TestOpenAPIScannerAgainstDemoVulnAPI(t *testing.T) {
	srv := httptest.NewServer(demoapi.NewHandler())
	defer srv.Close()

	dynFindings, spec, err := ScanDynamic(context.Background(), DynamicOptions{
		TargetURL:      srv.URL,
		RateLimitBurst: 5,
		TimeoutSeconds: 3,
	})
	if err != nil {
		t.Fatalf("ScanDynamic failed: %v", err)
	}
	staticFindings := ScanStatic(spec, nil)

	got := map[string]bool{}
	for _, f := range append(staticFindings, dynFindings...) {
		got[f.RuleID] = true
	}

	for _, want := range []string{
		"API-001", "API-002", "API-003", "API-004", "API-005",
		"API-101", "API-102", "API-103", "API-104", "API-105", "API-106",
	} {
		if !got[want] {
			t.Fatalf("expected OpenAPI rule %s to trigger; got=%v", want, got)
		}
	}
}

func TestOpenAPIScannerAgainstHardenedAPI(t *testing.T) {
	const specJSON = `{
		"openapi": "3.0.3",
		"info": {"title": "Hardened API", "version": "1.0.0"},
		"servers": [{"url": "https://api.hardened.example"}],
		"security": [{"bearerAuth": []}],
		"paths": {
			"/api/v1/health": {"get": {"security": [], "responses": {"200": {"description": "OK"}}}},
			"/api/v1/items": {
				"get": {
					"parameters": [{"name": "limit", "in": "query"}],
					"responses": {
						"200": {
							"description": "OK",
							"content": {"application/json": {"schema": {"type": "array", "items": {"type": "object", "properties": {"id": {"type": "string"}}}}}}
						}
					}
				}
			}
		}
	}`

	mux := http.NewServeMux()
	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(specJSON))
	})
	mux.HandleFunc("/api/v1/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/api/v1/items", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-RateLimit-Limit", "60")
		if r.Method == http.MethodTrace {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	dynFindings, spec, err := ScanDynamic(context.Background(), DynamicOptions{
		TargetURL:      srv.URL,
		RateLimitBurst: 3,
		TimeoutSeconds: 3,
	})
	if err != nil {
		t.Fatalf("ScanDynamic failed: %v", err)
	}
	all := append(ScanStatic(spec, nil), dynFindings...)
	if len(all) != 0 {
		t.Fatalf("expected 0 findings against hardened API, got %+v", all)
	}
}

func TestTargetSafetyGuardrail(t *testing.T) {
	if _, err := ValidateTargetAllowed("https://api.external-prod.example", nil); err == nil {
		t.Fatal("expected external host to be blocked by default")
	} else if !strings.Contains(err.Error(), "--allow-host") {
		t.Fatalf("expected opt-in hint in error, got: %v", err)
	}
	if _, err := ValidateTargetAllowed("https://api.external-prod.example", []string{"api.external-prod.example"}); err != nil {
		t.Fatalf("expected allowlisted host to pass, got: %v", err)
	}
	if _, err := ValidateTargetAllowed("http://127.0.0.1:8088", nil); err != nil {
		t.Fatalf("expected loopback host to pass, got: %v", err)
	}
}
