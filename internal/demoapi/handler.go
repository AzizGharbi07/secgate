package demoapi

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
)

const openAPISpecJSON = `{
  "openapi": "3.0.3",
  "info": {
    "title": "Demo Vulnerable API (secgate target)",
    "version": "1.0.0"
  },
  "servers": [
    { "url": "http://api.demo.corp" }
  ],
  "paths": {
    "/api/v1/health": {
      "get": {
        "summary": "Health check",
        "responses": { "200": { "description": "OK" } }
      }
    },
    "/api/v1/admin/users": {
      "get": {
        "summary": "List users (vulnerable to JWT alg:none and exposes password_hash)",
        "security": [{ "bearerAuth": [] }],
        "responses": {
          "200": {
            "description": "User list",
            "content": {
              "application/json": {
                "schema": {
                  "type": "array",
                  "items": {
                    "type": "object",
                    "properties": {
                      "id": { "type": "string" },
                      "email": { "type": "string" },
                      "password_hash": { "type": "string" }
                    }
                  }
                }
              }
            }
          }
        }
      }
    },
    "/api/v1/reports/export": {
      "get": {
        "summary": "Export reports (missing auth, reflective CORS, no rate limit)",
        "responses": {
          "200": { "description": "Exported reports" }
        }
      },
      "post": {
        "summary": "Trigger report export without auth enforcement",
        "responses": {
          "200": { "description": "Export started" }
        }
      }
    },
    "/api/v1/debug/error": {
      "get": {
        "summary": "Debug endpoint leaking stack trace",
        "responses": {
          "500": { "description": "Internal error" }
        }
      }
    }
  }
}`

// NewHandler returns an intentionally vulnerable HTTP handler for local demos and scanner verification.
func NewHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(openAPISpecJSON))
	})

	mux.HandleFunc("/api/v1/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	// Intentionally accepts JWT alg:none and exposes password_hash.
	mux.HandleFunc("/api/v1/admin/users", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodTrace {
			w.WriteHeader(http.StatusOK)
			return
		}
		auth := r.Header.Get("Authorization")
		if !acceptsInsecureJWT(auth) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]map[string]string{
			{"id": "1", "email": "alice@demo.local", "password_hash": "$2a$10$demoHashOnlyNotReal000000"},
		})
	})

	// Intentionally missing auth, reflective CORS with credentials, and missing security headers.
	mux.HandleFunc("/api/v1/reports/export", func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"reports":["q1-revenue","q2-forecast"]}`))
	})

	// Intentionally leaks a stack trace.
	mux.HandleFunc("/api/v1/debug/error", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("Traceback (most recent call last):\n  File \"app.py\", line 42, in export\n"))
	})

	return mux
}

func acceptsInsecureJWT(auth string) bool {
	if !strings.HasPrefix(auth, "Bearer ") {
		return false
	}
	tok := strings.TrimPrefix(auth, "Bearer ")
	parts := strings.Split(tok, ".")
	if len(parts) < 2 {
		return false
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	if json.Unmarshal(hdrBytes, &hdr) != nil {
		return false
	}
	return strings.EqualFold(hdr.Alg, "none")
}
