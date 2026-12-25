package rules

import (
	"testing"

	"github.com/AzizGharbi07/secgate/internal/model"
)

func TestCatalogCompleteness(t *testing.T) {
	all := All()
	if len(all) != 35 {
		t.Fatalf("expected 35 built-in rules (9 secrets + 7 dockerfile + 8 compose + 11 openapi), got %d", len(all))
	}

	seen := map[string]bool{}
	for _, r := range all {
		if r.ID == "" || r.Name == "" || r.Description == "" || r.Remediation == "" {
			t.Fatalf("incomplete rule metadata: %+v", r)
		}
		if seen[r.ID] {
			t.Fatalf("duplicate rule ID: %s", r.ID)
		}
		seen[r.ID] = true
		if _, ok := ByID(r.ID); !ok {
			t.Fatalf("ByID missing rule %s", r.ID)
		}
		if r.Scanner == model.ScannerOpenAPI && r.OWASP == "" {
			t.Fatalf("OpenAPI rule %s missing OWASP mapping", r.ID)
		}
	}
}
