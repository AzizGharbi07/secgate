package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunVersionAndRules(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := Run([]string{"version"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("version exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "secgate ") {
		t.Fatalf("unexpected version output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"rules", "--scanner", "secrets"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("rules exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "SEC-001") || strings.Contains(out.String(), "CNT-001") {
		t.Fatalf("unexpected filtered rules output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"rules", "--format", "json", "--scanner", "openapi"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("rules json exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"API-101"`) {
		t.Fatalf("expected API-101 in JSON rules output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"nope"}, &out, &errBuf); code != ExitError {
		t.Fatalf("expected ExitError for unknown command, got %d", code)
	}
}
