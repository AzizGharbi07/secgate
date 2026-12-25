package eval

import (
	"context"
	"testing"
)

func TestEvalAccuracyAndZeroSecretLeakage(t *testing.T) {
	m, err := Run(context.Background())
	if err != nil {
		t.Fatalf("eval.Run failed: %v", err)
	}
	t.Logf("eval metrics: rules=%d TP=%d FP=%d FN=%d TN=%d precision=%.3f recall=%.3f f1=%.3f fp_rate=%.3f leaks=%d dur=%dms",
		m.TotalRules, m.TruePositives, m.FalsePositives, m.FalseNegatives, m.TrueNegatives,
		m.Precision, m.Recall, m.F1, m.FalsePosRate, m.RawSecretLeaks, m.DurationMs)
	if !m.Passed(0.95, 0.95, 0.05) {
		t.Fatalf("eval failed quality gates: %+v", m)
	}
}
