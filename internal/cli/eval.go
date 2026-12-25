package cli

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/AzizGharbi07/secgate/internal/eval"
)

func runEval(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	fs.SetOutput(stderr)
	minPrecision := fs.Float64("min-precision", 0.95, "Minimum required precision")
	minRecall := fs.Float64("min-recall", 0.95, "Minimum required recall")
	maxFPRate := fs.Float64("max-fp-rate", 0.05, "Maximum allowed false-positive rate")
	asJSON := fs.Bool("json", false, "Print evaluation metrics as JSON")
	if err := fs.Parse(args); err != nil {
		return ExitError
	}

	m, err := eval.Run(context.Background())
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "eval error: %v\n", err)
		return ExitError
	}

	if *asJSON {
		data, err := m.FormatJSON()
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "marshal eval metrics: %v\n", err)
			return ExitError
		}
		_, _ = fmt.Fprintf(stdout, "%s\n", data)
	} else {
		_, _ = fmt.Fprintf(stdout,
			"secgate eval | rules=%d | TP=%d FP=%d FN=%d TN=%d | precision=%.3f recall=%.3f f1=%.3f fp_rate=%.3f | raw_secret_leaks=%d | duration=%dms\n",
			m.TotalRules, m.TruePositives, m.FalsePositives, m.FalseNegatives, m.TrueNegatives,
			m.Precision, m.Recall, m.F1, m.FalsePosRate, m.RawSecretLeaks, m.DurationMs,
		)
	}

	if !m.Passed(*minPrecision, *minRecall, *maxFPRate) {
		_, _ = fmt.Fprintf(stderr, "eval gate FAILED (thresholds: precision>=%.2f recall>=%.2f fp_rate<=%.2f leaks==0)\n",
			*minPrecision, *minRecall, *maxFPRate)
		return ExitBlocked
	}
	return ExitOK
}
