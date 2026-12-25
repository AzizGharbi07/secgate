package report

import (
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/AzizGharbi07/secgate/internal/model"
)

// WriteTerminal renders a concise, deterministic human-readable report to w.
func WriteTerminal(r *model.ScanReport, w io.Writer) error {
	_, _ = fmt.Fprintf(w, "secgate %s | target=%s | files=%d | duration=%dms\n",
		r.Version, r.Target, r.FilesScanned, r.DurationMs)
	_, _ = fmt.Fprintf(w, "Summary: total=%d (CRITICAL=%d HIGH=%d MEDIUM=%d LOW=%d INFO=%d)\n",
		r.Summary.Total,
		r.Summary.BySeverity[model.SeverityCritical],
		r.Summary.BySeverity[model.SeverityHigh],
		r.Summary.BySeverity[model.SeverityMedium],
		r.Summary.BySeverity[model.SeverityLow],
		r.Summary.BySeverity[model.SeverityInfo],
	)

	if len(r.Findings) > 0 {
		_, _ = fmt.Fprintln(w)
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "SEVERITY\tRULE\tSCANNER\tLOCATION\tMESSAGE")
		for _, f := range r.Findings {
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s:%d\t%s\n",
				f.Severity, f.RuleID, f.Scanner, f.FilePath, f.StartLine, f.Message)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}

	_, _ = fmt.Fprintln(w)
	if r.GatePassed {
		_, _ = fmt.Fprintf(w, "Security gate PASSED (fail-on=%s)\n", r.FailOn)
	} else {
		_, _ = fmt.Fprintf(w, "Security gate BLOCKED (fail-on=%s)\n", r.FailOn)
	}
	return nil
}
