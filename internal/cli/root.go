package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"text/tabwriter"

	"github.com/AzizGharbi07/secgate/internal/rules"
	"github.com/AzizGharbi07/secgate/internal/version"
)

// Exit codes returned by secgate.
const (
	ExitOK      = 0
	ExitError   = 1
	ExitBlocked = 2
)

// Run executes the CLI command router and returns a process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return ExitError
	}

	switch args[0] {
	case "version", "--version", "-v":
		_, _ = fmt.Fprintf(stdout, "secgate %s (commit %s, built %s)\n", version.Version, version.Commit, version.Date)
		return ExitOK
	case "rules":
		return runRules(args[1:], stdout, stderr)
	case "scan":
		_, _ = fmt.Fprintln(stderr, "scan command will be enabled in milestone M3")
		return ExitError
	case "serve":
		_, _ = fmt.Fprintln(stderr, "serve command will be enabled in milestone M4")
		return ExitError
	case "eval":
		_, _ = fmt.Fprintln(stderr, "eval command will be enabled in milestone M5")
		return ExitError
	case "help", "--help", "-h":
		printUsage(stdout)
		return ExitOK
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printUsage(stderr)
		return ExitError
	}
}

func runRules(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "table", "Output format: table or json")
	scannerFilter := fs.String("scanner", "", "Optional filter by scanner (secrets, container, openapi)")
	if err := fs.Parse(args); err != nil {
		return ExitError
	}

	all := rules.All()
	filtered := all[:0]
	filter := strings.ToLower(strings.TrimSpace(*scannerFilter))
	for _, r := range all {
		if filter != "" && string(r.Scanner) != filter {
			continue
		}
		filtered = append(filtered, r)
	}

	if strings.EqualFold(*format, "json") {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(filtered); err != nil {
			_, _ = fmt.Fprintf(stderr, "encode rules JSON: %v\n", err)
			return ExitError
		}
		return ExitOK
	}

	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ID\tSCANNER\tSEVERITY\tREF\tNAME")
	for _, r := range filtered {
		ref := r.OWASP
		if ref == "" {
			ref = r.CWE
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.ID, r.Scanner, r.Severity, ref, r.Name)
	}
	if err := tw.Flush(); err != nil {
		_, _ = fmt.Fprintf(stderr, "flush rules table: %v\n", err)
		return ExitError
	}
	return ExitOK
}

// NewLogger builds a structured slog.Logger configured for text or JSON output.
func NewLogger(format string, out io.Writer) *slog.Logger {
	opts := &slog.HandlerOptions{Level: slog.LevelInfo}
	if strings.EqualFold(strings.TrimSpace(format), "json") {
		return slog.New(slog.NewJSONHandler(out, opts))
	}
	return slog.New(slog.NewTextHandler(out, opts))
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `secgate - Polyglot Container, Secret & OWASP API Top 10 Security Scanner

Usage:
  secgate <command> [flags]

Commands:
  scan     Scan a repository, container config, or OpenAPI spec/URL
  serve    Start the read-only security dashboard & Prometheus metrics server
  rules    List built-in security rules (table or JSON)
  eval     Run the automated detection accuracy & secret-redaction evaluation suite
  version  Print version information
  help     Show this help message`)
}
