package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/AzizGharbi07/secgate/internal/config"
	"github.com/AzizGharbi07/secgate/internal/model"
	"github.com/AzizGharbi07/secgate/internal/report"
	"github.com/AzizGharbi07/secgate/internal/scanner/container"
	"github.com/AzizGharbi07/secgate/internal/scanner/openapi"
	"github.com/AzizGharbi07/secgate/internal/scanner/secrets"
	"github.com/AzizGharbi07/secgate/internal/storage"
	"github.com/AzizGharbi07/secgate/internal/version"
	"github.com/AzizGharbi07/secgate/internal/walker"
)

type multiStringFlag []string

func (m *multiStringFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(v string) error { *m = append(*m, v); return nil }

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var allowHosts multiStringFlag
	scannersFlag := fs.String("scanners", "", "Comma-separated scanners: secrets,container,openapi")
	specFlag := fs.String("spec", "", "Path to local OpenAPI JSON/YAML specification")
	specURLFlag := fs.String("spec-url", "", "Explicit OpenAPI spec URL when using --target")
	targetFlag := fs.String("target", "", "Live base URL for dynamic OpenAPI OWASP checks")
	fs.Var(&allowHosts, "allow-host", "Opt-in host allowed for dynamic OpenAPI probing (repeatable)")
	workersFlag := fs.Int("workers", 0, "Worker goroutines (0 = auto CPU count)")
	failOnFlag := fs.String("fail-on", "", "Severity gate threshold: critical, high, medium, low, info, none")
	sarifFlag := fs.String("sarif", "", "Write OASIS SARIF 2.1.0 report to path")
	htmlFlag := fs.String("html", "", "Write self-contained HTML report to path")
	jsonFlag := fs.String("json", "", "Write JSON report to path")
	dbFlag := fs.String("db", "", "Persist scan results into SQLite database path")
	baselineFlag := fs.String("baseline", "", "Optional previous JSON report path; suppress matching fingerprints")
	cfgFlag := fs.String("config", "", "Path to .secgate.yml config file")
	logFormat := fs.String("log-format", "text", "Log format: text or json")
	quiet := fs.Bool("quiet", false, "Suppress terminal table output")

	if err := fs.Parse(args); err != nil {
		return ExitError
	}

	logger := NewLogger(*logFormat, stderr)

	scanPath := "."
	if fs.NArg() > 0 {
		scanPath = fs.Arg(0)
	}

	cfgPath := *cfgFlag
	if cfgPath == "" {
		candidate := filepath.Join(scanPath, ".secgate.yml")
		if _, err := os.Stat(candidate); err == nil {
			cfgPath = candidate
		}
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config error: %v\n", err)
		return ExitError
	}

	if strings.TrimSpace(*scannersFlag) != "" {
		parts := strings.Split(*scannersFlag, ",")
		cfg.Scanners = make([]string, 0, len(parts))
		for _, p := range parts {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				cfg.Scanners = append(cfg.Scanners, trimmed)
			}
		}
	}
	if strings.TrimSpace(*failOnFlag) != "" {
		cfg.FailOn = strings.TrimSpace(*failOnFlag)
	}
	if *workersFlag > 0 {
		cfg.Workers = *workersFlag
	}
	if len(allowHosts) > 0 {
		cfg.OpenAPI.AllowHosts = append(cfg.OpenAPI.AllowHosts, allowHosts...)
	}

	if err := cfg.Validate(); err != nil {
		_, _ = fmt.Fprintf(stderr, "invalid options: %v\n", err)
		return ExitError
	}

	enabledScanners, err := cfg.ParsedScanners()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "invalid scanners: %v\n", err)
		return ExitError
	}
	failOn, err := model.ParseSeverity(cfg.FailOn)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "invalid fail-on: %v\n", err)
		return ExitError
	}

	allowRuleMap := map[string]bool{}
	for _, r := range cfg.AllowRules {
		allowRuleMap[strings.ToUpper(strings.TrimSpace(r))] = true
	}

	want := map[model.ScannerType]bool{}
	for _, s := range enabledScanners {
		want[s] = true
	}

	started := time.Now().UTC()
	ctx := context.Background()

	var (
		allFindings  []model.Finding
		filesScanned int
	)

	var fileScanners []walker.FileScanner
	if want[model.ScannerSecrets] {
		fileScanners = append(fileScanners, secrets.New(cfg.EntropyThreshold, cfg.AllowRules))
	}
	if want[model.ScannerContainer] {
		fileScanners = append(fileScanners, container.New(cfg.AllowRules))
	}

	if len(fileScanners) > 0 {
		res, walkErr := walker.Run(ctx, walker.Options{
			Root:         scanPath,
			Workers:      cfg.EffectiveWorkers(),
			MaxFileBytes: cfg.MaxFileBytes,
			ExcludePaths: cfg.ExcludePaths,
		}, fileScanners...)
		if walkErr != nil {
			_, _ = fmt.Fprintf(stderr, "scan error: %v\n", walkErr)
			return ExitError
		}
		allFindings = append(allFindings, res.Findings...)
		filesScanned = res.FilesScanned
	}

	if want[model.ScannerOpenAPI] {
		var parsedSpec *openapi.Spec
		if strings.TrimSpace(*specFlag) != "" {
			parsedSpec, err = openapi.LoadFile(*specFlag)
			if err != nil {
				_, _ = fmt.Fprintf(stderr, "openapi spec error: %v\n", err)
				return ExitError
			}
			allFindings = append(allFindings, openapi.ScanStatic(parsedSpec, allowRuleMap)...)
		}
		if strings.TrimSpace(*targetFlag) != "" {
			dynFindings, fetchedSpec, dynErr := openapi.ScanDynamic(ctx, openapi.DynamicOptions{
				TargetURL:      *targetFlag,
				SpecURL:        *specURLFlag,
				Spec:           parsedSpec,
				AllowHosts:     cfg.OpenAPI.AllowHosts,
				AllowRules:     allowRuleMap,
				RateLimitBurst: cfg.OpenAPI.RateLimitBurst,
				TimeoutSeconds: cfg.OpenAPI.RequestTimeoutSeconds,
			})
			if dynErr != nil {
				_, _ = fmt.Fprintf(stderr, "openapi dynamic scan error: %v\n", dynErr)
				return ExitError
			}
			if parsedSpec == nil && fetchedSpec != nil {
				allFindings = append(allFindings, openapi.ScanStatic(fetchedSpec, allowRuleMap)...)
			}
			allFindings = append(allFindings, dynFindings...)
		}
	}

	if strings.TrimSpace(*baselineFlag) != "" {
		allFindings, err = filterBaseline(allFindings, *baselineFlag)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "baseline error: %v\n", err)
			return ExitError
		}
	}

	model.SortFindings(allFindings)
	finished := time.Now().UTC()

	targetLabel := scanPath
	if strings.TrimSpace(*targetFlag) != "" {
		targetLabel = scanPath + " + " + *targetFlag
	}

	rep := &model.ScanReport{
		ID:           newScanID(started),
		Version:      version.Version,
		Target:       model.NormalizePath(targetLabel),
		StartedAt:    started,
		FinishedAt:   finished,
		DurationMs:   finished.Sub(started).Milliseconds(),
		FilesScanned: filesScanned,
		Scanners:     enabledScanners,
		FailOn:       failOn,
		Findings:     allFindings,
	}
	rep.ComputeSummary()

	if *sarifFlag != "" {
		if err := report.WriteSARIF(rep, *sarifFlag); err != nil {
			_, _ = fmt.Fprintf(stderr, "write SARIF failed: %v\n", err)
			return ExitError
		}
	}
	if *htmlFlag != "" {
		if err := report.WriteHTML(rep, *htmlFlag); err != nil {
			_, _ = fmt.Fprintf(stderr, "write HTML failed: %v\n", err)
			return ExitError
		}
	}
	if *jsonFlag != "" {
		if err := report.WriteJSON(rep, *jsonFlag); err != nil {
			_, _ = fmt.Fprintf(stderr, "write JSON failed: %v\n", err)
			return ExitError
		}
	}
	if *dbFlag != "" {
		store, dbErr := storage.Open(ctx, *dbFlag)
		if dbErr != nil {
			_, _ = fmt.Fprintf(stderr, "open sqlite failed: %v\n", dbErr)
			return ExitError
		}
		saveErr := store.SaveScan(ctx, rep)
		_ = store.Close()
		if saveErr != nil {
			_, _ = fmt.Fprintf(stderr, "persist scan failed: %v\n", saveErr)
			return ExitError
		}
	}

	logger.Info("scan completed",
		"scan_id", rep.ID,
		"files", rep.FilesScanned,
		"findings", rep.Summary.Total,
		"duration_ms", rep.DurationMs,
		"gate_passed", rep.GatePassed,
	)

	if !*quiet {
		if err := report.WriteTerminal(rep, stdout); err != nil {
			_, _ = fmt.Fprintf(stderr, "write terminal report failed: %v\n", err)
			return ExitError
		}
	}

	if !rep.GatePassed {
		return ExitBlocked
	}
	return ExitOK
}

func filterBaseline(findings []model.Finding, path string) ([]model.Finding, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- user-specified baseline JSON file
	if err != nil {
		return nil, err
	}
	var prev model.ScanReport
	if err := json.Unmarshal(data, &prev); err != nil {
		return nil, err
	}
	known := make(map[string]bool, len(prev.Findings))
	for _, f := range prev.Findings {
		known[f.Fingerprint] = true
	}
	out := make([]model.Finding, 0, len(findings))
	for _, f := range findings {
		if !known[f.Fingerprint] {
			out = append(out, f)
		}
	}
	return out, nil
}

func newScanID(t time.Time) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("scan-%s-%s", t.UTC().Format("20060102T150405Z"), hex.EncodeToString(b[:]))
}
