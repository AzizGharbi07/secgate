package config

import (
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/AzizGharbi07/secgate/internal/model"
	"gopkg.in/yaml.v3"
)

const (
	DefaultMaxFileBytes          = 2 * 1024 * 1024 // 2 MiB
	DefaultEntropyThreshold      = 4.5
	DefaultRateLimitBurst        = 12
	DefaultRequestTimeoutSeconds = 5
)

// OpenAPIConfig controls static and dynamic OpenAPI scanning behavior.
type OpenAPIConfig struct {
	AllowHosts            []string `yaml:"allow_hosts"`
	RateLimitBurst        int      `yaml:"rate_limit_burst"`
	RequestTimeoutSeconds int      `yaml:"request_timeout_seconds"`
}

// Config represents the .secgate.yml configuration file schema.
type Config struct {
	Scanners         []string      `yaml:"scanners"`
	FailOn           string        `yaml:"fail_on"`
	ExcludePaths     []string      `yaml:"exclude_paths"`
	AllowRules       []string      `yaml:"allow_rules"`
	MaxFileBytes     int64         `yaml:"max_file_bytes"`
	Workers          int           `yaml:"workers"`
	EntropyThreshold float64       `yaml:"entropy_threshold"`
	OpenAPI          OpenAPIConfig `yaml:"openapi"`
}

// Default returns a Config populated with safe, production-ready defaults.
func Default() Config {
	return Config{
		Scanners:         []string{string(model.ScannerSecrets), string(model.ScannerContainer)},
		FailOn:           strings.ToLower(string(model.SeverityHigh)),
		ExcludePaths:     []string{},
		AllowRules:       []string{},
		MaxFileBytes:     DefaultMaxFileBytes,
		Workers:          0,
		EntropyThreshold: DefaultEntropyThreshold,
		OpenAPI: OpenAPIConfig{
			AllowHosts:            []string{},
			RateLimitBurst:        DefaultRateLimitBurst,
			RequestTimeoutSeconds: DefaultRequestTimeoutSeconds,
		},
	}
}

// Load reads and validates a YAML config file. If path is empty, defaults are returned.
func Load(path string) (Config, error) {
	cfg := Default()
	if strings.TrimSpace(path) == "" {
		return cfg, nil
	}

	data, err := os.ReadFile(path) // #nosec G304 -- config path is explicitly passed by CLI user
	if err != nil {
		return cfg, fmt.Errorf("read config %q: %w", path, err)
	}

	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config %q: %w", path, err)
	}

	if cfg.MaxFileBytes == 0 {
		cfg.MaxFileBytes = DefaultMaxFileBytes
	}
	if cfg.EntropyThreshold == 0 {
		cfg.EntropyThreshold = DefaultEntropyThreshold
	}
	if cfg.OpenAPI.RateLimitBurst == 0 {
		cfg.OpenAPI.RateLimitBurst = DefaultRateLimitBurst
	}
	if cfg.OpenAPI.RequestTimeoutSeconds == 0 {
		cfg.OpenAPI.RequestTimeoutSeconds = DefaultRequestTimeoutSeconds
	}
	if len(cfg.Scanners) == 0 {
		cfg.Scanners = []string{string(model.ScannerSecrets), string(model.ScannerContainer)}
	}
	if cfg.FailOn == "" {
		cfg.FailOn = strings.ToLower(string(model.SeverityHigh))
	}

	if err := cfg.Validate(); err != nil {
		return cfg, fmt.Errorf("invalid config %q: %w", path, err)
	}
	return cfg, nil
}

// Validate checks configuration constraints and returns a descriptive error on violation.
func (c Config) Validate() error {
	if _, err := model.ParseSeverity(c.FailOn); err != nil {
		return err
	}
	if len(c.Scanners) == 0 {
		return fmt.Errorf("at least one scanner must be enabled")
	}
	for _, s := range c.Scanners {
		if _, err := model.ParseScannerType(s); err != nil {
			return err
		}
	}
	if c.MaxFileBytes < 1024 {
		return fmt.Errorf("max_file_bytes must be >= 1024 (got %d)", c.MaxFileBytes)
	}
	if c.Workers < 0 || c.Workers > 256 {
		return fmt.Errorf("workers must be between 0 and 256 (got %d)", c.Workers)
	}
	if c.EntropyThreshold < 1.0 || c.EntropyThreshold > 8.0 {
		return fmt.Errorf("entropy_threshold must be between 1.0 and 8.0 (got %.2f)", c.EntropyThreshold)
	}
	if c.OpenAPI.RateLimitBurst < 1 || c.OpenAPI.RateLimitBurst > 100 {
		return fmt.Errorf("openapi.rate_limit_burst must be between 1 and 100 (got %d)", c.OpenAPI.RateLimitBurst)
	}
	if c.OpenAPI.RequestTimeoutSeconds < 1 || c.OpenAPI.RequestTimeoutSeconds > 60 {
		return fmt.Errorf("openapi.request_timeout_seconds must be between 1 and 60 (got %d)", c.OpenAPI.RequestTimeoutSeconds)
	}
	return nil
}

// EffectiveWorkers resolves Workers == 0 to the host CPU count (minimum 1).
func (c Config) EffectiveWorkers() int {
	if c.Workers > 0 {
		return c.Workers
	}
	n := runtime.NumCPU()
	if n < 1 {
		return 1
	}
	return n
}

// ParsedScanners returns validated, deduplicated scanner types in order.
func (c Config) ParsedScanners() ([]model.ScannerType, error) {
	seen := make(map[model.ScannerType]bool, len(c.Scanners))
	out := make([]model.ScannerType, 0, len(c.Scanners))
	for _, raw := range c.Scanners {
		st, err := model.ParseScannerType(raw)
		if err != nil {
			return nil, err
		}
		if !seen[st] {
			seen[st] = true
			out = append(out, st)
		}
	}
	return out, nil
}
