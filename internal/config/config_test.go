package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDefaultsAndFile(t *testing.T) {
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load default failed: %v", err)
	}
	if cfg.EffectiveWorkers() < 1 {
		t.Fatalf("expected >= 1 worker, got %d", cfg.EffectiveWorkers())
	}
	scanners, err := cfg.ParsedScanners()
	if err != nil || len(scanners) != 2 {
		t.Fatalf("unexpected scanners: %v, err=%v", scanners, err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, ".secgate.yml")
	content := `
scanners:
  - secrets
  - secrets
  - openapi
fail_on: medium
exclude_paths:
  - testdata/**
workers: 4
entropy_threshold: 4.8
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load file failed: %v", err)
	}
	if loaded.EffectiveWorkers() != 4 || loaded.FailOn != "medium" {
		t.Fatalf("unexpected loaded config: %+v", loaded)
	}
	dedup, err := loaded.ParsedScanners()
	if err != nil || len(dedup) != 2 {
		t.Fatalf("expected deduplicated scanners [secrets, openapi], got %v (%v)", dedup, err)
	}
}

func TestValidateRejectsInvalidValues(t *testing.T) {
	cfg := Default()
	cfg.FailOn = "urgent"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for invalid fail_on")
	}
	cfg = Default()
	cfg.EntropyThreshold = 9.5
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for invalid entropy threshold")
	}
	cfg = Default()
	cfg.Workers = 999
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for invalid workers")
	}
}
