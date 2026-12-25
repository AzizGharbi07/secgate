package walker

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/AzizGharbi07/secgate/internal/model"
)

// File represents a discovered text file ready for concurrent scanning.
type File struct {
	AbsPath string
	RelPath string
	Content []byte
}

// FileScanner inspects a single File and returns any sanitized findings.
type FileScanner interface {
	ScanFile(file File) []model.Finding
}

// Options configures repository traversal and worker-pool concurrency.
type Options struct {
	Root         string
	Workers      int
	MaxFileBytes int64
	ExcludePaths []string
}

// Result holds aggregated findings and file traversal metrics.
type Result struct {
	Findings     []model.Finding
	FilesScanned int
}

var defaultSkipDirs = map[string]bool{
	".git":          true,
	"node_modules":  true,
	"vendor":        true,
	".venv":         true,
	"venv":          true,
	"dist":          true,
	"build":         true,
	".pytest_cache": true,
	"__pycache__":   true,
	".angular":      true,
	"target":        true,
}

// Run walks opts.Root and dispatches eligible text files across a bounded goroutine pool.
func Run(ctx context.Context, opts Options, scanners ...FileScanner) (Result, error) {
	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
		if workers < 1 {
			workers = 1
		}
	}
	maxBytes := opts.MaxFileBytes
	if maxBytes <= 0 {
		maxBytes = 2 * 1024 * 1024
	}

	rootAbs, err := filepath.Abs(opts.Root)
	if err != nil {
		return Result{}, err
	}

	patterns := append([]string{}, opts.ExcludePaths...)
	patterns = append(patterns, loadSecgateIgnore(rootAbs)...)

	jobs := make(chan string, workers*4)
	var (
		mu       sync.Mutex
		findings []model.Finding
		scanned  atomic.Int64
		wg       sync.WaitGroup
	)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for absPath := range jobs {
				if ctx.Err() != nil {
					return
				}
				rel, relErr := filepath.Rel(rootAbs, absPath)
				if relErr != nil {
					continue
				}
				relNorm := model.NormalizePath(rel)
				content, readErr := readTextFile(absPath, maxBytes)
				if readErr != nil || content == nil {
					continue
				}
				scanned.Add(1)
				f := File{
					AbsPath: absPath,
					RelPath: relNorm,
					Content: content,
				}
				var local []model.Finding
				for _, sc := range scanners {
					local = append(local, sc.ScanFile(f)...)
				}
				if len(local) > 0 {
					mu.Lock()
					findings = append(findings, local...)
					mu.Unlock()
				}
			}
		}()
	}

	walkErr := filepath.WalkDir(rootAbs, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		name := d.Name()
		if d.IsDir() {
			if p != rootAbs && defaultSkipDirs[name] {
				return filepath.SkipDir
			}
			rel, relErr := filepath.Rel(rootAbs, p)
			if relErr == nil && rel != "." && matchesAny(model.NormalizePath(rel)+"/", patterns) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, relErr := filepath.Rel(rootAbs, p)
		if relErr != nil {
			return nil
		}
		relNorm := model.NormalizePath(rel)
		if matchesAny(relNorm, patterns) {
			return nil
		}
		info, infoErr := d.Info()
		if infoErr != nil || info.Size() == 0 || info.Size() > maxBytes {
			return nil
		}
		select {
		case jobs <- p:
		case <-ctx.Done():
			return ctx.Err()
		}
		return nil
	})
	close(jobs)
	wg.Wait()

	if walkErr != nil && ctx.Err() == nil {
		return Result{}, walkErr
	}
	if ctx.Err() != nil {
		return Result{}, ctx.Err()
	}

	model.SortFindings(findings)
	return Result{
		Findings:     findings,
		FilesScanned: int(scanned.Load()),
	}, nil
}

func readTextFile(absPath string, maxBytes int64) ([]byte, error) {
	data, err := os.ReadFile(absPath) // #nosec G304 -- files are walked inside user-requested root
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes || len(data) == 0 {
		return nil, nil
	}
	probeLen := len(data)
	if probeLen > 512 {
		probeLen = 512
	}
	if bytes.IndexByte(data[:probeLen], 0) >= 0 {
		return nil, nil
	}
	return data, nil
}

func loadSecgateIgnore(rootAbs string) []string {
	ignorePath := filepath.Join(rootAbs, ".secgateignore")
	data, err := os.ReadFile(ignorePath) // #nosec G304 -- fixed filename inside user-requested root
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		out = append(out, trimmed)
	}
	return out
}

func matchesAny(relPath string, patterns []string) bool {
	relClean := strings.TrimSuffix(model.NormalizePath(relPath), "/")
	isDir := strings.HasSuffix(relPath, "/")
	for _, raw := range patterns {
		pat := strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
		if pat == "" {
			continue
		}
		pat = strings.TrimPrefix(pat, "./")
		if strings.HasSuffix(pat, "/**") {
			prefix := strings.TrimSuffix(pat, "/**")
			if prefix == relClean || strings.HasPrefix(relClean, prefix+"/") {
				return true
			}
			continue
		}
		if strings.HasPrefix(pat, "**/") {
			sub := strings.TrimPrefix(pat, "**/")
			if strings.HasSuffix(sub, "/**") {
				mid := strings.TrimSuffix(sub, "/**")
				if relClean == mid || strings.Contains(relClean, "/"+mid+"/") || strings.HasPrefix(relClean, mid+"/") || strings.HasSuffix(relClean, "/"+mid) {
					return true
				}
				continue
			}
			if ok, _ := path.Match(sub, path.Base(relClean)); ok {
				return true
			}
			if strings.Contains(relClean, "/"+sub) || strings.HasSuffix(relClean, sub) {
				return true
			}
			continue
		}
		if strings.HasSuffix(pat, "/") {
			prefix := strings.TrimSuffix(pat, "/")
			if isDir && relClean == prefix {
				return true
			}
			if strings.HasPrefix(relClean, prefix+"/") {
				return true
			}
			continue
		}
		if ok, _ := path.Match(pat, relClean); ok {
			return true
		}
		if ok, _ := path.Match(pat, path.Base(relClean)); ok {
			return true
		}
	}
	return false
}
