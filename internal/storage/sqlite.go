package storage

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/AzizGharbi07/secgate/internal/model"
	"github.com/AzizGharbi07/secgate/internal/report"
	_ "modernc.org/sqlite" // Pure-Go SQLite driver (CGO_ENABLED=0).
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// ScanRecord is a summary row returned from the scans table.
type ScanRecord struct {
	ID           string              `json:"id"`
	Version      string              `json:"version"`
	Target       string              `json:"target"`
	StartedAt    string              `json:"started_at"`
	FinishedAt   string              `json:"finished_at"`
	DurationMs   int64               `json:"duration_ms"`
	FilesScanned int                 `json:"files_scanned"`
	Scanners     []model.ScannerType `json:"scanners"`
	FailOn       string              `json:"fail_on"`
	GatePassed   bool                `json:"gate_passed"`
	TotalCount   int                 `json:"total_count"`
	Critical     int                 `json:"critical"`
	High         int                 `json:"high"`
	Medium       int                 `json:"medium"`
	Low          int                 `json:"low"`
	Info         int                 `json:"info"`
}

// Store provides read-write SQLite persistence with WAL mode and embedded migrations.
type Store struct {
	db *sql.DB
}

// ReadOnlyStore provides least-privilege read-only SQLite access enforced by query_only(1).
type ReadOnlyStore struct {
	db *sql.DB
}

// Open initializes a read-write SQLite store and applies pending embedded migrations.
func Open(ctx context.Context, path string) (*Store, error) {
	slash := filepath.ToSlash(path)
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)", slash)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", path, err)
	}
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite %q: %w", path, err)
	}
	s := &Store{db: db}
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// OpenReadOnly opens an existing SQLite database in strict read-only query_only(1) mode.
func OpenReadOnly(ctx context.Context, path string) (*ReadOnlyStore, error) {
	slash := filepath.ToSlash(path)
	dsn := fmt.Sprintf("file:%s?_pragma=query_only(1)&_pragma=busy_timeout(5000)", slash)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open read-only sqlite %q: %w", path, err)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping read-only sqlite %q: %w", path, err)
	}
	return &ReadOnlyStore{db: db}, nil
}

// Close closes the underlying database connection.
func (s *Store) Close() error { return s.db.Close() }

// Close closes the underlying read-only database connection.
func (r *ReadOnlyStore) Close() error { return r.db.Close() }

// Exec exposes raw Exec strictly for verifying read-only rejection in tests.
func (r *ReadOnlyStore) Exec(ctx context.Context, query string) error {
	_, err := r.db.ExecContext(ctx, query)
	return err
}

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version    TEXT PRIMARY KEY,
			applied_at TEXT NOT NULL
		)`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	entries, err := migrationsFS.ReadDir("migrations")
	if err != nil {
		return err
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		var exists int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM schema_migrations WHERE version = ?`, e.Name()).Scan(&exists); err != nil {
			return err
		}
		if exists > 0 {
			continue
		}
		sqlBytes, err := migrationsFS.ReadFile("migrations/" + e.Name())
		if err != nil {
			return err
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, string(sqlBytes)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("apply migration %s: %w", e.Name(), err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`,
			e.Name(), time.Now().UTC().Format(time.RFC3339)); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// SaveScan persists a ScanReport and its findings idempotently inside a single transaction.
func (s *Store) SaveScan(ctx context.Context, r *model.ScanReport) error {
	scannersJSON, err := json.Marshal(r.Scanners)
	if err != nil {
		return err
	}
	sarifBytes, err := report.RenderSARIF(r)
	if err != nil {
		return err
	}

	gatePassed := 0
	if r.GatePassed {
		gatePassed = 1
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO scans (
			id, version, target, started_at, finished_at, duration_ms, files_scanned,
			scanners_json, fail_on, gate_passed, total_count, critical_cnt, high_cnt,
			medium_cnt, low_cnt, info_cnt, sarif_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			version=excluded.version,
			target=excluded.target,
			finished_at=excluded.finished_at,
			duration_ms=excluded.duration_ms,
			files_scanned=excluded.files_scanned,
			scanners_json=excluded.scanners_json,
			fail_on=excluded.fail_on,
			gate_passed=excluded.gate_passed,
			total_count=excluded.total_count,
			critical_cnt=excluded.critical_cnt,
			high_cnt=excluded.high_cnt,
			medium_cnt=excluded.medium_cnt,
			low_cnt=excluded.low_cnt,
			info_cnt=excluded.info_cnt,
			sarif_json=excluded.sarif_json
	`,
		r.ID,
		r.Version,
		r.Target,
		r.StartedAt.UTC().Format(time.RFC3339),
		r.FinishedAt.UTC().Format(time.RFC3339),
		r.DurationMs,
		r.FilesScanned,
		string(scannersJSON),
		string(r.FailOn),
		gatePassed,
		r.Summary.Total,
		r.Summary.BySeverity[model.SeverityCritical],
		r.Summary.BySeverity[model.SeverityHigh],
		r.Summary.BySeverity[model.SeverityMedium],
		r.Summary.BySeverity[model.SeverityLow],
		r.Summary.BySeverity[model.SeverityInfo],
		string(sarifBytes),
	)
	if err != nil {
		_ = tx.Rollback()
		return err
	}

	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO findings (
			scan_id, fingerprint, rule_id, scanner, severity, title, message,
			file_path, start_line, end_line, snippet, remediation, cwe, owasp
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(scan_id, fingerprint) DO UPDATE SET
			rule_id=excluded.rule_id,
			scanner=excluded.scanner,
			severity=excluded.severity,
			title=excluded.title,
			message=excluded.message,
			file_path=excluded.file_path,
			start_line=excluded.start_line,
			end_line=excluded.end_line,
			snippet=excluded.snippet,
			remediation=excluded.remediation,
			cwe=excluded.cwe,
			owasp=excluded.owasp
	`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	defer func() { _ = stmt.Close() }()

	for _, f := range r.Findings {
		if _, err := stmt.ExecContext(ctx,
			r.ID, f.Fingerprint, f.RuleID, string(f.Scanner), string(f.Severity),
			f.Title, f.Message, f.FilePath, f.StartLine, f.EndLine,
			f.Snippet, f.Remediation, f.CWE, f.OWASP,
		); err != nil {
			_ = tx.Rollback()
			return err
		}
	}

	return tx.Commit()
}

// ListScans returns recent scan summaries ordered newest-first.
func (r *ReadOnlyStore) ListScans(ctx context.Context, limit int) ([]ScanRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, version, target, started_at, finished_at, duration_ms, files_scanned,
		       scanners_json, fail_on, gate_passed, total_count, critical_cnt, high_cnt,
		       medium_cnt, low_cnt, info_cnt
		FROM scans
		ORDER BY started_at DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []ScanRecord
	for rows.Next() {
		rec, err := scanRecordRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// GetScan returns a single scan summary by ID.
func (r *ReadOnlyStore) GetScan(ctx context.Context, id string) (ScanRecord, bool, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT id, version, target, started_at, finished_at, duration_ms, files_scanned,
		       scanners_json, fail_on, gate_passed, total_count, critical_cnt, high_cnt,
		       medium_cnt, low_cnt, info_cnt
		FROM scans WHERE id = ?`, id)
	rec, err := scanRecordRow(row)
	if err == sql.ErrNoRows {
		return ScanRecord{}, false, nil
	}
	if err != nil {
		return ScanRecord{}, false, err
	}
	return rec, true, nil
}

// GetScanSARIF retrieves the stored SARIF 2.1.0 JSON for a scan ID.
func (r *ReadOnlyStore) GetScanSARIF(ctx context.Context, id string) ([]byte, bool, error) {
	var raw string
	err := r.db.QueryRowContext(ctx, `SELECT sarif_json FROM scans WHERE id = ?`, id).Scan(&raw)
	if err == sql.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return []byte(raw), true, nil
}

// ListFindings returns findings for a scan with optional severity, scanner, and substring filters.
func (r *ReadOnlyStore) ListFindings(ctx context.Context, scanID, severity, scanner, query string) ([]model.Finding, error) {
	clauses := []string{"scan_id = ?"}
	args := []any{scanID}
	if sev := strings.ToUpper(strings.TrimSpace(severity)); sev != "" {
		clauses = append(clauses, "severity = ?")
		args = append(args, sev)
	}
	if sc := strings.ToLower(strings.TrimSpace(scanner)); sc != "" {
		clauses = append(clauses, "scanner = ?")
		args = append(args, sc)
	}
	if q := strings.TrimSpace(query); q != "" {
		like := "%" + strings.ToLower(q) + "%"
		clauses = append(clauses, "(LOWER(file_path) LIKE ? OR LOWER(rule_id) LIKE ? OR LOWER(message) LIKE ? OR LOWER(title) LIKE ?)")
		args = append(args, like, like, like, like)
	}

	sqlQuery := fmt.Sprintf(`
		SELECT fingerprint, rule_id, scanner, severity, title, message,
		       file_path, start_line, end_line, snippet, remediation, cwe, owasp
		FROM findings
		WHERE %s
		ORDER BY file_path, start_line, rule_id`, strings.Join(clauses, " AND ")) // #nosec G201 -- WHERE clauses are static placeholders; values are bound via query parameters

	rows, err := r.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]model.Finding, 0)
	for rows.Next() {
		var f model.Finding
		var scStr, sevStr string
		if err := rows.Scan(
			&f.Fingerprint, &f.RuleID, &scStr, &sevStr, &f.Title, &f.Message,
			&f.FilePath, &f.StartLine, &f.EndLine, &f.Snippet, &f.Remediation, &f.CWE, &f.OWASP,
		); err != nil {
			return nil, err
		}
		f.Scanner = model.ScannerType(scStr)
		f.Severity = model.Severity(sevStr)
		out = append(out, f)
	}
	return out, rows.Err()
}

type scannerRow interface {
	Scan(dest ...any) error
}

func scanRecordRow(row scannerRow) (ScanRecord, error) {
	var rec ScanRecord
	var scannersJSON string
	var gatePassed int
	if err := row.Scan(
		&rec.ID, &rec.Version, &rec.Target, &rec.StartedAt, &rec.FinishedAt,
		&rec.DurationMs, &rec.FilesScanned, &scannersJSON, &rec.FailOn, &gatePassed,
		&rec.TotalCount, &rec.Critical, &rec.High, &rec.Medium, &rec.Low, &rec.Info,
	); err != nil {
		return ScanRecord{}, err
	}
	rec.GatePassed = gatePassed == 1
	_ = json.Unmarshal([]byte(scannersJSON), &rec.Scanners)
	return rec, nil
}
