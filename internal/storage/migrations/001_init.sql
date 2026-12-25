CREATE TABLE IF NOT EXISTS scans (
    id            TEXT PRIMARY KEY,
    version       TEXT NOT NULL,
    target        TEXT NOT NULL,
    started_at    TEXT NOT NULL,
    finished_at   TEXT NOT NULL,
    duration_ms   INTEGER NOT NULL,
    files_scanned INTEGER NOT NULL,
    scanners_json TEXT NOT NULL,
    fail_on       TEXT NOT NULL,
    gate_passed   INTEGER NOT NULL,
    total_count   INTEGER NOT NULL,
    critical_cnt  INTEGER NOT NULL,
    high_cnt      INTEGER NOT NULL,
    medium_cnt    INTEGER NOT NULL,
    low_cnt       INTEGER NOT NULL,
    info_cnt      INTEGER NOT NULL,
    sarif_json    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id      TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    fingerprint  TEXT NOT NULL,
    rule_id      TEXT NOT NULL,
    scanner      TEXT NOT NULL,
    severity     TEXT NOT NULL,
    title        TEXT NOT NULL,
    message      TEXT NOT NULL,
    file_path    TEXT NOT NULL,
    start_line   INTEGER NOT NULL,
    end_line     INTEGER NOT NULL,
    snippet      TEXT NOT NULL DEFAULT '',
    remediation  TEXT NOT NULL DEFAULT '',
    cwe          TEXT NOT NULL DEFAULT '',
    owasp        TEXT NOT NULL DEFAULT '',
    UNIQUE(scan_id, fingerprint)
);
