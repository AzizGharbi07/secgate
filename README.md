# `secgate` — Polyglot Container, Secret & OWASP API Security Scanner (`v1.0.0`)

[![CI](https://github.com/AzizGharbi07/secgate/actions/workflows/ci.yml/badge.svg)](https://github.com/AzizGharbi07/secgate/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/Go-1.24-00ADD8?logo=go&logoColor=white)
![SARIF](https://img.shields.io/badge/SARIF-2.1.0-2ea44f)
![OWASP](https://img.shields.io/badge/OWASP-API%20Top%2010%20(2023)-blue)
![SQLite](https://img.shields.io/badge/SQLite-Pure--Go%20WAL-003B57?logo=sqlite&logoColor=white)
![Docker](https://img.shields.io/badge/Distroless-Non--Root%2065532-2496ED?logo=docker&logoColor=white)

A fast, single-binary **static + dynamic DevSecOps security gate** written in **Go 1.24** that scans repositories, Dockerfiles, Docker Compose manifests, and OpenAPI specifications/live endpoints for leaked secrets, container misconfigurations, and **OWASP API Top 10 (2023)** vulnerabilities — emitting **OASIS SARIF 2.1.0** directly into the **GitHub Security tab**, plus self-contained HTML reports, SQLite history, and a read-only dashboard with Prometheus metrics.

---

## Problem Statement

Modern engineering teams in Germany's cybersecurity and enterprise sectors routinely ship polyglot services (Python, Java, TypeScript, Go) where security failures slip past code review because:

1. **Secrets leak silently into Git history & container layers:** API keys, JWTs, database DSNs, and private keys end up in `.env` files, `ENV` directives, or Compose configs — and naive scanners echo raw secrets back into CI logs.
2. **Insecure container defaults reach production:** Unpinned `:latest` images, root final stages, `privileged: true`, `/var/run/docker.sock` mounts, and `curl | sh` installers dramatically widen blast radius.
3. **API vulnerabilities evade static linters:** OpenAPI specs expose `password_hash` or unauthenticated admin endpoints while live services accept forged JWT `alg:none` tokens, reflect arbitrary CORS origins with credentials, leak stack traces, or omit rate limiting.
4. **Disconnected tooling hurts adoption:** Teams ignore standalone reports unless findings surface inline as **SARIF 2.1.0** annotations inside Pull Requests and the GitHub Security tab.

`secgate` solves all four with a **zero-CGO Go static binary**, **bounded goroutine worker pools**, **mandatory secret redaction**, **AST-accurate Compose parsing**, **safe opt-in dynamic API probing**, and a **reusable composite GitHub Action** verified against this entire portfolio (**Projects 1–4**).

---

## System Architecture

```mermaid
flowchart LR
    CLI["secgate CLI / GitHub Action\n(Single Static Go 1.24 Binary)"] --> CFG[".secgate.yml & .secgateignore\n(Config + Allow Rules)"]
    CFG --> POOL["Concurrent File Walker\n(Bounded Goroutine Pool)"]
    POOL --> SEC["Secret Engine\n(SEC-001..009 · Regex + Shannon Entropy\nMandatory Redaction)"]
    POOL --> CNT["Container & Compose Engine\n(CNT-001..007 Multi-stage Parser\nCMP-001..008 yaml.Node AST)"]
    CLI --> API["OpenAPI Static & Dynamic Engine\n(API-001..005 · API-101..106\nHost Allowlist Guardrail)"]
    SEC & CNT & API --> NORM["Deterministic Finding Pipeline\n(SHA-256 Fingerprint · Baseline Filter)"]
    NORM --> SARIF["OASIS SARIF 2.1.0\n-> GitHub Security Tab"]
    NORM --> HTML["HTML / JSON / Terminal\n(XSS-Escaped Dark UI)"]
    NORM --> DB[("SQLite WAL Store\n(Embedded Migrations + Indexes)")]
    DB -->|"query_only(1) Read-Only"| DASH["Embedded Web Dashboard (:8090)\n& Prometheus /metrics"]
    DASH -. "Scrape" .-> PROM["Prometheus + Grafana\n(--profile observability)"]
```

## Concurrent Scan & Redaction Pipeline

```mermaid
flowchart LR
    WALK["filepath.WalkDir\n(Skip .git, vendor, binary, >2MiB)"] --> CHAN["Buffered Job Channel\n(4 × workers)"]
    CHAN --> W1["Worker Goroutine 1"]
    CHAN --> W2["Worker Goroutine 2"]
    CHAN --> WN["Worker Goroutine N"]
    W1 & W2 & WN --> REDACT["redact.MaskSecret / MaskLine\n(Zero Raw Secret Invariant)"]
    REDACT --> SORT["Deterministic Sort\n(Path, Line, RuleID, Fingerprint)"]
    SORT --> GATE["Severity Gate\n(Exit 0 PASS · Exit 2 BLOCKED)"]
```

---

## Built-In Rule Catalog (35 Rules)

### Secret Detection (`secrets` — 9 rules)

| Rule | Severity | Ref | Check |
| --- | --- | --- | --- |
| `SEC-001` | `CRITICAL` | CWE-798 | AWS Access Key ID (`AKIA`/`ASIA` + 16 chars) |
| `SEC-002` | `CRITICAL` | CWE-798 | AWS Secret Access Key assignment |
| `SEC-003` | `CRITICAL` | CWE-798 | GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`) |
| `SEC-004` | `CRITICAL` | CWE-321 | PEM-encoded private key material |
| `SEC-005` | `HIGH` | CWE-798 | Generic hardcoded password / secret / API key assignment |
| `SEC-006` | `CRITICAL` | CWE-798 | Cloud / SaaS API keys (OpenAI, Stripe `sk_live_`, Slack, Google) |
| `SEC-007` | `HIGH` | CWE-798 | Database / broker connection URI with embedded credentials |
| `SEC-008` | `HIGH` | CWE-798 | Hardcoded JSON Web Token (`eyJ...`) |
| `SEC-009` | `MEDIUM` | CWE-798 | High Shannon-entropy (`H >= 4.5`) sensitive assignment |

> Every secret rule enforces **inline suppression** (`secgate:ignore [RULE_ID]`), placeholder/UUID/hex-SHA/template false-positive filters, and **mandatory redaction** (`ghp_****...****xyz9` or `****`) before any `Finding` is constructed.

### Dockerfile & Compose Hardening (`container` — 15 rules)

| Rule | Severity | Ref | Check |
| --- | --- | --- | --- |
| `CNT-001` | `HIGH` | CWE-250 | Final Dockerfile stage runs as root (missing non-root `USER`) |
| `CNT-002` | `MEDIUM` | CWE-1104 | Unpinned base image (`:latest` or missing tag/digest) |
| `CNT-003` | `HIGH` | CWE-798 | Hardcoded secret in `ENV` or `ARG` |
| `CNT-004` | `HIGH` | CWE-829 | Remote script piped into shell (`curl`/`wget ... \| sh`) |
| `CNT-005` | `MEDIUM` | CWE-829 | `ADD` used for URL or non-archive path instead of `COPY` |
| `CNT-006` | `LOW` | CWE-754 | Missing `HEALTHCHECK` in non-distroless final stage |
| `CNT-007` | `HIGH` | CWE-732 | Overly permissive `chmod 777` or `sudo` installed in image |
| `CMP-001` | `CRITICAL` | CWE-250 | Compose service runs with `privileged: true` |
| `CMP-002` | `CRITICAL` | CWE-250 | Docker socket (`/var/run/docker.sock`) bind mount |
| `CMP-003` | `HIGH` | CWE-250 | Host namespace sharing (`network_mode`/`pid`/`ipc: host`) |
| `CMP-004` | `HIGH` | CWE-250 | Dangerous Linux capability (`ALL`, `SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`) |
| `CMP-005` | `MEDIUM` | CWE-1104 | Unpinned Compose service `image:` |
| `CMP-006` | `HIGH` | CWE-798 | Hardcoded non-templated secret in Compose `environment:` |
| `CMP-007` | `LOW` | CWE-200 | Sensitive infra port (`3306`/`5432`/`6379`/`9092`/`27017`) exposed without `127.0.0.1:` |
| `CMP-008` | `LOW` | CWE-250 | Custom-built service missing `security_opt: [no-new-privileges:true]` |

### OpenAPI OWASP API Top 10 (`openapi` — 11 rules)

| Rule | Mode | Severity | OWASP | Check |
| --- | --- | --- | --- | --- |
| `API-001` | Static | `HIGH` | API2:2023 | Non-health endpoint missing `security` requirement |
| `API-002` | Static | `MEDIUM` | API8:2023 | Non-localhost plaintext `http://` server URL |
| `API-003` | Static | `HIGH` | API3:2023 | Sensitive fields (`password_hash`, `secret`, `ssn`, etc.) in 2xx schema |
| `API-004` | Static | `MEDIUM` | API4:2023 | Unbounded collection `GET` without pagination or `maxItems` |
| `API-005` | Static | `LOW` | API9:2023 | Unauthenticated debug/internal/admin/dev-token route in spec |
| `API-101` | Dynamic | `CRITICAL` | API2:2023 | Forged JWT `alg:none` accepted with `2xx` |
| `API-102` | Dynamic | `HIGH` | API2:2023 | Protected or mutating endpoint returns `2xx` without `Authorization` |
| `API-103` | Dynamic | `MEDIUM`/`HIGH` | API8:2023 | Missing security headers or credentialed CORS reflection |
| `API-104` | Dynamic | `MEDIUM` | API4:2023 | No `429` or `X-RateLimit-*` headers detected across bounded burst |
| `API-105` | Dynamic | `HIGH` | API3:2023 | Live response leaks secrets, sensitive JSON keys, or stack traces |
| `API-106` | Dynamic | `MEDIUM` | API8:2023 | Dangerous HTTP `TRACE` method enabled (`200 OK`) |

---

## Automated Accuracy Evaluation & Benchmarks

### Detection Accuracy & Zero-Leakage Gate (`secgate eval`)

Run automatically on every PR in GitHub Actions against a curated 35-rule labeled ground-truth corpus + 9 hard false-positive traps (UUIDs, SHA digests, `.env.example`, dev URIs, hardened distroless Dockerfile, hardened Compose, and hardened `httptest` OpenAPI server):

| Metric | Measured Result | CI Gate Threshold |
| --- | --- | --- |
| Rules Tested | `35 / 35` (`TP=35`, `FN=0`) | — |
| Hard Negatives Passed | `9 / 9` (`TN=9`, `FP=0`) | — |
| **Precision / Recall / F1** | **`1.000` / `1.000` / `1.000`** | `>= 0.95` |
| False Positive Rate | **`0.000`** | `<= 0.05` |
| **Raw Secret Leaks** (JSON, SARIF, HTML, SQLite) | **`0`** | **`== 0`** |

### Concurrency & SARIF Serialization Benchmarks (`internal/bench`)

Measured on a 200-file synthetic polyglot repository (`~7.5 KiB`/file) in **GitHub Actions CI (`ubuntu-latest`, 4-vCPU Intel Xeon 6973P-C)** and locally (**Windows `amd64`, 12-thread Intel Core i5-13420H**):

| Benchmark | CI Throughput (`ubuntu-latest`) | CI Latency | Local Throughput (Windows) |
| --- | --- | --- | --- |
| `BenchmarkWorkerPoolScaling/workers=1` | `258.9 files/s` (`1.97 MB/s`) | `773 ms` | `121.4 files/s` (`0.92 MB/s`) |
| `BenchmarkWorkerPoolScaling/workers=2` | `494.7 files/s` (`3.77 MB/s`) | `403 ms` | `452.8 files/s` (`3.50 MB/s`) |
| `BenchmarkWorkerPoolScaling/workers=4` | `589.3 files/s` (`4.47 MB/s`) | `340 ms` | `705.9 files/s` (`5.26 MB/s`) |
| **`BenchmarkWorkerPoolScaling/workers=8`** | **`591.7 files/s` (`4.52 MB/s`)** | **`337 ms`** | **`1,038 files/s` (`7.96 MB/s`)** |
| **`BenchmarkSARIFRender` (200 findings)** | **`217.07 MB/s`** | **`0.58 ms`** | **`192.84 MB/s` (`0.66 ms`)** |

*(`secgate eval` completed in `15 ms` in CI run [`51781130638`](https://github.com/AzizGharbi07/secgate/actions/runs/51781130638) with `TP=35, FP=0, FN=0, TN=9, raw_secret_leaks=0`.)*

---

## Quickstart

### Option A: One-Command Docker Compose Demo

Runs the intentionally vulnerable `demo-vuln-api`, executes `secgate` against `examples/vulnerable-sample` + live `http://demo-vuln-api:8088`, persists findings into SQLite, and launches the read-only web dashboard:

```bash
# Core stack: demo-vuln-api + secgate-scanner + read-only dashboard (:8090)
docker compose up --build

# Optional: include Prometheus (:9090) & Grafana (:3000) observability profile
docker compose --profile observability up --build
```

Open:
- **Security Dashboard (Read-Only SQLite):** `http://localhost:8090`
- **Prometheus Metrics:** `http://localhost:8090/metrics`
- **Grafana (`--profile observability`):** `http://localhost:3000` (`admin` / `change-me-local`)

### Option B: CLI Usage

```bash
# Build static binary
CGO_ENABLED=0 go build -trimpath -o secgate ./cmd/secgate

# Scan a repository for secrets & container issues and emit SARIF + HTML
./secgate scan --scanners secrets,container --fail-on high \
  --sarif secgate.sarif --html secgate.html --db secgate.db .

# Scan an OpenAPI spec + live local API (non-local hosts require --allow-host)
./secgate scan --scanners openapi --target http://localhost:8080 --fail-on medium

# Serve persisted SQLite history in read-only mode
./secgate serve --db secgate.db --addr :8090

# List rules or run automated evaluation gate
./secgate rules
./secgate eval --min-precision 0.95 --min-recall 0.95 --max-fp-rate 0.05
```

### Option C: Reusable GitHub Action (with Security Tab SARIF Upload)

```yaml
security-gate:
  runs-on: ubuntu-latest
  permissions:
    contents: read
    security-events: write
  steps:
    - uses: actions/checkout@v4
    - name: Run secgate security scan
      uses: AzizGharbi07/secgate@v1
      with:
        path: "."
        scanners: "secrets,container"
        fail-on: "high"
        upload-sarif: "true"
```

---

## Real-World Portfolio Integration

`secgate` is not just a standalone tool — it runs as a real CI `security-gate` uploading SARIF 2.1.0 directly into the GitHub Security tab across **all five portfolio repositories**:

- [`secgate`](https://github.com/AzizGharbi07/secgate) (self-scan dogfooding gate)
- [`smard-elt-monitor`](https://github.com/AzizGharbi07/smard-elt-monitor) (Project 1 — Python/dbt ELT Pipeline)
- [`gdpr-rag-assistant`](https://github.com/AzizGharbi07/gdpr-rag-assistant) (Project 2 — GDPR RAG Assistant)
- [`smard-sql-agent`](https://github.com/AzizGharbi07/smard-sql-agent) (Project 3 — Guardrailed Text-to-SQL Agent)
- [`sepa-ledger-platform`](https://github.com/AzizGharbi07/sepa-ledger-platform) (Project 4 — Java/Spring Boot SEPA Ledger)

---

## Tech Choices & Tradeoffs

| Choice | Why | Tradeoff |
| --- | --- | --- |
| **Pure-Go SQLite (`modernc.org/sqlite`)** | Keeps `CGO_ENABLED=0` static builds running on `distroless/static:nonroot` with zero glibc/libsqlite dependencies. | Slightly larger binary (~12 MB) and lower write concurrency than PostgreSQL — ideal for single-node scan history. |
| **Stdlib `flag` + `log/slog` + `net/http`** | Minimal dependency footprint (only `yaml.v3` + `modernc.org/sqlite`), fast compile times, zero supply-chain bloat. | Fewer CLI niceties (e.g., auto-completions) than Cobra. |
| **`yaml.Node` AST for Compose Parsing** | Preserves exact source line numbers for SARIF PR annotations and supports both map and list `environment:` syntax. | More verbose traversal code than unmarshaling into plain structs. |
| **Host Allowlist Guardrail for Dynamic API Probes** | Prevents accidental active scanning of external/production systems while enabling safe localhost/Docker probing by default. | External staging scans require explicit `--allow-host <host>`. |
| **Embedded Dashboard SPA (no JS bundler)** | Zero Node/npm build step inside Go Docker images; uses DOM APIs (`textContent`) to eliminate XSS risks. | Simpler UI aesthetics than React/Angular, optimized for fast ops triage. |

---

## Milestone Delivery History

- [x] **M1 (`v0.1.0`)**: Go 1.24 module, `golangci-lint` v2 config, core domain models, secret redaction, `.secgate.yml` loader, 35-rule catalog, CLI skeleton, and CI.
- [x] **M2 (`v0.2.0`)**: Bounded goroutine file walker, regex + Shannon entropy secret scanner (`SEC-001..009`), multi-stage Dockerfile (`CNT-001..007`), and `yaml.Node` Compose AST scanner (`CMP-001..008`).
- [x] **M3 (`v0.3.0`)**: OpenAPI static/dynamic OWASP API Top 10 scanner (`API-001..005`, `API-101..106`), reusable `demo-vuln-api`, SARIF 2.1.0 / HTML / JSON / terminal reporters, WAL + read-only SQLite store, and `secgate scan`.
- [x] **M4 (`v0.4.0`)**: Embedded read-only dashboard SPA with Prometheus `/metrics`, non-root distroless Dockerfiles, `docker-compose.yml` (+ observability profile), reusable composite `action.yml`, and CI `self-security-gate` with SARIF upload.
- [x] **M5 (`v1.0.0`)**: Automated 35-rule accuracy eval gate (`secgate eval`), worker-pool & SARIF benchmarks, recruiter-ready docs, and portfolio-wide CI integration (`v1.0.0` / `v1`).
