# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

Certification pipeline for the skvil ecosystem.
Deep static (and eventually dynamic) analysis engine that issues Skvil certificates to AI agent skills.

## Stack

| Component        | Crate / Tool                                    |
|------------------|-------------------------------------------------|
| HTTP server      | `axum 0.7` + `tokio`                            |
| Parallel analysis| `rayon` — parallel file scanning across cores   |
| Pattern matching | `regex` — compiled once at startup via `once_cell` |
| Hashing          | `sha2` — hardware-accelerated SHA-256           |
| Database         | `sqlx 0.7` + SQLite (WAL mode)                  |
| HTTP client      | `reqwest 0.11` — calls skvil API + skvil-genesis |
| Observability    | `tracing` + `tracing-subscriber` + `tower-http` TraceLayer |
| On-chain anchor  | `solana-sdk 2` + `solana-client 2` — SPL Memo (certification proof) |
| ZIP extraction   | `zip 2` — ClawHub skill downloads (deflate-only, no OpenSSL)       |

## Commands

```bash
# Dev (data/ dir is auto-created by db.rs on first run)
RUST_LOG=skvil_crucible=debug,tower_http=debug cargo run

# Production build
cargo build --release

# Lint
cargo clippy -- -D warnings
cargo fmt --check

# Test a skill — GitHub repo
curl -X POST http://localhost:4000/submit \
  -H 'Content-Type: application/json' \
  -d '{"skill_url":"https://github.com/Skvil-IA/skvil-skill"}'

# Test a skill — ClawHub (downloaded as ZIP)
curl -X POST http://localhost:4000/submit \
  -H 'Content-Type: application/json' \
  -d '{"skill_url":"https://clawhub.ai/owner/skill-slug"}'
```

There are no automated tests yet (`cargo test` passes vacuously).

## Configuration

Config is loaded from `config.toml` in the working directory, or from the path in `CONFIG_PATH` env var.

**Required fields:**
```toml
listen = "0.0.0.0:4000"
database_url = "sqlite:./data/crucible.db"
skvil_api_url = "https://api.skvil.com"
skvil_admin_secret = "change-me"
worker_threads = 4
recert_interval_hours = 24
clone_timeout_secs = 30
max_file_size_bytes = 52428800   # 50 MB
max_files_per_skill = 1000
```

**Optional fields** (skvil-genesis — Phase 2):
```toml
genesis_url = "https://genesis.skvil.com"
genesis_api_key = ""
```

**Optional fields** (multi-worker + pool sizing):
```toml
job_workers = 2          # number of parallel job workers (default: 2)
db_pool_size = 9         # SQLite pool max connections (default: job_workers * 2 + 5)
```

**Optional fields** (ClawHub proxy rotation — 429 mitigation):
```toml
webshare_api_key = "your-webshare-api-key"   # Webshare proxy pool for ClawHub downloads
clawhub_proxy_url = "http://user:pass@proxy:port"  # fixed fallback proxy (no Webshare)
clawhub_max_retries = 4                      # max retries on 429 (default: 4)
```
When `webshare_api_key` is set, proxies are fetched from Webshare at startup and rotated
randomly per ClawHub download attempt. On 429, retries with exponential backoff (up to 60s).
If Webshare fails, falls back to `clawhub_proxy_url` or direct connection.

**Optional fields** (Solana on-chain certification):
```toml
solana_rpc_url = "https://api.devnet.solana.com"
solana_keypair_path = "/opt/skvil-crucible/keypair.json"
solana_network = "devnet"          # "mainnet-beta" | "devnet" | "testnet" (default: "devnet")
```
When `solana_rpc_url` + `solana_keypair_path` are both set, each **safe** certification (score >= 80)
is anchored on Solana via an SPL Memo transaction. The `onchain_tx` JSON is stored in the
`certificates` table and exposed in `GET /cert/:hash` and callback payloads.
Keypair: `solana-keygen new --outfile keypair.json --no-bip39-passphrase`, `chmod 600 keypair.json`.

**Environment overrides** (for blue-green — both instances share one config.toml):
- `LISTEN_OVERRIDE` — overrides `listen` from config.toml (e.g. `127.0.0.1:4001`)

## Architecture

```
POST /submit ──→ SQLite job queue ──→ worker (spawn_blocking)
                                           │
                                    ┌──────┴──────┐
                                GitHub URL     ClawHub URL
                                    │              │
                             git clone        HTTP GET ZIP
                             --depth=1        + safe extract
                                    └──────┬──────┘
                                           │
                                    rayon parallel scan:
                                      collector → hasher → patterns → scorer
                                           │
                               ┌──────────┴──────────┐
                           passed                  failed
                               │                       │
                    INSERT certificates        revoke existing cert
                    (if safe → Solana          (UPDATE certificates
                     SPL Memo anchor)           SET revoked_at)
```

**Workers** (`src/queue/mod.rs`): N tokio tasks (configurable via `job_workers`, default 2), poll DB every 2s.
Uses `tokio::task::spawn_blocking` so CPU-intensive analysis doesn't block the async runtime.
Job claim is atomic (`UPDATE...RETURNING`) — SQLite WAL serializes writes so two workers never grab the same job.
Job status lifecycle: `pending → running → passed | failed | error`

**Skill sources**: Workers auto-detect the source from `skill_url`:
- **GitHub** (`github.com/...`) → `git clone --depth=1` (supports monorepo `/tree/branch/subpath`)
- **ClawHub** (`clawhub.ai/...`) → HTTP GET ZIP from `clawhub.ai/api/v1/download?slug=...`, extracted with zip-slip + symlink protection, 50MB limit. After extraction, analysis pipeline is identical.

**Graceful shutdown**: SIGTERM/SIGINT sets `draining` flag (health returns 503) and signals workers via `watch` channel.
Workers finish their current job before exiting — shutdown never interrupts in-flight analysis.
Worst-case wait = 1 full pipeline (~170s with dynamic).

**Scheduler** (`src/scheduler/mod.rs`): separate tokio task. Waits one full interval before first run.
Only enqueues re-cert jobs when the worker queue is idle. Batches up to 50 certs per run at priority 0.
All sleeps are interruptible via shutdown signal.

**Composite hash algorithm** matches `skvil-skill/lib/hasher.py` exactly:
sorted paths, `"path:sha256\n"` concatenated, then SHA-256'd. This ensures
the hash issued by the Pipeline matches what the client scanner reports.

## Static Analysis Details

**Collector** (`src/analysis/collector.rs`): walks the cloned repo and reads files with extensions:
`py js ts mjs cjs jsx tsx sh bash zsh lua rb php go rs c cpp h hpp yaml yml toml json env md txt`
Skips dirs: `node_modules __pycache__ .git target vendor dist build` and hidden dirs (`.`-prefixed).

**Patterns** (`src/analysis/patterns.rs`): ~32 regex patterns compiled once via `once_cell::Lazy`.
Categories: `network`, `credentials`, `shell`, `file_access`, `obfuscation`, `deserialization`, `native_code`, `reverse_shell`, `prompt_injection`, `environment`.

**Scorer** (`src/analysis/scorer.rs`) — deductions per finding:
- `low` → −5, `medium` → −15, `high` → −25, `critical` → −40
- Score ≥80 → `safe` (passes, certificate issued)
- Score 50–79 → `caution` (passes, certificate issued)
- Score <50 → `danger` (fails, no certificate; existing cert revoked)

## API Endpoints

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| GET | `/health` | No | Health check + DB + draining status (503 when draining) |
| POST | `/submit` | Optional `api_key` in body | Enqueue skill for analysis |
| GET | `/job/:id` | No | Poll job status + result |
| GET | `/cert/:hash` | No | Lookup certificate by composite hash |

## Key Files

| File | Purpose |
|------|---------|
| `src/main.rs` | Server bootstrap, AppState, routes |
| `src/config.rs` | Config struct (loaded from `config.toml`) |
| `src/models.rs` | Job, Certificate, Finding, AnalysisResult types |
| `src/db.rs` | SQLite pool init + DDL (auto-creates data dir) |
| `src/analysis/` | Static analysis: collector → hasher → patterns → scorer |
| `src/queue/mod.rs` | Job worker loop |
| `src/scheduler/mod.rs` | Periodic re-cert scheduler |
| `src/clients/skvil.rs` | Calls skvil main API (`/admin/certify`, `/admin/revoke`) |
| `src/clients/genesis.rs` | skvil-genesis sandbox client (Phase 2 stubs) |
| `src/clients/solana.rs` | Solana on-chain anchor (SPL Memo per certification) |
| `deploy/skvil-crucible-blue.service` | systemd unit — blue instance (port 4000) |
| `deploy/skvil-crucible-green.service` | systemd unit — green instance (port 4001) |
| `deploy/nginx-crucible.conf` | nginx upstream with health-check failover |

## ── TODO / Pending Decisions ──────────────────────────────────────────────────

These are blockers for the **Dynamic Analysis phase** (Phase 2).
Static analysis (Phase 1) is complete.

### Must resolve before Dynamic Phase:

- [ ] **skvil-genesis report endpoint** — `GET /api/v1/agents/{id}/report` does not exist yet.
  Expected response: `{ behaviors, network_calls, file_writes, passed }`.
  Stub client is in `src/clients/genesis.rs`. Genesis is the replacement for EvilFactory.

- [ ] **`cobaia-skill-tester` profile** — create this profile in skvil-genesis `profiles/`.
  It needs to: boot → install the target skill → execute it → report behaviors.

- [ ] **Skill installation method** in the cobaia:
  - Option A: `openclaw skill install <url>` inside the container
  - Option B: Inject files directly into the container at spawn time
  Decision affects genesis profile design and cobaia entrypoint.

- [ ] **Certificate levels** — currently only `level = "static"` is implemented.
  Options:
  - `static` — pattern analysis only (current)
  - `dynamic` — static + genesis sandbox (Phase 2)
  - Tiered by dev subscription plan?

### Nice to have:

- [ ] **skvil API `/pipeline/certify` endpoint** — currently `clients/skvil.rs` calls `/admin/certify` with admin secret.
  Add a dedicated endpoint in the skvil backend for Pipeline-to-skvil communication.
  File: `backend/app/routes/admin.py` in the skvil repo.

- [ ] **`/submit` auth** — `api_key` in request body is optional and not validated.
  Options: validate against skvil API (`GET /keys/verify`), or maintain own key store.

- [ ] **`GET /metrics`** — queue depth, jobs/hour, certs issued, avg analysis time.

- [ ] **Pattern expansion** — 32 patterns currently. Can add:
  - AST-level analysis (tree-sitter crate) for deeper semantic checks
  - Entropy analysis (detect encrypted/packed payloads)
  - Cross-file taint tracking
