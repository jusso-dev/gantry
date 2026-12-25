# Contributing to Gantry

Thank you for your interest in contributing to **Gantry**! We welcome bug reports, documentation improvements, CDR format & rebuilder enhancements, YARA signatures, native Rust services, external worker integrations, UI improvements, and security hardening.

By participating in this project, you agree to abide by our [Code of Conduct](CODE_OF_CONDUCT.md).

> **Reporting a Security Vulnerability?** Do **not** open a public issue or pull request. Please follow the private disclosure instructions in [SECURITY.md](SECURITY.md).

For a deep dive into Gantry's 7-crate architecture, pipeline internals, storage layout, and Assemblyline v4 / ecosystem parity, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/api-contract.md](docs/api-contract.md), and [THREAT_MODEL.md](THREAT_MODEL.md).

---

## Ways to Contribute

- **Bug reports & CDR edge cases:** File an issue using the [Bug Report](.github/ISSUE_TEMPLATE/bug_report.yml) or [CDR Parser / Format Issue](.github/ISSUE_TEMPLATE/cdr_parser_issue.yml) forms with minimal, benign reproduction inputs (never upload live malware or confidential `TLP:AMBER`/`TLP:RED` files publicly).
- **Code contributions:** Fix bugs, harden CDR parsers/rebuilders, expand test coverage, add native Rust services or SIEM sinks, or improve the React security console.
- **Documentation & examples:** Improve API docs, deployment guides, external worker templates, or YARA rule documentation.
- **Reviews & triage:** Test pull requests, reproduce reported issues, and share feedback in Discussions and Issues.

### Before Starting Large Changes

For substantial architectural changes, new API endpoints, new Cargo/npm dependencies, or changes to classification/CDR policy schemas, please open an issue or discussion first to align on design before writing code. Note that Gantry maintains a **zero-FFI pure-Rust core** (no `libmagic`, `libyara`, `libclamav`, or Python runtime dependencies in core crates) and **strict air-gap safety** (zero external CDN or font fetches in the frontend).

---

## Prerequisites

- **Rust** 1.86+ (with `rustfmt` and `clippy`: `rustup component add rustfmt clippy`)
- **Node.js** 22+ and `npm`
- **Docker** (optional, for verifying the multi-stage container build or running external service workers)
- **`cargo-audit`** (optional, for running RustSec vulnerability checks locally: `cargo install cargo-audit`)

No external Elasticsearch, Redis, Python, `libmagic`, or `libyara` installations are required.

---

## Repository Layout

```text
gantry/
├── Cargo.toml                 # 7-crate Rust workspace (Apache-2.0)
├── crates/
│   ├── gantry-markings/       # Hierarchical classification / TLP 2.0 lattice engine
│   ├── gantry-models/         # Core domain models, BodyFormat, CDR schema, Verdict, ATT&CK table
│   ├── gantry-identify/       # Pure-Rust file identification, hashing & entropy
│   ├── gantry-store/          # Embedded SQLite WAL store, Lucene search & local filestore
│   ├── gantry-services/       # GantryService trait SDK + 18 built-in Rust services & CDR rebuilders
│   ├── gantry-core/           # Ingester, 5-stage DAG Dispatcher, SIEM Sinks, Alerter, Workflows
│   └── gantry-server/         # Axum REST v4, OpenAPI 3.1, ICAP, WS, /api/v1/service/, MCP, SPA embed
├── frontend/                  # Vite 6 + React 19 + TypeScript + Tailwind CSS v4 console
├── fuzz/                      # Fuzz targets for the file, email, and ICAP parsers
├── docs/
│   ├── ARCHITECTURE.md        # System architecture & upstream parity matrix
│   ├── api-contract.md        # REST API v4, WebSocket, External Worker & MCP contract
│   ├── THREAT_MODEL.md        # Full STRIDE threat register & remediation ledger
│   └── research/              # Upstream Assemblyline & ecosystem research specifications
├── THREAT_MODEL.md            # Living threat model (maintained alongside security-relevant PRs)
├── SECURITY.md                # Private vulnerability reporting & security scope
├── Dockerfile                 # Reproducible 3-stage non-root container build
├── docker-compose.yml         # Hardened compose stack + external worker example
└── .github/workflows/ci.yml   # GitHub Actions CI (ubuntu-latest)
```

---

## Local Development Workflow

### 1. Fork, Clone & Branch

```bash
git clone https://github.com/<your-username>/gantry.git
cd gantry
git checkout -b feat/my-change
```

Keep branches focused on a single logical change so reviews stay fast and clear.

### 2. Initial Frontend Build (Required Once Before Compiling `gantry-server`)

`gantry-server` embeds `frontend/dist` into the binary via `rust-embed`, so build the frontend once before running `cargo build` or `cargo run`:

```bash
cd frontend
npm ci
npm run build
cd ..
```

### 3. Run the Backend API Server

Start Gantry on `http://127.0.0.1:8080` storing data in `./data`:

```bash
# Passwordless local lab mode (auto-authenticates as admin)
GANTRY_NO_AUTH=true GANTRY_DATA_DIR=./data RUST_LOG=info,gantry=debug \
  cargo run -p gantry-server --bin gantry

# Or with full authentication enabled (username: admin). On a new data dir with
# GANTRY_ADMIN_PASSWORD unset, a random password is written to
# ./data/bootstrap-admin-password.txt (loopback binds only).
GANTRY_ADMIN_PASSWORD='choose-a-local-dev-password' GANTRY_DATA_DIR=./data \
  cargo run -p gantry-server --bin gantry
```

#### Common Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `GANTRY_BIND` | `127.0.0.1:8080` (`0.0.0.0:8080` in Docker) | HTTP/WebSocket bind address |
| `GANTRY_DATA_DIR` | `./data` (`/data` in Docker) | Directory for `gantry.db` (SQLite WAL) and `filestore/` |
| `GANTRY_ADMIN_PASSWORD` | *(unset)* | Seeds the `admin` user on an empty datastore only. Unset on a loopback bind: a random password is written to `<data dir>/bootstrap-admin-password.txt`. Unset or `gantry-admin` on a non-loopback bind: start-up is refused |
| `GANTRY_NO_AUTH` | `false` | Set `true` (or pass `--no-auth`) to auto-authenticate as `admin` |
| `GANTRY_CDR_SANDBOX` | `true` | Isolate CDR parsing/reconstruction in `gantry --cdr-worker` |
| `GANTRY_LOG_FORMAT` | `pretty` | Log output format (`pretty` or `json`) |
| `RUST_LOG` | *(unset; `info,gantry=info` in Docker)* | `tracing-subscriber` log filter; overrides `GANTRY_LOG_LEVEL` when set |

### 4. Run the Vite Dev Server with API & WebSocket Proxy

In a second terminal, launch the Vite development server for instant React/Tailwind HMR:

```bash
cd frontend
npm run dev
```

`frontend/vite.config.ts` proxies all `/api` HTTP requests **and** `/api/v4/ws/*` WebSocket upgrades to `http://127.0.0.1:8080`, so you can develop the UI at Vite's dev URL (typically `http://localhost:5173`) against your live Rust backend without rebuilding the binary on every frontend edit.

### 5. Build a Standalone Production Binary

```bash
cd frontend && npm ci && npm run build && cd ..
cargo build --release --bin gantry
./target/release/gantry --help
```

---

## Fuzzing the File Parsers

`fuzz/` feeds damaged and unexpected input to the code that reads untrusted files, and checks more than whether it crashes:

| Target | What must hold |
| :--- | :--- |
| `cdr` | Rebuilt files have no active content, and rebuilding them again changes nothing |
| `email` | Replacing attachments leaves the rest of a message as it was |
| `markings` | A protective marking is found whatever surrounds it, or the file is held |
| `dlp` | Nothing that should be redacted is left in redacted output |
| `qr_codes` | Once a policy has taken QR codes out, none is left |
| `icap` | Rebuilding an upload form does not change its parts |
| `fuzz_*` | One file format or parser each: no crashes, and a refused file is never returned |
| `scan`, `unpack` | Reading, unpacking, and decrypting never crash, and unsigned diode bundles are refused |

```bash
rustup toolchain install nightly
cargo install cargo-fuzz
python3 fuzz/make_seeds.py
cargo test -p gantry-services --test qr_codes -- --ignored
mkdir -p fuzz/corpus/markings
cargo +nightly fuzz run markings fuzz/corpus/markings fuzz/seeds/markings -- -max_total_time=300
```

A failing input is saved in `fuzz/artifacts/`. Add a normal test for each bug you fix, because CI does not run the fuzzers.

---

## Writing a Native Rust Service

Native services live in `crates/gantry-services` and execute in-process with zero container or serialization overhead.

1. **Create a service module** under `crates/gantry-services/src/` (for example, `my_analyzer.rs`) and implement the `GantryService` trait:
   - **`manifest(&self) -> ServiceSpec`**: Define the service `name`, `version`, `stage` (`Filter`, `Extract`, `Core`, `Secondary`, or `Post`), `category`, `accepts` / `rejects` file-type regexes, `timeout`, `submission_params`, and every `Heuristic` (`heur_id`, `name`, `score`, `max_score`, `attack_id`, `description`) the service can emit.
   - **`execute(&self, req: &ServiceRequest) -> Result<ServiceOutput>`**: Inspect `req.file_info` and `req.bytes`, build one or more `ResultSection`s using any `BodyFormat` (`TEXT`, `KEY_VALUE`, `ORDERED_KEY_VALUE`, `TABLE`, `JSON`, `GRAPH_DATA`, `PROCESS_TREE`, `URL`, `MEMORY_DUMP`, `HEX`, `TIMELINE`, `MULTI`, `DIVIDER`, `IMAGE`), attach `SectionHeuristic`s and typed tags, and optionally emit extracted child files or supplementary files.
2. **Keep CPU-heavy work safe & bounded:** Service execution must remain memory-safe pure Rust with deterministic outputs, explicit input/recursion limits (no unbounded allocations or regex backtracking), and zero global mutable state.
3. **Respect TLP classification guardrails:** Any service that performs outbound network lookups MUST enforce Gantry's `TLP:RED` / `TLP:AMBER+STRICT` outbound egress block and SSRF URL validation.
4. **Register the service:** Export the module from `crates/gantry-services/src/lib.rs` and add an instance to the default service registry builder so `gantry-core` seeds its manifest and heuristics on startup.
5. **Add unit tests:** Test heuristic scoring, tag emission, edge cases (empty/corrupted inputs, malformed headers), and extracted child files directly inside the module's `#[cfg(test)]` block or `crates/gantry-services/tests/`.

---

## Writing an External Worker Service

When you need a language-specific toolchain (Python, Go, C++, Wine, sandbox VM, or an existing Assemblyline v4 Docker service), connect an external worker to Gantry's `/api/v1/service/` HTTP worker protocol.

### Protocol Lifecycle

1. **Register once on startup:** `PUT /api/v1/service/register/` with your service manifest JSON (`name`, `version`, `stage`, `category`, `accepts`, `rejects`, `timeout`, `is_external: true`, `heuristics`).
2. **Poll for work:** `GET /api/v1/service/task/?service=<ServiceName>` to claim the next queued task (returns `sid`, `sha256`, `file_info`, `params`, `depth`, `max_extracted`).
3. **Download target blob:** `GET /api/v1/service/file/{sha256}/` to fetch raw bytes (verify SHA-256 locally).
4. **Upload extracted/supplementary artifacts (optional):** `PUT /api/v1/service/file/{child_sha256}/` with raw bytes before posting your final result.
5. **Submit result or error:** `POST /api/v1/service/task/` with the `AnalysisResult` payload (sections, heuristics, tags, extracted/supplementary descriptors, `drop_file`) or an `AnalysisError` payload.

### Minimal Python Worker Sketch

```python
import hashlib, time, requests

GANTRY = "http://127.0.0.1:8080"
# Authenticate using GANTRY_SERVICE_API_KEY (X-Service-Key) or admin API key (X-User + X-Apikey)
HEADERS = {"X-User": "admin", "X-Apikey": "<your-api-key>"}

# 1. Register external service
requests.put(
    f"{GANTRY}/api/v1/service/register/",
    headers=HEADERS,
    json={
        "name": "CustomScanner",
        "version": "1.0.0",
        "description": "Example external worker",
        "stage": "CORE",
        "category": "Static Analysis",
        "accepts": ".*",
        "rejects": "empty|metadata/.*",
        "timeout": 60,
        "enabled": True,
        "is_external": True,
        "heuristics": [
            {
                "heur_id": "CUSTOMSCANNER.1",
                "name": "Example Indicator",
                "description": "Triggered by custom external worker",
                "filetype": "*",
                "score": 250,
                "attack_id": ["T1027"],
            }
        ],
    },
    timeout=10,
).raise_for_status()

# 2. Poll -> download -> analyze -> report
while True:
    resp = requests.get(
        f"{GANTRY}/api/v1/service/task/",
        headers=HEADERS,
        params={"service": "CustomScanner"},
        timeout=35,
    )
    if resp.status_code == 204 or not resp.json().get("api_response"):
        time.sleep(1)
        continue

    task = resp.json()["api_response"]
    sha256 = task["sha256"]
    blob = requests.get(f"{GANTRY}/api/v1/service/file/{sha256}/", headers=HEADERS, timeout=30).content
    assert hashlib.sha256(blob).hexdigest() == sha256

    requests.post(
        f"{GANTRY}/api/v1/service/task/",
        headers=HEADERS,
        json={
            "task_id": task["task_id"],
            "sha256": sha256,
            "service_name": "CustomScanner",
            "service_version": "1.0.0",
            "sections": [
                {
                    "title_text": "Custom Analysis",
                    "body": f"Inspected {len(blob)} bytes",
                    "body_format": "TEXT",
                    "depth": 0,
                    "tags": {},
                }
            ],
            "extracted": [],
            "supplementary": [],
        },
        timeout=30,
    ).raise_for_status()
```

See the commented `worker-example` service in [docker-compose.yml](docker-compose.yml) for running external workers alongside Gantry in Docker Compose.

---

## Commit & Pull Request Conventions

We follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) so history and changelogs remain clear:

- `feat(cdr): add OOXML embedded OLE strip test`
- `fix(store): handle busy_timeout before WAL pragma`
- `security(server): tighten ICAP framing size cap`
- `docs(api): document /api/v4/cdr/protect headers`
- `chore(deps): update lopdf and quick-xml`
- `test(services): add Pass-2 CDR idempotency regression`

Common scopes include `cdr`, `core`, `server`, `store`, `services`, `markings`, `identify`, `models`, `ui`, `icap`, `mcp`, `siem`, `docker`, `deps`, and `docs`.

---

## Running Tests & Quality Checks

Run the exact same checks executed by [.github/workflows/ci.yml](.github/workflows/ci.yml) before opening a pull request:

### Frontend Checks

```bash
cd frontend
npm ci
npm audit --audit-level=high
# Verify air-gap safety (zero external Google Fonts references)
! grep -rnE "fonts\.googleapis\.com|fonts\.gstatic\.com" index.html src/
npm run typecheck
npm run build
```

### Rust Checks

```bash
# Formatting
cargo fmt --all -- --check

# Lints (warnings are errors)
cargo clippy --workspace --all-targets -- -D warnings

# Full workspace unit & integration tests (including CDR idempotency & security hardening suites)
cargo test --workspace

# Run tests for a single crate
cargo test -p gantry-markings
cargo test -p gantry-identify
cargo test -p gantry-services
cargo test -p gantry-core

# Supply-chain vulnerability audit
cargo audit --deny warnings --ignore RUSTSEC-2026-0543 --ignore RUSTSEC-2024-0449
```

### Formal Verification Checks (PDD Kit / Verus)

Five high-assurance security boundaries across `gantry-markings`, `gantry-models`, `gantry-store`, and `gantry-core` are formally verified in place using [PDD Kit](https://github.com/githubnext/pdd-kit) and Verus (configured in `.pdd-kit/backends.json`, documented in [docs/ASSURANCE.md](docs/ASSURANCE.md), and gated in CI via `.github/pdd-kit/trust-gate.mjs`).

```bash
# 1. Install PDD Kit once (or run `pdd-kit setup` to integrate with supported coding agents)
curl -fsSL https://raw.githubusercontent.com/githubnext/pdd-kit/main/scripts/install.sh | bash -s -- --minimal

# 2. Inspect pinned tool versions and install the Verus backend
pdd-kit tool verus knowledge crates/gantry-markings/src/engine.rs
pdd-kit tool verus install

# 3. Run the standalone CI trust gate across all verified crates
for crate in crates/gantry-markings crates/gantry-models crates/gantry-store crates/gantry-core; do
  node .github/pdd-kit/trust-gate.mjs verus --crate "$crate"
done

# 4. Run the unified High-Assurance E2E Suite (Verus + 100-file CDR + 100-file L2H/H2L + live sandbox/ICAP/SMTP + Playwright UI)
./scripts/run-assurance-suite.sh --strict --with-ui
```

### Docker Build & Supporting Infrastructure Verification

```bash
docker build -t gantry:dev .
GANTRY_ADMIN_PASSWORD='a-long-random-password' docker compose up --build

# Full high-assurance supporting stack (Gantry + Mailpit SMTP sink + RustFS S3 MFT + ClamAV)
GANTRY_CLAMD_ADDR=clamav:3310 GANTRY_CLAMAV_FAIL_CLOSED=true \
  docker compose -p gantry-assurance -f docker-compose.assurance.yml --profile av up -d --build
```

The compose file binds `0.0.0.0` inside the container, so a fresh volume refuses to start without a strong `GANTRY_ADMIN_PASSWORD`.

---

## Pull Request Checklist

- [ ] `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` pass cleanly.
- [ ] `node .github/pdd-kit/trust-gate.mjs verus --crate <crate>` ends with `trust account: justified` for all verified crates (`gantry-markings`, `gantry-models`, `gantry-store`, `gantry-core`) if modified (see [docs/ASSURANCE.md](docs/ASSURANCE.md)).
- [ ] `cargo test --workspace` passes with new unit/integration tests covering your changes (including Pass-1/Pass-2 idempotency tests for CDR changes).
- [ ] `cargo audit --deny warnings` and `npm audit --audit-level=high` report zero unaddressed advisories.
- [ ] `npm run typecheck` and `npm run build` succeed in `frontend/` if UI files were modified (with zero external CDN/font dependencies).
- [ ] REST endpoints conform to the Assemblyline v4 JSON envelope (`api_response`, `api_error_message`, `api_server_version`, `api_status_code`), update `openapi.rs` when adding/changing routes, and enforce classification access checks (`gantry-markings`).
- [ ] **Threat model updated:** If this PR modifies authentication, RBAC, classification markings, CDR parsers/rebuilders, storage paths, external connectors, ICAP/REST/MCP/WS endpoints, or container defaults, review and update [THREAT_MODEL.md](THREAT_MODEL.md) (and run an adversarial abuse-case check).
- [ ] User-facing changes are noted under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md) where appropriate.
- [ ] No secrets, tokens, `.env` files, or live malware samples are committed; no C/Python FFI dependencies added to core crates without prior architectural discussion.

---

## Licensing of Contributions

Gantry is licensed under the [Apache License 2.0](LICENSE). Under Section 5 of the Apache License 2.0, unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in Gantry shall be licensed under the terms and conditions of the Apache License 2.0, without any additional terms or conditions.
