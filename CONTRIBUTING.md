# Contributing to Gantry

Thank you for contributing to **Gantry**! This guide covers local development, running the backend and React frontend together, writing native Rust or external worker services, and running the full test and lint suite.

For a deep dive into Gantry's 7-crate architecture, pipeline internals, storage layout, and Assemblyline v4 parity, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/api-contract.md](docs/api-contract.md).

---

## Prerequisites

- **Rust** 1.86+ (with `rustfmt` and `clippy`: `rustup component add rustfmt clippy`)
- **Node.js** 22+ and `npm`
- **Docker** (optional, for verifying the multi-stage container build or running external service workers)

No external Elasticsearch, Redis, Python, `libmagic`, or `libyara` installations are required.

---

## Repository Layout

```text
gantry/
├── Cargo.toml                 # 7-crate Rust workspace
├── crates/
│   ├── gantry-markings/       # Hierarchical classification / TLP 2.0 lattice engine
│   ├── gantry-models/         # Core domain models, BodyFormat, Verdict, ATT&CK table
│   ├── gantry-identify/       # Pure-Rust file identification, hashing & entropy
│   ├── gantry-store/          # Embedded SQLite WAL store, Lucene search & local filestore
│   ├── gantry-services/       # GantryService trait SDK + 7 built-in Rust analyzers
│   ├── gantry-core/           # Ingester, 5-stage DAG Dispatcher, Alerter, Workflows, Expiry
│   └── gantry-server/         # Axum REST v4, WebSockets, /api/v1/service/, /api/v4/mcp, SPA embed
├── frontend/                  # Vite 6 + React 19 + TypeScript + Tailwind CSS v4 console
├── docs/
│   ├── ARCHITECTURE.md        # System architecture & upstream parity matrix
│   ├── api-contract.md        # REST API v4, WebSocket, External Worker & MCP contract
│   └── research/              # Line-by-line upstream Assemblyline research specifications
├── Dockerfile                 # Reproducible 3-stage container build
├── docker-compose.yml         # Single-service compose stack + external worker example
└── .github/workflows/ci.yml   # GitHub Actions CI (ubuntu-latest)
```

---

## Local Development Workflow

### 1. Initial Frontend Build (Required Once Before Compiling `gantry-server`)

`gantry-server` embeds `frontend/dist` into the binary via `rust-embed`, so build the frontend once before running `cargo build` or `cargo run`:

```bash
cd frontend
npm install
npm run build
cd ..
```

### 2. Run the Backend API Server

Start Gantry on `http://127.0.0.1:8080` storing data in `./data`:

```bash
# Passwordless local lab mode (auto-authenticates as admin)
GANTRY_NO_AUTH=true GANTRY_DATA_DIR=./data RUST_LOG=info,gantry=debug \
  cargo run -p gantry-server --bin gantry

# Or with full authentication enabled (default username: admin)
GANTRY_ADMIN_PASSWORD=gantry-admin GANTRY_DATA_DIR=./data \
  cargo run -p gantry-server --bin gantry
```

#### Common Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `GANTRY_BIND` | `127.0.0.1:8080` (`0.0.0.0:8080` in Docker) | HTTP/WebSocket bind address |
| `GANTRY_DATA_DIR` | `./data` (`/data` in Docker) | Directory for `gantry.db` (SQLite WAL) and `filestore/` |
| `GANTRY_ADMIN_PASSWORD` | `gantry-admin` (dev) | Bootstrap password for the initial `admin` user |
| `GANTRY_NO_AUTH` | `false` | Set `true` (or pass `--no-auth`) to auto-authenticate as `admin` |
| `RUST_LOG` | `info,gantry=info` | `tracing-subscriber` log filter |

### 3. Run the Vite Dev Server with API & WebSocket Proxy

In a second terminal, launch the Vite development server for instant React/Tailwind HMR:

```bash
cd frontend
npm run dev
```

`frontend/vite.config.ts` proxies all `/api` HTTP requests **and** `/api/v4/ws/*` WebSocket upgrades to `http://127.0.0.1:8080`, so you can develop the UI at Vite's dev URL (typically `http://localhost:5173`) against your live Rust backend without rebuilding the binary on every frontend edit.

### 4. Build a Standalone Production Binary

```bash
cd frontend && npm ci && npm run build && cd ..
cargo build --release --bin gantry
./target/release/gantry --help
```

---

## Writing a Native Rust Service

Native services live in `crates/gantry-services` and execute in-process with zero container or serialization overhead.

1. **Create a service module** under `crates/gantry-services/src/` (for example, `my_analyzer.rs`) and implement the `GantryService` trait:
   - **`manifest(&self) -> ServiceSpec`**: Define the service `name`, `version`, `stage` (`Filter`, `Extract`, `Core`, `Secondary`, or `Post`), `category`, `accepts` / `rejects` file-type regexes, `timeout`, `submission_params`, and every `Heuristic` (`heur_id`, `name`, `score`, `max_score`, `attack_id`, `description`) the service can emit.
   - **`execute(&self, req: &ServiceRequest) -> Result<ServiceOutput>`**: Inspect `req.file_info` and `req.bytes`, build one or more `ResultSection`s using any `BodyFormat` (`TEXT`, `KEY_VALUE`, `ORDERED_KEY_VALUE`, `TABLE`, `JSON`, `GRAPH_DATA`, `PROCESS_TREE`, `URL`, `MEMORY_DUMP`, `HEX`, `TIMELINE`, `MULTI`, `DIVIDER`, `IMAGE`), attach `SectionHeuristic`s and typed tags, and optionally emit extracted child files or supplementary files.
2. **Keep CPU-heavy work non-blocking:** Service execution is dispatched on Tokio's blocking pool (`spawn_blocking`), and must remain memory-safe pure Rust with deterministic outputs (no global mutable state or import-time I/O).
3. **Register the service:** Export the module from `crates/gantry-services/src/lib.rs` and add an instance to the default service registry builder so `gantry-core` seeds its manifest and heuristics on startup.
4. **Add unit tests:** Test heuristic scoring, tag emission, edge cases (empty/corrupted inputs, malformed headers), and extracted child files directly inside the module's `#[cfg(test)]` block.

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

## Running Tests & Quality Checks

Run the exact same checks executed by [.github/workflows/ci.yml](.github/workflows/ci.yml) before opening a pull request:

### Frontend Checks

```bash
cd frontend
npm ci
npx tsc --noEmit
npm run build
```

### Rust Checks

```bash
# Formatting
cargo fmt --all -- --check

# Lints (warnings are errors)
cargo clippy --workspace --all-targets -- -D warnings

# Full workspace unit & integration tests
cargo test --workspace

# Run tests for a single crate
cargo test -p gantry-markings
cargo test -p gantry-identify
cargo test -p gantry-core
```

### Docker Build Verification

```bash
docker build -t gantry:dev .
docker compose up --build
```

---

## Pull Request Checklist

- [ ] `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` pass cleanly.
- [ ] `cargo test --workspace` passes with new unit/integration tests covering your changes.
- [ ] `cargo audit --deny warnings` and `npm audit --audit-level=high` report zero unaddressed advisories.
- [ ] `npx tsc --noEmit` and `npm run build` succeed in `frontend/` if UI files were modified (with zero external CDN/font dependencies).
- [ ] REST endpoints conform to the Assemblyline v4 JSON envelope (`api_response`, `api_error_message`, `api_server_version`, `api_status_code`) and enforce classification access checks (`gantry-markings`).
- [ ] **Threat model updated:** If this PR modifies authentication, RBAC, classification markings, CDR parsers/rebuilders, storage paths, external connectors, ICAP/REST/MCP/WS endpoints, or container defaults, review and update [THREAT_MODEL.md](THREAT_MODEL.md) (and run an adversarial abuse-case check).
- [ ] No secrets, tokens, or `.env` files are committed; no C/Python FFI dependencies added to core crates without prior architectural discussion.
