#!/usr/bin/env bash
# Gantry High-Assurance Verification Suite Runner
#
# Runs:
#   1. Formal Verification (Verus / PDD Kit trust-gate across 4 attested crates)
#   2. 100-File Synthetic Inert Corpus Direct CDR + Pass-2 Idempotency + Policy RBAC
#   3. 100-File Low-to-High & High-to-Low Cross-Domain Transfers + SoD + 3-of-N Quorum
#      + Diode + Connectors + API Key ACLs + Ed25519 Receipts + Audit Chain
#   4. Live Isolated Binary (`--cdr-worker` sandbox, `--sandbox-selftest`, AES-256-GCM
#      at-rest encryption, live RFC 3507 ICAP, live RFC 5321 SMTP relay, Structured Data
#      Guard, MCP JSON-RPC 2.0, and offline CLI `--verify-audit-log`)
#   5. Optional Playwright Browser UI E2E (`--with-ui`)
#
# Usage:
#   ./scripts/run-assurance-suite.sh [--strict] [--with-ui] [--skip-verus] [--report-json PATH]

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

STRICT=false
WITH_UI=false
SKIP_VERUS=false
REPORT_JSON=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --strict) STRICT=true; shift ;;
    --with-ui) WITH_UI=true; shift ;;
    --skip-verus) SKIP_VERUS=true; shift ;;
    --report-json)
      REPORT_JSON="${2:-}"
      if [[ -z "$REPORT_JSON" ]]; then
        echo "Error: --report-json requires a file path" >&2
        exit 2
      fi
      shift 2
      ;;
    -h|--help)
      sed -n '2,20p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

export PATH="$HOME/.local/bin:$PATH"

GATE_VERUS="skipped"
GATE_CDR="pending"
GATE_FUZZ="pending"
GATE_TRANSFERS="pending"
GATE_SANDBOX_GATEWAYS="pending"
GATE_MTLS_DIODE_CHAOS="pending"
GATE_UI="skipped"

STARTED_UTC="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
GIT_SHA="$(git rev-parse --short HEAD 2>/dev/null || echo "unknown")"

echo "========================================================================"
echo "  Gantry High-Assurance Verification Suite"
echo "  Commit: $GIT_SHA | Started: $STARTED_UTC | Strict: $STRICT"
echo "========================================================================"

# ----------------------------------------------------------------------------
# 1. Verus / PDD Kit Formal Verification Trust Gate
# ----------------------------------------------------------------------------
if [[ "$SKIP_VERUS" == "true" ]]; then
  if [[ "$STRICT" == "true" ]]; then
    echo "ERROR: --skip-verus cannot be combined with --strict" >&2
    exit 1
  fi
  echo "[1/5] Verus Formal Verification Trust Gate: SKIPPED (--skip-verus)"
else
  echo "[1/5] Running Verus Formal Verification Trust Gate (4 crates)..."
  for crate in crates/gantry-markings crates/gantry-models crates/gantry-store crates/gantry-core; do
    echo "  -> Verifying $crate"
    node .github/pdd-kit/trust-gate.mjs verus --crate "$crate"
  done
  if command -v pdd-kit >/dev/null 2>&1; then
    pdd-kit tool verus trust-gate --check
  elif [[ "$STRICT" == "true" ]]; then
    echo "ERROR: pdd-kit CLI not found on PATH in --strict mode" >&2
    exit 1
  fi
  GATE_VERUS="passed"
fi

# ----------------------------------------------------------------------------
# 2. 100-File Direct CDR, Pass-2 Idempotency & 1,600-Case Adversarial Mutation Fuzz
# ----------------------------------------------------------------------------
echo "[2/7] Running 100-File Direct CDR & Pass-2 Idempotency Suite..."
cargo test -p gantry-server --test high_assurance_cdr_e2e -- --nocapture
GATE_CDR="passed"

echo "[3/7] Running 1,600-Case Deterministic Adversarial CDR Mutation Fuzzer..."
cargo test -p gantry-services --test cdr_fuzz_and_invariants -- --nocapture
GATE_FUZZ="passed"

# ----------------------------------------------------------------------------
# 4. 100-File Low-to-High & High-to-Low Cross-Domain Transfers Suite
# ----------------------------------------------------------------------------
echo "[4/7] Running 100-File L2H/H2L Cross-Domain Transfers, SoD & Quorum Suite..."
cargo test -p gantry-server --test high_assurance_transfers_e2e -- --nocapture
GATE_TRANSFERS="passed"

# ----------------------------------------------------------------------------
# 5. Real Subprocess Sandbox, At-Rest Encryption, Live ICAP, SMTP, Guard & MCP
# ----------------------------------------------------------------------------
echo "[5/7] Running Live Binary Sandbox, ICAP, SMTP, Structured Guard & MCP Suite..."
cargo test -p gantry-server --test high_assurance_sandbox_gateways_e2e -- --nocapture
GATE_SANDBOX_GATEWAYS="passed"

# ----------------------------------------------------------------------------
# 6. Real mTLS HTTPS, ICAPS TLS 1.3, Two-Node Air-Gap UDP/FEC Diode & Chaos
# ----------------------------------------------------------------------------
echo "[6/7] Running mTLS/ICAPS, Two-Node UDP/FEC Diode & SIGKILL Crash Durability Suite..."
cargo test -p gantry-server --test high_assurance_mtls_diode_chaos_e2e -- --nocapture
GATE_MTLS_DIODE_CHAOS="passed"

# ----------------------------------------------------------------------------
# 7. Optional Playwright Browser UI E2E
# ----------------------------------------------------------------------------
if [[ "$WITH_UI" == "true" ]]; then
  echo "[7/7] Running Playwright High-Assurance Browser UI E2E..."
  cargo build -p gantry-server --bin gantry
  TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}"
  GANTRY_BIN="$TARGET_DIR/debug/gantry"
  TMP_UI_DATA="$(mktemp -d)"
  UI_PORT=18098
  "$GANTRY_BIN" \
    --bind "127.0.0.1:$UI_PORT" \
    --data-dir "$TMP_UI_DATA" \
    --classification-preset au_pspf_ism \
    --admin-password "e2e-test-password-123" \
    --encrypt-at-rest \
    --api-rate-limit-rpm 0 >/dev/null 2>&1 &
  UI_PID=$!
  cleanup_ui() {
    kill "$UI_PID" 2>/dev/null || true
    wait "$UI_PID" 2>/dev/null || true
    rm -rf "$TMP_UI_DATA"
  }
  trap cleanup_ui EXIT
  for _ in $(seq 1 60); do
    if curl -sf "http://127.0.0.1:$UI_PORT/readyz" >/dev/null; then
      break
    fi
    sleep 0.1
  done
  (
    cd "$ROOT_DIR/frontend"
    GANTRY_E2E_BASE_URL="http://127.0.0.1:$UI_PORT" \
    GANTRY_E2E_PASS="e2e-test-password-123" \
      npx playwright test e2e/transfers_cdr.spec.ts
  )
  cleanup_ui
  trap - EXIT
  GATE_UI="passed"
else
  echo "[5/5] Playwright Browser UI E2E: SKIPPED (pass --with-ui to run)"
fi

FINISHED_UTC="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

if [[ -n "$REPORT_JSON" ]]; then
  mkdir -p "$(dirname "$REPORT_JSON")"
  cat >"$REPORT_JSON" <<EOF
{
  "suite": "gantry-high-assurance-e2e",
  "commit": "$GIT_SHA",
  "started_utc": "$STARTED_UTC",
  "finished_utc": "$FINISHED_UTC",
  "strict": $STRICT,
  "gates": {
    "verus_formal_verification": "$GATE_VERUS",
    "cdr_100_file_corpus": "$GATE_CDR",
    "cdr_adversarial_mutation_fuzz": "$GATE_FUZZ",
    "transfers_100_file_l2h_h2l_sod_quorum": "$GATE_TRANSFERS",
    "live_sandbox_icap_smtp_structured_mcp": "$GATE_SANDBOX_GATEWAYS",
    "mtls_icaps_two_node_diode_chaos": "$GATE_MTLS_DIODE_CHAOS",
    "playwright_browser_ui": "$GATE_UI"
  }
}
EOF
  echo "Wrote JSON assurance report to: $REPORT_JSON"
fi

echo "========================================================================"
echo "  ALL SELECTED GANTRY HIGH-ASSURANCE GATES PASSED!"
echo "========================================================================"
