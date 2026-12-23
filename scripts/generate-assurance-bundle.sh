#!/usr/bin/env bash
# Generate a self-contained, SHA-256 checksummed Gantry Assurance Evidence Bundle
# suitable for IRAP assessors, Defence/Government accreditation packs, and CISO reviews.
#
# Usage:
#   ./scripts/generate-assurance-bundle.sh [--out-dir PATH] [--with-ui]

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

OUT_DIR="${ROOT_DIR}/assurance-evidence-bundle"
WITH_UI_FLAG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir) OUT_DIR="${2:?missing path}"; shift 2 ;;
    --with-ui) WITH_UI_FLAG="--with-ui"; shift ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/verus" "$OUT_DIR/logs"

export PATH="$HOME/.local/bin:$PATH"
GIT_SHA="$(git rev-parse HEAD 2>/dev/null || echo "unknown")"
TIMESTAMP="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

echo "Generating Gantry Assurance Evidence Bundle in $OUT_DIR ..."

# 1. Capture verbatim Verus trust-gate transcripts for all 4 attested crates
for crate in crates/gantry-markings crates/gantry-models crates/gantry-store crates/gantry-core; do
  name="$(basename "$crate")"
  node .github/pdd-kit/trust-gate.mjs verus --crate "$crate" >"$OUT_DIR/verus/${name}.trust.txt" 2>&1
done

# 2. Run the unified high-assurance suite (Verus already captured verbatim above) and capture JSON scorecard + logs
./scripts/run-assurance-suite.sh --skip-verus $WITH_UI_FLAG \
  --report-json "$OUT_DIR/assurance-scorecard.json" \
  >"$OUT_DIR/logs/functional-e2e.log" 2>&1

# 3. Copy living assurance & ISM traceability documentation into the bundle
cp docs/ASSURANCE.md "$OUT_DIR/ASSURANCE.md"
cp docs/ISM_CONTROLS_MATRIX.md "$OUT_DIR/ISM_CONTROLS_MATRIX.md"
cp THREAT_MODEL.md "$OUT_DIR/THREAT_MODEL.md"

cat >"$OUT_DIR/MANIFEST.md" <<EOF
# Gantry High-Assurance Evidence Bundle

- **Commit:** \`$GIT_SHA\`
- **Generated (UTC):** \`$TIMESTAMP\`
- **Formal Verification (Verus / PDD Kit):** 8 security boundaries (\`A1\`–\`A8\`) across 4 crates — all \`trust account: justified\` (see \`verus/*.trust.txt\`)
- **Functional E2E & Fuzzing:** 100-file Direct CDR + Pass-2 idempotency, 100-file L2H & H2L transfers, 1,600-case adversarial mutation fuzzer, live subprocess sandbox/ICAP/SMTP/Structured/MCP, mTLS/ICAPS TLS 1.3, two-node UDP/FEC diode, and SIGKILL crash durability (see \`assurance-scorecard.json\` and \`logs/functional-e2e.log\`)
- **Controls Matrix:** \`ISM_CONTROLS_MATRIX.md\`
- **Integrity:** Verify all files in this bundle using \`sha256sum -c SHA256SUMS\`.
EOF

(
  cd "$OUT_DIR"
  find . -type f ! -name "SHA256SUMS" | sort | xargs shasum -a 256 >SHA256SUMS
)

echo "Assurance Evidence Bundle generated cleanly at: $OUT_DIR"
echo "Verify integrity with: (cd \"$OUT_DIR\" && shasum -a 256 -c SHA256SUMS)"
