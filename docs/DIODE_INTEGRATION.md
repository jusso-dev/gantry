# Hardware Data Diode Integration Guide

This guide explains how Gantry pairs with a physical, hardware-enforced one-way **data diode** (optical or unidirectional link) to move files safely across separated security domains (for example, `OFFICIAL` → `PROTECTED` or `PROTECTED` → `SECRET`).

## What Gantry Provides vs. What Requires Certified Hardware

It is important to draw an honest boundary between software-layer controls and physical assurance:

| Layer | Provided By | Assurance Role |
| --- | --- | --- |
| **Physical unidirectionality** (no electrical/optical return path, no TCP ACK across domains) | **Certified hardware data diode** (e.g., Owl Cyber Defense, Fox-IT DataDiode, BAE Systems Data Diode, Garrison, or ASD/NCSC-evaluated optical diode) | Physical prevention of high-to-low data leakage required by the Australian ISM for cross-domain separation |
| **Pass-1 content security** (Deep CDR rebuild, multi-engine malware scan, DLP, protective markings, MIP labels, caveats, dirty words) | **Low-side Gantry** | Eliminates active threats and policy violations *before* a file reaches the diode |
| **Signed, sequenced transport bundles** (`manifest.signed.json` + file + `.sig` with Ed25519 signature and monotonic `sequence_number`) | **Low-side Gantry** (`POST /api/v4/diode/package` or `pack_diode_bundle`) | Tamper-evident integrity, sender non-repudiation, gap detection, and replay detection without needing a return channel |
| **Pass-2 high-side verification** (Ed25519 signature + `key_id` + SHA-256 check, missing/duplicate sequence tracking, secondary marking/CDR/Gatekeeper inspection) | **High-side Gantry** (`POST /api/v4/diode/ingest`) | Confirms nothing was corrupted, dropped, replayed, or injected between domains before releasing into the high domain |

> **Important:** Gantry's software `one-way-low-to-high` policy and UDP/folder diode helpers do **not** replace a physically evaluated hardware data diode where an agency's ISM risk assessment mandates physical separation. They are designed to sit cleanly on either side of that diode.

---

## Reference Two-Domain Diode Topology

```text
[Low Domain: OFFICIAL]                                   [High Domain: PROTECTED]
  Users / MFT / Email                                      High-side Users / SharePoint
         │                                                             ▲
         ▼                                                             │
  ┌─────────────────┐     ┌─────────────────────┐     ┌────────────────┴──┐
  │ Low-side Gantry │────▶│ Hardware Data Diode │────▶│ High-side Gantry  │
  │  Pass-1 CDR/AV  │     │ (Optical TX ──▶ RX) │     │  Verify Ed25519   │
  │  Sign + Seq #N  │     │  Folder or UDP Push │     │  Seq Gap/Replay   │
  └─────────────────┘     └─────────────────────┘     │  Pass-2 Inspect   │
                                                      └───────────────────┘
```

### 1. Key Exchange (Out-of-Band)
1. Retrieve the low-side Gantry Ed25519 public key from `GET /api/v4/system/audit/verify` (`public_key_pem` and `key_id`).
2. Transfer that public key out-of-band to the high-side Gantry administrator and pin it as the `trusted_public_key_pem` for that diode channel.
3. Never rely on an untrusted key embedded in the bundle — high-side Gantry always verifies against the explicitly pinned sender public key.

### 2. Packaging on the Low Side
After a transfer is approved/released on the low side, an administrator packages it:

```bash
curl -k -X POST https://gantry-low.internal:8495/api/v4/diode/package \
  -H "Cookie: gantry_session=..." \
  -H "Content-Type: application/json" \
  -d '{
    "channel_id": "official-to-protected-01",
    "transfer_id": "tx-0123456789abcdef"
  }'
```

Gantry atomically increments the channel's monotonic `sequence_number` (`1, 2, 3, ...`), signs the `ReleaseReceiptManifest` and detached file signature with the low-side Ed25519 agency key, and returns JSON whose `bundle_base64` field holds a deterministic ZIP bundle (named in `bundle_filename`, e.g. `official-to-protected-01_000000000001.gantry-diode.zip`) containing:
- `manifest.signed.json` — Ed25519-signed manifest including `sequence_number`, `input_sha256`, `output_sha256`, `approvers`, `cdr_applied`, `source_classification`, and `target_classification`.
- `<filename>` — the CDR-rebuilt clean file.
- `<filename>.sig` — detached Ed25519 signature over the exact output bytes.

### 3. Crossing the Hardware Diode
Decode `bundle_base64` and move the ZIP across with your hardware diode's send/receive proxies. The folder-drop and UDP helpers named below are library functions in `gantry-core`; the Gantry server does not expose them through its API or CLI, so in a standard deployment you write the file yourself or call them from your own tooling:
- **Folder-drop mode (recommended for most diodes):** Write the `.gantry-diode.zip` atomically (`write_diode_drop_bundle`) into the diode TX proxy's watched folder; the diode RX proxy deposits it into the high-side ingest folder.
- **One-way framed UDP mode:** For raw UDP optical diodes, Gantry's `send_diode_bundle_udp` / `receive_diode_bundle_udp` chunks bundles into 1200-byte frames with header `"GNTD" || seq_u64 || chunk_idx || total_chunks || payload_len` and zero return packets.

### 4. High-Side Verification & Pass-2 Inspection
Submit the received bundle (base64-encoded) to the high-side Gantry instance as an administrator:

```bash
curl -k -X POST https://gantry-high.internal:8495/api/v4/diode/ingest \
  -H "Cookie: gantry_session=..." \
  -H "Content-Type: application/json" \
  -d '{
    "channel_id": "official-to-protected-01",
    "trusted_public_key_pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n",
    "bundle_base64": "<base64 zip>",
    "policy": "one-way-low-to-high",
    "profile": "default"
  }'
```

The payload is malware-scanned before its sequence number is recorded. If a configured engine is down, ingest returns `503` and the same bundle can be ingested again later, because a one-way link cannot request another copy.

High-side Gantry executes four fail-closed checks:
1. **Cryptographic integrity:** Verifies Ed25519 manifest signature, `key_id`, detached file signature, and payload SHA-256 against `trusted_public_key_pem`.
2. **Sequence & replay tracking:** Checks `sequence_number` in SQLite (`diode_channels`). Replayed/duplicate sequence numbers are rejected (`409 Conflict`). Skipped sequence numbers are recorded in `missing_sequences` and logged in the tamper-evident audit chain so operators immediately see packet/drop loss across the diode.
3. **Pass-2 content verification:** Re-runs protective marking detection, MIP sensitivity label checks, dirty-word/caveat screening, and Gatekeeper CDR/DLP evaluation on the high side.
4. **Audit chain logging:** Every accepted, gapped, replayed, or failed bundle is appended to the SHA-256 hash-chained `audit_log`.

Inspect channel health and any missing sequence gaps at any time via `GET /api/v4/diode/channels`.
