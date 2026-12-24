# Gantry Backup, Restore & Disaster Recovery Guide

Gantry is a single-binary stateful appliance whose entire runtime state lives inside one `--data-dir` (default `./data`, or `/data` in Docker) plus your deployment configuration and cryptographic keys.

---

## 1. What Needs to Be Backed Up

| Asset | Default Path / Source | Criticality | Storage Rule |
| :--- | :--- | :--- | :--- |
| **SQLite Database** | `{data_dir}/gantry.db` (+ `-wal`, `-shm`) | **Critical** | Policies, users/RBAC/MFA, submissions, alerts, transfers, SIEM/TIP configs, and SHA-256 hash-chained `audit_log`. **Never copy with plain `cp`/`tar` while live.** |
| **Content-Addressed Filestore** | `{data_dir}/filestore/` | **High** | Immutable 4-level SHA-256 sharded blobs (`{a}/{b}/{c}/{d}/{sha256}`), optionally AES-256-GCM encrypted (`GNTE1`). |
| **Watched-Folder State** *(if used)* | `{data_dir}/transfers/` | **Medium** | Active/quarantined transfer staging files (only if local watched folders are configured). |
| **AES-256-GCM Master Key** | `{data_dir}/gantry.master.key` or `GANTRY_MASTER_KEY` / `GANTRY_MASTER_KEY_FILE` | **Critical** | Required when `GANTRY_ENCRYPT_AT_REST=true`. **Store separately from data backups.** Losing this key makes encrypted DB secrets (`user_mfa`, `siem_sinks`, `sso_providers`, `tip_connectors`) and `filestore/` blobs permanently unrecoverable. |
| **Ed25519 Signing Key** | `{data_dir}/agency_signing_key.pem` or `GANTRY_SIGNING_KEY_PEM` / `GANTRY_SIGNING_KEY_FILE` | **Critical** | Signs release receipts, data-diode manifests, and audit exports. **Store separately from data backups.** |
| **Runtime Config & TLS Certs** | `systemd` unit / `docker-compose.yml` / env file, `GANTRY_TLS_*`, `GANTRY_ICAP_TLS_*`, `GANTRY_SERVICE_API_KEY`, `GANTRY_CALLBACK_SECRET` | **High** | Required to rebuild an identical node rapidly. |

> **Separation of Keys and Data (ISM-0459 / 3-2-1-1-0):** Never store `gantry.master.key` or `agency_signing_key.pem` in the same unencrypted backup archive or object bucket as `gantry.db` and `filestore/`. Escrow keys separately in your HSM, KMS, secrets vault, or offline break-glass safe.

---

## 2. Online Backup (Zero Downtime — Recommended)

Gantry runs SQLite in **WAL mode**. Plain file copies (`cp`/`tar`) of a live database can capture a torn snapshot. Always back up in this exact order:

1. **Sync `filestore/` first** — blobs are content-addressed and immutable, so syncing before the database snapshot guarantees no dangling references for newly ingested files.
2. **Take an atomic SQLite snapshot** using `sqlite3 ... ".backup ..."` (or `VACUUM INTO`).

### Linux / Bare-Metal Script

```bash
#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="${GANTRY_DATA_DIR:-/var/lib/gantry}"
BACKUP_ROOT="/var/backups/gantry"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DEST="${BACKUP_ROOT}/${STAMP}"
umask 077

mkdir -p "${DEST}"

# 1. Sync immutable content-addressed filestore (and optional local transfer staging)
rsync -a "${DATA_DIR}/filestore/" "${DEST}/filestore/"
[ -d "${DATA_DIR}/transfers" ] && rsync -a "${DATA_DIR}/transfers/" "${DEST}/transfers/"

# 2. Atomic WAL-safe SQLite snapshot (zero downtime)
sqlite3 "${DATA_DIR}/gantry.db" "PRAGMA busy_timeout=15000; .backup '${DEST}/gantry.db'"

# 3. Verify SQLite integrity of the backup copy before shipping off-host
sqlite3 "${DEST}/gantry.db" "PRAGMA quick_check;" | grep -qx "ok"

# 4. Generate SHA-256 manifest (excluding private keys, which are escrowed separately)
(cd "${DEST}" && sha256sum gantry.db > SHA256SUMS)

# 5. Optional: compress & encrypt archive for off-host/air-gapped transfer
# tar -C "${BACKUP_ROOT}" -cf - "${STAMP}" | zstd -T0 | age -r "<BACKUP_PUBLIC_KEY>" > "${DEST}.tar.zst.age"
# rm -rf "${DEST}"
```

### Docker Compose Online Backup

Run a one-shot helper container mounting your named volume (`gantry_data`) so you do not need `sqlite3` installed on the host:

```bash
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "/backups/gantry-${STAMP}"

docker run --rm \
  -v gantry_data:/data:ro \
  -v "/backups/gantry-${STAMP}:/backup" \
  alpine:3.21 sh -eu -c '
    apk add --no-cache sqlite rsync >/dev/null
    rsync -a /data/filestore/ /backup/filestore/
    [ -d /data/transfers ] && rsync -a /data/transfers/ /backup/transfers/
    sqlite3 /data/gantry.db "PRAGMA busy_timeout=15000; .backup /backup/gantry.db"
    sqlite3 /backup/gantry.db "PRAGMA quick_check;"
  '
```

*(Note: SQLite `.backup` on a WAL database needs write permission to create/access the `-shm` file in `/data`; mount `gantry_data:/data` read-write if your host container engine blocks read-only WAL reads.)*

### Cold Backup (Maintenance Window / Air-Gapped Transfer)

If a brief maintenance window is acceptable:

```bash
systemctl stop gantry
tar --exclude='gantry.master.key' --exclude='agency_signing_key.pem' \
    -C /var/lib -cf - gantry | zstd -T0 > "/var/backups/gantry-cold-$(date -u +%Y%m%dT%H%M%SZ).tar.zst"
systemctl start gantry
```

---

## 3. Recommended Backup Cadence & RPO / RTO Targets

| Deployment Tier | Database (`gantry.db`) | Filestore (`filestore/`) | Keys & Config | Target RPO | Target RTO |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Standard Single-Node** | Hourly `.backup` + nightly off-host copy | Nightly incremental `rsync` / `restic` | On creation & rotation (separate vault) | 1 hour | < 15 min |
| **Enterprise / Regulated** | Every 15 min `.backup` or continuous WAL shipping (e.g. Litestream / ZFS snapshots) | Hourly incremental sync to secondary storage | HSM / KMS / offline break-glass escrow | 1–15 min | < 10 min |
| **Air-Gapped / High-Assurance** | Scheduled local `.backup` + signed export to write-once / removable media | Incremental sync to air-gapped archive | Dual-custody offline escrow | Per transfer cycle | < 30 min |

> **Retention Tip:** Gantry's built-in expiry housekeeping automatically purges expired submissions and orphaned filestore blobs according to your retention window. Align backup retention with your agency's legal/audit retention policy (for example, 30 daily + 12 monthly encrypted snapshots).

---

## 4. Verified Restore Procedure

Always test restores on a staging host quarterly.

```bash
#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="${GANTRY_DATA_DIR:-/var/lib/gantry}"
BACKUP_DIR="/var/backups/gantry/20261221T000000Z"

# 1. Stop Gantry completely before touching data files
systemctl stop gantry

# 2. Remove stale WAL/SHM sidecars so SQLite never replays old frames
rm -f "${DATA_DIR}/gantry.db-wal" "${DATA_DIR}/gantry.db-shm"

# 3. Restore database and filestore
install -d -m 0700 "${DATA_DIR}" "${DATA_DIR}/filestore"
install -m 0600 "${BACKUP_DIR}/gantry.db" "${DATA_DIR}/gantry.db"
rsync -a --delete "${BACKUP_DIR}/filestore/" "${DATA_DIR}/filestore/"
[ -d "${BACKUP_DIR}/transfers" ] && rsync -a --delete "${BACKUP_DIR}/transfers/" "${DATA_DIR}/transfers/"

# 4. Restore escrowed cryptographic keys (if file-based rather than env-injected)
# install -m 0600 /escrow/gantry.master.key      "${DATA_DIR}/gantry.master.key"
# install -m 0600 /escrow/agency_signing_key.pem "${DATA_DIR}/agency_signing_key.pem"

# 5. Fix ownership for the gantry service user
chown -R gantry:gantry "${DATA_DIR}"

# 6. Verify SQLite integrity AND the SHA-256 tamper-evident audit hash chain
sqlite3 "${DATA_DIR}/gantry.db" "PRAGMA integrity_check;"
gantry --data-dir "${DATA_DIR}" --verify-audit-log

# 7. Start Gantry and confirm readiness + kernel sandbox health
systemctl start gantry
gantry --healthcheck
gantry --sandbox-selftest
```

### Post-Restore Verification Checklist
1. `gantry --data-dir "$DATA_DIR" --verify-audit-log` exits `0` (confirms unbroken SHA-256 `audit_log` chain).
2. `gantry --healthcheck` exits `0` (confirms HTTP `/readyz`, SQLite read/write, and filestore access).
3. `gantry --sandbox-selftest` exits `0` (confirms `seccomp-bpf` + `setrlimit` worker isolation on Linux).
4. Log in with an administrator account (with MFA if enabled), verify **Sanitize & transfer → Policies** and **System → Status** load cleanly, and run a test file through **Clean file**.

---

## 5. Common Pitfalls to Avoid

- **Copying a live `gantry.db` with `cp`/`tar`:** Can corrupt the restored DB or drop recent WAL transactions. Always use `sqlite3 .backup` or stop the service first.
- **Leaving stale `-wal`/`-shm` files on restore:** Always delete `gantry.db-wal` and `gantry.db-shm` before restoring `gantry.db`.
- **Forgetting `gantry.master.key`:** If `GANTRY_ENCRYPT_AT_REST=true` was enabled, restoring `gantry.db` and `filestore/` without the exact original 256-bit master key will prevent decrypting `user_mfa`, `siem_sinks`, `sso_providers`, `tip_connectors`, and stored file blobs. Gantry refuses to start in that case and names the key it needs, rather than making a new one.
- **Bundling private keys inside unencrypted backups:** Keep `gantry.master.key` and `agency_signing_key.pem` in separate secret storage from your database/filestore backups.
