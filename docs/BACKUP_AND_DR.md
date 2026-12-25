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

## 2. Make a Backup

```bash
gantry --data-dir /var/lib/gantry --backup /var/backups/gantry
```

Gantry can keep running. The command makes a new directory, for example `/var/backups/gantry/gantry-20261225T030000Z`, and prints what is in it as JSON. It exits with `0` when the backup is complete. A backup that fails is removed and never gets its final name.

| In the backup | Content |
| :--- | :--- |
| `gantry.db` | A consistent copy of the database |
| `filestore/`, `transfers/` | The stored files as they are on disk. They stay encrypted if encryption at rest is on. |
| `SHA256SUMS` | The digest of every file, in the format of `sha256sum`. You can check it without Gantry: `sha256sum -c SHA256SUMS` |
| `backup.json` | Time, version, number of files, the head of the audit log, and the identifier of the master key that is needed |

- **The keys are not in the backup.** Keep `gantry.master.key` and `agency_signing_key.pem` somewhere else.
- **Later backups are small and quick.** Stored files never change, so files that are already in the newest backup in the same directory are not copied again. They share their disk space (hard links), and you can still delete any backup without damage to the others. This needs a file system with hard links; otherwise everything is copied.
- **Run it as the user that Gantry runs as**, so that it can read the files. Only that user can read the backup.
- **`missing_files`** in `backup.json` lists files that the database names but that were no longer stored. A few can be there if submissions were deleted during the backup.
- If the machine stops in the middle of a backup, a directory `.gantry-….partial` stays behind. You can delete it.

### Every hour with systemd

```ini
# /etc/systemd/system/gantry-backup.service
[Unit]
Description=Back up Gantry

[Service]
Type=oneshot
User=gantry
ExecStart=/usr/local/bin/gantry --data-dir /var/lib/gantry --backup /var/backups/gantry
```

```ini
# /etc/systemd/system/gantry-backup.timer
[Unit]
Description=Back up Gantry every hour

[Timer]
OnCalendar=hourly
Persistent=true

[Install]
WantedBy=timers.target
```

```bash
install -d -m 0700 -o gantry -g gantry /var/backups/gantry
systemctl enable --now gantry-backup.timer
```

### Docker Compose

The image contains the command. Mount a place for backups next to `/data` in `docker-compose.yml`. User `65532` has to be able to write to it:

```yaml
services:
  gantry:
    volumes:
      - gantry_data:/data
      - /srv/gantry-backups:/backups
```

```bash
install -d -m 0700 -o 65532 -g 65532 /srv/gantry-backups
docker compose up -d
docker compose exec gantry gantry --data-dir /data --backup /backups
```

### Take it off the machine

A backup on the same machine does not help when the machine is lost. Copy the finished directory to another place, encrypted, for example:

```bash
cd /var/backups/gantry
tar -cf - gantry-20261225T030000Z | zstd -T0 | age -r "<BACKUP_PUBLIC_KEY>" > /mnt/offsite/gantry-20261225T030000Z.tar.zst.age
```

### Delete old backups

Gantry does not delete backups. This removes backups that are older than 30 days:

```bash
find /var/backups/gantry -mindepth 1 -maxdepth 1 -name 'gantry-*' -mtime +30 -exec rm -rf {} +
```

After a data spill, remove every backup that was made since the file arrived. See [Removing a File That Should Not Be Here](ADMIN_GUIDE.md#3-removing-a-file-that-should-not-be-here-data-spill).

### Without the command

If you use your own backup tool, stop Gantry, or copy in this order while it runs:

1. **The database first**, with `sqlite3 /var/lib/gantry/gantry.db ".backup '/path/gantry.db'"`. Never copy a live database with `cp` or `tar`.
2. **Then `filestore/` and `transfers/`.**

Files that arrive in between are then copied without being needed. In the opposite order, the database can name files that are not in the backup. *Versions of this guide before 25 December 2026 gave the opposite order. Backups made with those scripts can lack files that arrived while the backup ran; make a new backup.*

---

## 3. Recommended Backup Cadence & RPO / RTO Targets

| Deployment Tier | Backup | Copy off the machine | Keys & Config | Target RPO | Target RTO |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Standard Single-Node** | `--backup` every hour | Every night | On creation & rotation (separate vault) | 1 hour | < 15 min |
| **Enterprise / Regulated** | `--backup` every 15 min, or file system snapshots | Every hour | HSM / KMS / offline break-glass escrow | 1–15 min | < 10 min |
| **Air-Gapped / High-Assurance** | `--backup` before every transfer cycle | Write-once or removable media | Dual-custody offline escrow | Per transfer cycle | < 30 min |

These are targets to plan with, not measurements. How long a restore takes depends on how many files are stored: measure it when you test a restore.

> **Retention Tip:** Gantry's built-in expiry housekeeping automatically purges expired submissions and orphaned filestore blobs according to your retention window. Align backup retention with your agency's legal/audit retention policy (for example, 30 daily + 12 monthly encrypted backups).

---

## 4. Check and Restore

### Check a backup

```bash
gantry --verify-backup /var/backups/gantry/gantry-20261225T030000Z
```

This reads every file and compares it with its digest, checks the database, and checks the hash chain of the audit log. It needs no key and changes nothing. It exits with `0` if the backup can be restored and with `1` if not, and says what is wrong. Run it on the copy that you would restore from.

The digests find damage. They do not prove who made the backup: somebody who can write to it can also write new digests. Keep backups where the administrators of Gantry cannot change them, or sign them.

### Restore

```bash
# 1. Stop Gantry, and keep what is there until the restored system works
systemctl stop gantry
mv /var/lib/gantry /var/lib/gantry.old
install -d -m 0700 -o gantry -g gantry /var/lib/gantry

# 2. Check and restore. The data directory must be empty; nothing is overwritten.
sudo -u gantry gantry --data-dir /var/lib/gantry --restore /var/backups/gantry/gantry-20261225T030000Z

# 3. Put the keys back from where you keep them (if you use key files)
install -m 0600 -o gantry -g gantry /escrow/gantry.master.key /var/lib/gantry/gantry.master.key
install -m 0600 -o gantry -g gantry /escrow/agency_signing_key.pem /var/lib/gantry/agency_signing_key.pem

# 4. Check, and start
sudo -u gantry gantry --data-dir /var/lib/gantry --verify-audit-log
systemctl start gantry
gantry --healthcheck
```

If the backup is encrypted, the command names the master key that is needed. The key files can also be in the data directory before you restore.

With Docker Compose, restore into a new, empty volume:

```bash
docker compose stop gantry
docker compose run --rm -v gantry_restored:/data gantry --data-dir /data --restore /backups/gantry-20261225T030000Z
```

Then put the keys into the new volume, use it for `/data` in `docker-compose.yml`, and start Gantry.

**Test a restore every quarter** on another machine or into another directory. A backup that was never restored is a hope, not a backup.

### Post-Restore Verification Checklist
1. `gantry --data-dir "$DATA_DIR" --verify-audit-log` exits `0` (the hash chain of the audit log is unbroken).
2. `gantry --healthcheck` exits `0` (Gantry answers, and its database and filestore are there).
3. `gantry --sandbox-selftest` exits `0` (the worker sandbox works, on Linux).
4. Log in as an administrator, open **Sanitize & transfer → Policies** and **System → Status**, and run a test file through **Clean file**.
5. Compare the last entry of the audit log with your SIEM. What happened after the backup is only there.

---

## 5. Common Pitfalls to Avoid

- **Copying a live `gantry.db` with `cp` or `tar`:** the copy can be damaged or lack the last changes. Use `--backup`, or stop Gantry first.
- **Copying the files before the database:** the backup can lack files that the database names. Use `--backup`, or copy the database first.
- **Mixing an old database with a leftover `gantry.db-wal`:** restore into an empty directory. `--restore` insists on it.
- **Forgetting `gantry.master.key`:** with `GANTRY_ENCRYPT_AT_REST=true`, stored files and secrets (`user_mfa`, `siem_sinks`, `sso_providers`, `tip_connectors`) cannot be read without the exact original key. Gantry refuses to start in that case and names the key it needs, rather than making a new one.
- **Changing the master key and forgetting the old one:** a backup needs the key of its time. `backup.json` names it. See [Changing the master key](reference/CONFIGURATION.md#changing-the-master-key).
- **Keys and data in one place:** keep `gantry.master.key` and `agency_signing_key.pem` away from the backups.
- **Restoring deleted files:** a backup still has what was deleted after it was made. After a restore, delete it again.
