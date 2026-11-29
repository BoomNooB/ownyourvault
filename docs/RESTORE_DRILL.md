# Vaultwarden Encrypted Backup & Restore Drill

**A backup is only a theory until you have verified decryption and SQLite integrity.**

Run a non-destructive verification check right after setting up backups, and again after major cleanups.

## Option A — Fast Automated Archive Check (Recommended First)

Download the latest `vaultwarden-*.tar.gz.enc` from your local disk or off-site remote (`rclone copy remote:Vaultwarden-backups/vaultwarden-latest.tar.gz.enc /tmp/`) and run:

```bash
export BACKUP_PASSPHRASE='your-backup-passphrase-from-emergency-sheet'
python3 tools/backup_verify.py --archive /tmp/vaultwarden-latest.tar.gz.enc
unset BACKUP_PASSPHRASE
```

Expected output confirms:
- `"ok": true`
- `"sqlite_integrity": "ok"`
- `"has_rsa_key": true`
- Accurate counts for `users`, `ciphers`, `folders`, and `attachment_files`

Delete the temporary archive download afterward (`rm -f /tmp/vaultwarden-latest.tar.gz.enc`).

## Option B — Full Bare-Metal Container Restore Simulation

When testing on a fresh VM or spare Docker host:

1. Decrypt an archive into an isolated restore directory:

```bash
mkdir -p /tmp/vw-restore-test && chmod 700 /tmp/vw-restore-test
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 \
  -pass env:BACKUP_PASSPHRASE \
  -in vaultwarden-TIMESTAMP.tar.gz.enc | tar -C /tmp/vw-restore-test -xzf -
```

2. Point a temporary Vaultwarden container on loopback (`127.0.0.1:8088:80`) at `/tmp/vw-restore-test` with `SIGNUPS_ALLOWED=false`.
3. Log in with your Master Password + 2FA recovery/TOTP and verify item counts + an attachment open cleanly.
4. Tear down the test container and securely remove `/tmp/vw-restore-test` (`rm -rf /tmp/vw-restore-test` after verifying nothing remains mounted).
