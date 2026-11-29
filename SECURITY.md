# Security Policy

## Scope of This Toolkit

`ownyourvault` automates self-hosted Vaultwarden provisioning templates, adapter-based encrypted backups, and credential cleanup workflows without touching or logging plaintext user secrets.

## Built-In Safety Guarantees

- **Zero secrets in repository outputs:** `tools/vault_audit.py` writes masked usernames and short SHA-256 fingerprints (`audit_report.json`). `.gitignore` excludes `.env`, `*.1pux`, `*.csv`, `.bw_session*`, `*_report.json`, `*_plan.json`, `backups/`, and `out/`.
- **Encrypted before transport:** Local and cloud backup adapters encrypt SQLite online snapshots + attachments/RSA keys **before** uploading to off-site storage (`openssl` AES-256-CBC + PBKDF2 or `age`).
- **Soft delete by default:** Vault cleanup moves duplicates to Vaultwarden Trash without `--permanent`, paired with an automated passkey/TOTP preservation assertion.
- **No public admin exposure:** Rendered ingress configs keep `SIGNUPS_ALLOWED=false` and disable `/admin` (`ADMIN_TOKEN` unset) once initial provisioning completes.

## Reporting Issues

If you discover a bug that could leak credentials, lose passkeys/attachments during deduplication, or expose an endpoint insecurely, please open a GitHub issue with redacted reproduction steps (never paste real passwords, tokens, or `.1pux` exports).
