# Agent Guardrails (`ownyourvault`)

Follow [`PROMPT.md`](PROMPT.md) step by step when guiding a user out of commercial password managers into self-hosted Vaultwarden. Never shortcut safety checks.

## Non-Negotiable Rules

1. **No plaintext secrets in repo or logs:**
   - Never print passwords, TOTP secrets, recovery codes, card numbers, session tokens (`BW_SESSION`), or raw decrypted exports into terminal summaries, markdown files, or JSON reports.
   - Always use redacted audit reports (`tools/vault_audit.py`) with SHA-256 fingerprints and masked usernames.

2. **Isolate every Bitwarden CLI session:**
   - Always set `BITWARDENCLI_APPDATA_DIR` to an explicit per-account temporary directory (e.g. `/tmp/bw-<account-alias>`).
   - Delete temporary session directories and `.bw_session*` files immediately after applying and verifying changes (`bw logout` + `rm -rf`).

3. **Snapshot & Dry-Run before mutating a live vault:**
   - Always run a pre-cleanup backup/snapshot on the server before editing or deleting vault items.
   - Run `tools/vault_plan.py` and `tools/vault_apply.py` in dry-run mode first and show the summary to the user before running `--apply`.
   - Use soft delete (`bw delete item <id>` without `--permanent`) so every duplicate stays recoverable in Trash until the user verifies mobile/browser sync.
   - Assert `passkeys_before == passkeys_after` and `totp_before <= totp_after` before committing edits.

4. **Reuse the Adapter Registry (`adapters/` + `tools/stack_cli.py`):**
   - Do not hand-write ad-hoc deployment YAML/backup scripts when an adapter exists under `adapters/`. Render bundles into `out/` (gitignored) via `tools/stack_cli.py`.

5. **Mandatory Verification Gates before calling migration "done":**
   - Public signups disabled (`SIGNUPS_ALLOWED=false`) and `/admin` disabled or isolated.
   - Argon2id + 2FA enabled on every account.
   - Encrypted off-site backup generated **and** verified via `tools/backup_verify.py` (or live restore drill in [`docs/RESTORE_DRILL.md`](docs/RESTORE_DRILL.md)).
   - Emergency Sheet prepared ([`docs/EMERGENCY_SHEET.md`](docs/EMERGENCY_SHEET.md)) with break-glass keys stored outside Vaultwarden.
   - Run `python3 -m unittest discover -s tests` after editing any repo code or docs.
