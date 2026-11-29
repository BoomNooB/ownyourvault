# Prompt for Your Coding Assistant

Copy everything below the divider into Claude Code, Antigravity, Codex, or Gemini CLI inside a cloned copy of `ownyourvault`. If you do not already know all your setup details, leave them blank and the assistant will interview you first.

Keep the target host reachable (SSH for VPS/Proxmox/EC2, or local shell) and keep your mobile phone handy if migrating Passkeys via Credential Exchange (CXP).

---

I want to move out of my commercial password manager(s) into a hardened, self-hosted Vaultwarden instance with clean deduplicated vaults, encrypted off-site backups, and verified disaster recovery.

Optional starting preferences (ask me about anything left blank):
- Compute adapter (`proxmox` / `aws_ec2` / `docker_host`): <COMPUTE OR BLANK>
- Ingress adapter (`cloudflare_tunnel` / `caddy` / `tailscale`): <INGRESS OR BLANK>
- Backup adapter(s) (repeat `--backup` or list e.g. `["local_mount", "rclone_cloud"]`): <BACKUP OR BLANK>
- Notification adapter (`resend` / `webhook` / `none`): <NOTIFY OR BLANK>
- Migration sources (`onepassword`, `apple_passwords`, `google_password_manager`, `generic_csv_json`): <SOURCES OR BLANK>
- Target domain (e.g. `vault.example.com`): <DOMAIN OR BLANK>
- Accounts to migrate (single user vs family/partner): <ACCOUNTS OR BLANK>

Follow [`AGENTS.md`](AGENTS.md) and review [`docs/PITFALLS.md`](docs/PITFALLS.md) strictly. Reuse scripts under [`tools/`](tools/) and adapters under [`adapters/`](adapters/) instead of rewriting ad-hoc YAML, shell backups, or custom Vaultwarden scripts. Work step by step, stop for human approval before destructive or interactive steps, and never write plaintext secrets, tokens, or unredacted exports to files or terminal output.

First command to run immediately: `python3 tools/doctor.py` and `python3 tools/stack_cli.py list`.

## Phase 0 — Discover & Choose Adapters
1. Inspect available dependencies (`python3 tools/doctor.py`) and adapters (`python3 tools/stack_cli.py list`).
2. Interview me for any blank choices above:
   - Hosting model (`proxmox` dedicated VM with network isolation, `aws_ec2`, or generic `docker_host`)
   - Network ingress (`cloudflare_tunnel` with zero open ports, `caddy` on a public IP, or `tailscale` private-only)
   - Migration sources per user (`.1pux` export, mobile CXP for passkeys, Chrome/Apple exports)
   - Backup targets (local disk/mount, `rclone_cloud` remote, and notification preference)
3. Write my non-secret configuration into `stack.json` (gitignored; see `examples/stack.proxmox.json` for schema) and render the deployment bundle into `./out/stack/` via `python3 tools/stack_cli.py render --stack stack.json --out ./out/stack`.

## Phase 1 — Provision & Harden Host + Vaultwarden
1. Guide me through provisioning the chosen Compute adapter (following `out/stack/scripts/` and [`docs/MANUAL_GUIDE.md`](docs/MANUAL_GUIDE.md), including host firewall / security group isolation so Vaultwarden cannot scan my home LAN or accept unintended SSH/admin traffic).
2. On the server, create **two isolated env files** without committing either:
   - `vaultwarden.env` (from `vaultwarden.env.example`) for Vaultwarden app settings ONLY
   - `.env` (from `.env.example`) for host backup/tunnel/webhook secrets ONLY (keeps `BACKUP_PASSPHRASE`, `TUNNEL_TOKEN`, and notify tokens out of the Vaultwarden container).
   Run `docker compose up -d` (+ `tailscale serve` if using `tailscale`), and ask me to confirm `https://<DOMAIN>` loads in a browser.
3. Have me register user account(s), create an Organization + shared Collection if migrating multiple family members, and then immediately:
   - Set `SIGNUPS_ALLOWED=false` in `vaultwarden.env`
   - Remove or firewall `/admin` (`ADMIN_TOKEN` unset for daily operation)
   - Configure **Argon2id** KDF and **2FA** (`TOTP` + optional `WebAuthn Passkey`) on every account.
4. Run `python3 tools/security_check.py --url https://<DOMAIN> --deploy-dir ./out/stack` and fix any failed or `unverified` check before importing real secrets.

## Phase 2 — Export & Migrate Secrets Safely
Follow [`docs/SOURCE_LIMITATIONS.md`](docs/SOURCE_LIMITATIONS.md) so no credential type is silently dropped:
- **If migrating from 1Password:**
  1. Tell me to import on mobile via **Export Data to Another App (CXP)** first so **Passkeys** transfer intact.
  2. Export a desktop `.1pux` archive locally and run `python3 tools/onepux_extract.py --1pux <file>.1pux --out onepux_report_<alias>.json` to record archived items, TOTP count, and attachment IDs before deduplicating.
- **If migrating from Apple Passwords / Google Password Manager:**
  1. Walk me through iOS/Android CXP (`Export Data to Another App`) into the Bitwarden mobile app so **Passkeys + TOTP** transfer directly without CSV exposure.
  2. Review the omissions checklist in [`docs/SOURCE_LIMITATIONS.md`](docs/SOURCE_LIMITATIONS.md) with me (Wi-Fi passwords, Sign in with Apple, Apple/Google Pay cards, shared groups).

## Phase 3 — Pre-Cleanup Snapshot, Audit, Deduplicate & Attach Files
Repeat **per user account**, strictly isolating each session via `export BITWARDENCLI_APPDATA_DIR=/tmp/bw-<alias>`:
1. **Take a server snapshot/backup first** before changing a single item in Vaultwarden.
2. Run `python3 tools/vault_audit.py --out audit_<alias>.json` (which writes only redacted SHA-256 hashes and masked usernames).
3. Inspect duplicate groups, ugly OAuth/reset URLs, unnamed placeholders, and folder distribution with me. Confirm preferred top-level folder taxonomy (recommend short, space-free folder names like `Work`, `Finance`, `Gov`, `Shopping`, `Social`, `Dev`, `Infra`, `Tools`; save overrides in `rules.json` matching `examples/rules.example.json` if needed).
4. Run `python3 tools/vault_plan.py --audit audit_<alias>.json --out plan_<alias>.json` (with `--rules rules.json` if created) and review the merge/rename/folder plan with me.
5. Run `python3 tools/vault_apply.py --plan plan_<alias>.json` (dry-run) first, verify counts (`passkeys_before == passkeys_after`, `duplicate_titles == 0`), ask for approval, then run `python3 tools/vault_apply.py --plan plan_<alias>.json --apply` (which automatically verifies live server passkeys/TOTP after editing BEFORE moving duplicates to Trash). Never use `--permanent` delete.
6. If migrating 1Password `.1pux` with attachments:
   - Generate a SHA-256-bound plan: `python3 tools/onepux_attach.py --1pux <file>.1pux --out attach_plan_<alias>.json`
   - Review every `itemId`, `sha256`, and `needs_manual_review` item (shared Org items require explicit JSON boolean `"allowSharedItem": true`)
   - Upload approved items: `python3 tools/onepux_attach.py --1pux <file>.1pux --plan attach_plan_<alias>.json --apply`
7. Reconcile **item-level** parity BEFORE deleting any `.1pux` export:
   - Re-run `python3 tools/vault_audit.py --out audit_<alias>_after.json`
   - Run `python3 tools/parity_check.py --onepux-report onepux_report_<alias>.json --audit audit_<alias>_after.json --verify-live-attachments` (pass `--allow-archived-omitted` only after confirming archived entries intentionally omitted)
   - Resolve any missing active items, password mismatches, missing TOTP hashes, or unverified/conflicting attachments before continuing.
8. Log out and clear CLI session/audit artifacts (`bw logout && rm -rf /tmp/bw-<alias> .bw_session* audit_<alias>*.json plan_<alias>.json attach_plan_<alias>.json`). Delete `<exact-file>.1pux` and `onepux_report_<alias>.json` by explicit filename ONLY after Step 7 `parity_check.py` returns `0` AND Phase 4 scheduled cron off-site restore passes.

## Phase 4 — Automated 3-2-1 Encrypted Backup & Scheduled Restore Proof
1. Install and test the rendered Backup + Notify adapter scripts on the host (if `local_mount`, set `BACKUP_MOUNT_POINT` / `BACKUP_MOUNT_UUID`; if `rclone_cloud` with root cron, configure root `rclone` or `RCLONE_CONFIG`). Run a manual backup trigger right after vault cleanup and verify it locally with `python3 tools/backup_verify.py`.
2. Schedule nightly cron on the host and **wait for at least one scheduled cron run**; download that cron-produced archive from the off-site target (`rclone copy`) and prove decryption + SQLite integrity + `rsa_key.pem` + attachments via `python3 tools/backup_verify.py` (or full drill per [`docs/RESTORE_DRILL.md`](docs/RESTORE_DRILL.md)) before retiring old password managers.

## Phase 5 — Final Verification, Emergency Sheet & Offboarding
Walk me through the final gate checklist from [`README.md`](README.md):
1. Verify `python3 tools/security_check.py --url https://<DOMAIN>` passes cleanly and no temporary session/report files remain unignored.
2. Help me fill out the non-secret fields of [`docs/EMERGENCY_SHEET.md`](docs/EMERGENCY_SHEET.md), print it, and remind me which break-glass keys stay **outside** Vaultwarden (host SSH key, DNS/registrar/Cloudflare recovery, GitHub 2FA recovery, backup decryption passphrase, and Bitwarden account recovery code).
3. Guide me through switching iOS/Android/Browser AutoFill to Bitwarden, turning off Chrome/Safari password prompts, syncing all devices, reviewing Vaultwarden Trash before purging, and waiting 7–14 days before canceling old commercial subscriptions.
