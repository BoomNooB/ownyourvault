# OwnYourVault

**Move out of 1Password, Apple Passwords, and Google Password Manager into your own self-hosted Vaultwarden — guided end-to-end by your coding assistant, or step by step by hand.**

*Modular infrastructure adapters (Proxmox, AWS EC2, Ubuntu VPS, Cloudflare Tunnel, Caddy, Tailscale) + passkey-safe migration + deduplication & folder cleanup + encrypted 3-2-1 backup with mandatory restore drill.*

Read in: [English](README.md) · [ไทย (Thai)](README.th.md)

---

## Start Here

| You have | Go to |
|---|---|
| **A coding assistant** (Claude Code, Antigravity, Codex, Gemini CLI) | [Quick Start (AI-led)](#quick-start-ai-led) — clone this repo and paste [`PROMPT.md`](PROMPT.md). |
| **No coding assistant (100% DIY by hand)** | [100% Human DIY Guide](docs/MANUAL_GUIDE.md) or [Doing It by Hand](#doing-it-by-hand) below. |
| **Multiple family members** | Run the same pipeline per user with isolated `BITWARDENCLI_APPDATA_DIR` sessions + an Organization Collection for shared logins. |

---

## How It Works

| Phase | What happens | Tool / Gate |
|---|---|---|
| **1. Pick Adapters** | Choose Compute, Ingress, Migration Source, Backup, and Notify adapters (`stack.json`). | [`tools/stack_cli.py`](tools/stack_cli.py) |
| **2. Deploy & Harden** | Provision Vaultwarden behind HTTPS, disable public signups, lock `/admin`, enable Argon2id + 2FA (TOTP + WebAuthn Passkey). | [`tools/security_check.py`](tools/security_check.py) |
| **3. Export & Import** | Move logins, **Passkeys**, TOTP, and **Attachments** using mobile CXP + `.1pux` without losing FIDO2 credentials. | [`tools/onepux_extract.py`](tools/onepux_extract.py) · [`docs/SOURCE_LIMITATIONS.md`](docs/SOURCE_LIMITATIONS.md) |
| **4. Clean & Organize** | Redact-audit vault, merge duplicates (preserving passkeys/TOTPs/URIs), normalize autofill titles/URLs, assign clean folders, soft-delete losers to Trash. | [`tools/vault_audit.py`](tools/vault_audit.py) · [`tools/vault_plan.py`](tools/vault_plan.py) · [`tools/vault_apply.py`](tools/vault_apply.py) |
| **5. Backup & Restore Drill** | Automate encrypted SQLite snapshots off-site and verify a full archive decryption + integrity check before retiring old apps. | [`tools/backup_verify.py`](tools/backup_verify.py) · [`docs/RESTORE_DRILL.md`](docs/RESTORE_DRILL.md) |
| **6. Offboard Safely** | Print an Emergency Sheet, store break-glass keys outside the vault, switch device AutoFill, and close temporary sessions. | [`docs/EMERGENCY_SHEET.md`](docs/EMERGENCY_SHEET.md) |

---

## Quick Start (AI-Led)

1. Clone this repository and open it inside your coding assistant:

```bash
git clone https://github.com/BoomNooB/ownyourvault.git
cd ownyourvault
```

2. Copy and fill the short bracketed header in [`PROMPT.md`](PROMPT.md) (or just paste [`PROMPT.md`](PROMPT.md) directly — your assistant will interview you first).
3. Approve only the human gates when prompted:
   - Creating DNS / Cloudflare Tunnel tokens or EC2 security groups
   - Running mobile app **Export to another app (CXP)** for passkeys
   - Reviewing the dry-run deduplication plan before `--apply`
   - Printing and filling out [`docs/EMERGENCY_SHEET.md`](docs/EMERGENCY_SHEET.md)

> Why clone instead of pasting instructions into an empty folder? Your assistant reuses tested templates under [`adapters/`](adapters/) and passkey-safe tools under [`tools/`](tools/) instead of inventing fragile one-off scripts.

---

## Adapter Matrix

Mix and match one adapter per layer. Every adapter lives under [`adapters/`](adapters/) with its own `adapter.json`, `README.md`, and templates — easy to extend without touching core tooling.

| Layer | Built-in Adapters | Best for |
|---|---|---|
| **Compute** | [`proxmox`](adapters/compute/proxmox/README.md) · [`aws_ec2`](adapters/compute/aws_ec2/README.md) · [`docker_host`](adapters/compute/docker_host/README.md) | Homelab VM isolation (`proxmox` default), cloud (`aws_ec2`), or any Ubuntu/Debian/Pi box (`docker_host`) |
| **Ingress** | [`cloudflare_tunnel`](adapters/ingress/cloudflare_tunnel/README.md) · [`caddy`](adapters/ingress/caddy/README.md) · [`tailscale`](adapters/ingress/tailscale/README.md) | Zero open router ports (`cloudflare_tunnel`), direct VPS HTTPS (`caddy`), or private-only tailnet (`tailscale`) |
| **Source** | [`onepassword`](adapters/source/onepassword/README.md) · [`apple_passwords`](adapters/source/apple_passwords/README.md) · [`google_password_manager`](adapters/source/google_password_manager/README.md) · [`generic_csv_json`](adapters/source/generic_csv_json/README.md) | Migrating passwords, passkeys (CXP), TOTP, and `.1pux` attachments |
| **Backup** | [`local_mount`](adapters/backup/local_mount/README.md) · [`rclone_cloud`](adapters/backup/rclone_cloud/README.md) | Encrypted 3-2-1 backups to USB/NAS + Google Drive / S3 / B2 |
| **Notify** | [`resend`](adapters/notify/resend/README.md) · [`webhook`](adapters/notify/webhook/README.md) · [`none`](adapters/notify/none/README.md) | Email (`resend`), Discord/Slack/ntfy (`webhook`), or silent stdout logs (`none`) |

---

## What You MUST Have Before Canceling Your Old Password Manager

Moving passwords is only half the job. Do not cancel 1Password or wipe old browsers until **every box below is verified**:

### Security & Exposure
- [ ] **HTTPS works everywhere** (browser extension, desktop, iOS/Android autofill, WebSocket live sync)
- [ ] **Public signups disabled** (`SIGNUPS_ALLOWED=false` verified against `/api/config`)
- [ ] **Admin panel disabled or isolated** (`ADMIN_TOKEN` unset after setup, or strictly LAN/Tailscale-only)
- [ ] **Argon2id + 2FA enabled** on every user account (TOTP + WebAuthn Passkey recommended so browser refreshes don't nag)
- [ ] **Network isolation** (VM firewall or cloud security group blocks unnecessary lateral LAN/SSH exposure)

### Data Completeness & Hygiene
- [ ] **100% Passkeys preserved** (transferred via mobile CXP where supported — never CSV!)
- [ ] **Attachments transferred** (`.1pux` documents/keys re-attached cleanly)
- [ ] **Zero duplicate titles** (`vault_audit.py` confirms merged winners, clean URLs, space-free folders)
- [ ] **Shared Family Collection verified** (if migrating a partner/family)
- [ ] **Gaps reviewed** ([`docs/SOURCE_LIMITATIONS.md`](docs/SOURCE_LIMITATIONS.md): Wi-Fi passwords, Sign in with Apple, Apple Pay / Google Pay cards)

### Resilience & Break-Glass
- [ ] **Automated encrypted off-site backups running** (tested nightly schedule, single encrypted archive)
- [ ] **Restore drill passed at least once** (`tools/backup_verify.py` + [`docs/RESTORE_DRILL.md`](docs/RESTORE_DRILL.md))
- [ ] **Emergency Sheet filled out offline** ([`docs/EMERGENCY_SHEET.md`](docs/EMERGENCY_SHEET.md))
- [ ] **Break-glass keys stored outside the vault** (server SSH key, GitHub/Cloudflare/registrar recovery codes, backup decryption passphrase)
- [ ] **Old managers silenced** (device AutoFill switched to Bitwarden, Chrome "Offer to save passwords" turned OFF, temp CLI sessions deleted)

---

## Doing It by Hand

Prerequisites: Python 3.10+, Docker + Docker Compose on the target host, `openssl`, `sqlite3`, and official Bitwarden CLI (`bw`) on your workstation.

```bash
# 1. Inspect available adapters
python3 tools/stack_cli.py list

# 2. Render a deployment bundle (interactive or from stack.json)
python3 tools/stack_cli.py render \
  --compute proxmox \
  --ingress cloudflare_tunnel \
  --backup rclone_cloud \
  --notify resend \
  --domain vault.example.com \
  --out ./out/stack

# 3. Deploy out/stack on your host (vaultwarden.env + .env), then verify endpoint security
python3 tools/security_check.py --url https://vault.example.com

# 4. After importing via mobile CXP + 1Password .1pux, audit using an isolated CLI dir
export BITWARDENCLI_APPDATA_DIR=/tmp/bw-user1
bw config server https://vault.example.com
export BW_SESSION="$(bw login user@example.com --raw)"

python3 tools/vault_audit.py --out audit_report.json
python3 tools/vault_plan.py --audit audit_report.json --out migration_plan.json
python3 tools/vault_apply.py --plan migration_plan.json           # dry-run first!
python3 tools/vault_apply.py --plan migration_plan.json --apply   # verifies write before trashing!
python3 tools/onepux_attach.py --1pux my.1pux --out attach_plan.json
python3 tools/onepux_attach.py --1pux my.1pux --plan attach_plan.json --apply

# 5. Clean up temporary session immediately
bw logout && unset BW_SESSION BITWARDENCLI_APPDATA_DIR && rm -rf /tmp/bw-user1

# 6. Verify an encrypted backup archive
export BACKUP_PASSPHRASE='your-backup-passphrase'
python3 tools/backup_verify.py --archive ./backups/vaultwarden-20261129.tar.gz.enc
unset BACKUP_PASSPHRASE
```

---

## Development & Tests

```bash
python3 -m unittest discover -s tests -v
```

All adapters, template rendering combinations, `.1pux` parsing, redacted audit/plan deduplication, backup decryption verification, and markdown link/privacy invariants run without external dependencies. See [`docs/PITFALLS.md`](docs/PITFALLS.md) for real-world migration traps and fixes, [`CONTRIBUTING.md`](CONTRIBUTING.md) to add new adapters, and [`SECURITY.md`](SECURITY.md) for our safety model.

## Credits and upstream references

- [Vaultwarden contributors](https://github.com/dani-garcia/vaultwarden) build the self-hosted server used by the Compose templates. [Bitwarden contributors](https://github.com/bitwarden/clients) build the official apps and `bw` CLI used for migration and verification.
- [1Password's 1PUX format documentation](https://support.1password.com/1pux-format/) describes the archive layout used by the metadata and attachment tools. The mobile migration guide relies on the [FIDO Alliance Credential Exchange specifications](https://fidoalliance.org/specifications-credential-exchange-specifications/) for supported app-to-app transfers.
- The infrastructure adapters integrate [Proxmox VE](https://pve.proxmox.com/pve-docs/), [Amazon EC2](https://docs.aws.amazon.com/ec2/), [Docker Compose](https://docs.docker.com/compose/), [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/), [Caddy](https://caddyserver.com/docs/), and [Tailscale Serve](https://tailscale.com/kb/1312/serve). The backup and mail workflows use [SQLite](https://sqlite.org/backup.html), [OpenSSL](https://docs.openssl.org/), [rclone](https://rclone.org/docs/), and [Resend](https://resend.com/docs).

The project’s workflow and restore checks grew out of the maintainer's own homelab migration. The links above credit tools used and documentation referenced; those upstream projects retain their respective licenses and are not redistributed here.
