# 100% Human DIY Guide — Moving Out to Self-Hosted Vaultwarden

**No AI coding assistant? No problem.** Follow Steps 1 through 7 below in order. Every command uses tested tools inside `ownyourvault`.

---

## Step 1 — Check Prerequisites on Your Workstation

```bash
git clone https://github.com/your-handle/ownyourvault.git
cd ownyourvault
python3 tools/doctor.py
```

Ensure `python3`, `openssl`, `sqlite3`, `tar`, and `curl` show `OK`. Install `bw` (`@bitwarden/cli`) on your laptop before Step 5.

---

## Step 2 — Choose Adapters & Render Your Deployment Bundle

Run the interactive wizard (easiest) or pass flags directly:

```bash
python3 tools/stack_cli.py init
```

Or copy one of [`examples/stack.proxmox.json`](../examples/stack.proxmox.json) or [`examples/stack.ec2.json`](../examples/stack.ec2.json) to `stack.json`, edit your hostname/paths, and render:

```bash
python3 tools/stack_cli.py render --stack stack.json --out ./out/stack
```

This creates a ready-to-deploy folder `./out/stack/` containing `docker-compose.yml`, `docker-compose.override.yml`, `.env.example`, `Caddyfile` (if using `caddy`), and `scripts/backup_runner.sh`.

---

## Step 3 — Deploy Vaultwarden on Your Server

Pick **one** compute host path and follow it cleanly:

- **Option A — Proxmox VE VM (Homelab):**
  1. Create a fresh Debian/Ubuntu VM (2 vCPU, 2 GB RAM, 20 GB disk), install Docker Engine + `sqlite3` + `openssl` + `curl`.
  2. Enable Proxmox Firewall on the VM to drop outbound traffic from the VM into private RFC1918 LAN subnets (keep Gateway/DNS/SSH working).
- **Option B — AWS EC2:**
  1. Launch an Ubuntu 24.04 instance (`t4g.small` with encrypted EBS) passing `./out/stack/scripts/ec2-cloud-init.yaml` as User Data.
  2. In Security Groups: if using `cloudflare_tunnel` or `tailscale`, allow **no** inbound HTTP/HTTPS (`80`/`443`); if using `caddy`, allow TCP `80` and `443` from `0.0.0.0/0` and restrict SSH `22` to your IP.
- **Option C — Generic VPS / Raspberry Pi / Linux:**
  Run `./out/stack/scripts/setup_host.sh` (installs Docker Engine, `sqlite3`, `openssl`, `curl` and sets directory permissions) and enable UFW firewall.

Now copy `./out/stack/` to `/opt/vaultwarden` on the server, create **two isolated env files** (`vaultwarden.env` for the web app and `.env` for host backup/tunnel/webhook secrets), and boot:

```bash
cd /opt/vaultwarden
cp vaultwarden.env.example vaultwarden.env
cp .env.example .env
chmod 600 vaultwarden.env .env
# Generate temporary setup ADMIN_TOKEN (vaultwarden.env) and permanent BACKUP_PASSPHRASE (.env):
openssl rand -base64 48   # optional temporary ADMIN_TOKEN during setup
openssl rand -base64 32   # save as BACKUP_PASSPHRASE in .env AND write on your printed Emergency Sheet!
nano vaultwarden.env .env
```

Fill `vaultwarden.env` (`DOMAIN`, `TZ`, temporary setup flags) and `.env` (`VW_DATA_DIR`, `TUNNEL_TOKEN` if using Cloudflare Tunnel, `BACKUP_PASSPHRASE`, `BACKUP_MOUNT_POINT` / `BACKUP_MOUNT_UUID` if using `local_mount`, `WEBHOOK_URL` if using `webhook`), then start:

```bash
docker compose up -d
docker compose ps
```

If using **Tailscale** ingress, also enable HTTPS inside your tailnet:

```bash
sudo tailscale serve --bg http://127.0.0.1:8080
```

---

## Step 4 — Register Accounts & Lock Down Vaultwarden

Temporarily keep `SIGNUPS_ALLOWED=true` only while creating your account(s) (or invite your partner via Organization invite while `INVITATIONS_ALLOWED=true`), then **immediately harden**:

1. Open `https://your-domain`, register your account(s), create a **Family Organization + Collection** (optional), confirm your partner joins, and enable **Account Settings → Security → Keys → KDF: Argon2id**.
2. Enable **Two-Step Login** (Authenticator TOTP + optionally a WebAuthn Passkey so browser refreshes stay effortless). Write down every **2FA Recovery Code**.
3. On your server, edit `vaultwarden.env` to **disable public signups** and **remove `ADMIN_TOKEN`**, then restart:

```bash
# In /opt/vaultwarden/vaultwarden.env:
#   SIGNUPS_ALLOWED=false
#   comment out / delete ADMIN_TOKEN=
docker compose up -d
```

4. From your workstation, run (pass `--deploy-dir ./out/stack` if testing from the cloned repo folder where `.env` and `vaultwarden.env` live):

```bash
python3 tools/security_check.py --url https://your-domain --deploy-dir ./out/stack
```

Fix any failed check before importing real passwords.

---

## Step 5 — Migrate Your Passwords, Passkeys & Attachments

See [`SOURCE_LIMITATIONS.md`](SOURCE_LIMITATIONS.md) and [`PITFALLS.md`](PITFALLS.md) first so nothing is lost (especially setting your self-hosted server URL in the Bitwarden mobile app **before** running mobile CXP!):

1. **Take a host snapshot before bulk imports/cleanup** (Proxmox `qm snapshot ...` or EBS snapshot).
2. **Mobile CXP first (preserves Passkeys!):**
   - On iOS/Android: install the official **Bitwarden** app, go to Settings → Account → Custom environment URL → set `https://your-domain`, and log in.
   - In **1Password** / **Apple Passwords** / **Google Chrome**, open Password Settings → **Export Data to Another App** → choose **Bitwarden**.
3. **1Password attachments & archived items (`.1pux`):**
   Export a desktop `.1pux` file locally, then inspect and match attachments:

```bash
python3 tools/onepux_extract.py --1pux my-export.1pux --out onepux_report.json
```

---

## Step 6 — Audit, Deduplicate, Clean URLs & Assign Folders

Run this once **per user account**, strictly isolating each session directory:

```bash
export BITWARDENCLI_APPDATA_DIR=/tmp/bw-user1
bw config server https://your-domain
export BW_SESSION="$(bw login your@email.com --raw)"

# 1) Audit -> Plan -> Dry-Run -> Apply (deduplicate & assign space-free folders first!)
# Note: existing folders with spaces/underscores are normalized into clean folders unless overridden in rules.json
python3 tools/vault_audit.py --out audit_report.json
python3 tools/vault_plan.py --audit audit_report.json --out migration_plan.json
python3 tools/vault_apply.py --plan migration_plan.json
python3 tools/vault_apply.py --plan migration_plan.json --apply

# 2) Build explicit attachment upload plan, review every itemId (shared Org items require manual review), then apply
python3 tools/onepux_attach.py --1pux my-export.1pux --out attach_plan.json
python3 tools/onepux_attach.py --1pux my-export.1pux --plan attach_plan.json --apply

# 3) Verify item-level parity & attachment SHA-256 digests BEFORE deleting my-export.1pux
python3 tools/vault_audit.py --out audit_after.json
python3 tools/parity_check.py --onepux-report onepux_report.json --audit audit_after.json --verify-live-attachments
# If you intentionally left legacy archived items behind after inspecting them, re-run with --allow-archived-omitted

# 4) Clean up temporary CLI session & audit artifacts (delete my-export.1pux by exact filename ONLY after parity + cron off-site restore succeed)
bw logout
unset BW_SESSION BITWARDENCLI_APPDATA_DIR
rm -rf /tmp/bw-user1 audit_report.json audit_after.json migration_plan.json attach_plan.json
```

Optional customization: copy [`examples/rules.example.json`](../examples/rules.example.json) to `rules.json`, customize `renames` / `folders` / `trash_ids`, and pass `--rules rules.json` to `tools/vault_plan.py`.

---

## Step 7 — Schedule Encrypted Off-Site Backups, Verify Cron Off-Site Restore & Offboard

1. If using `local_mount`, set `BACKUP_MOUNT_POINT` (and `BACKUP_MOUNT_UUID`) in `/opt/vaultwarden/.env`. If using `rclone_cloud` with root cron, configure `rclone` as root (`sudo rclone config`) or set `RCLONE_CONFIG=/home/<user>/.config/rclone/rclone.conf` inside `/opt/vaultwarden/.env`.
2. On your server, run one manual backup right after cleanup and inspect exit output:

```bash
sudo /opt/vaultwarden/scripts/backup_runner.sh
```

3. Add a nightly cron job (`sudo crontab -e`) at `03:00`:

```cron
0 3 * * * /opt/vaultwarden/scripts/backup_runner.sh >> /var/log/vaultwarden-backup.log 2>&1
```

4. **Wait for at least one scheduled cron run**, fetch **that cron-produced archive from off-site (`rclone copy`)**, and run the mandatory Restore Drill using [`RESTORE_DRILL.md`](RESTORE_DRILL.md) + `tools/backup_verify.py` before removing `my-export.1pux` (`rm -f -- my-export.1pux onepux_report.json`).
5. Print [`EMERGENCY_SHEET.md`](EMERGENCY_SHEET.md), fill in Master Password / Recovery Codes / Break-Glass keys by hand, and store it safely offline.
6. On phones and browsers: set **Bitwarden** as default AutoFill provider, turn **OFF** Chrome/Safari "Offer to save passwords", wait 7–14 days of daily use, empty Trash when confident, and only then cancel old subscriptions.
