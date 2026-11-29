# Vaultwarden Emergency Sheet (Print & Fill Out Offline)

**Rule:** Never type passwords, recovery codes, or backup passphrases into git repositories or chat logs. Print this template and write sensitive fields by hand, then store it in a locked drawer or safe.

---

## 1. Vault Access
- **Vaultwarden URL:** `https://________________________`
- **Primary Account Email:** `___________________________`
- **Master Password (write by hand):** `___________________________________`
- **Bitwarden Two-Step Login Recovery Code:** `___________________________`
- **Family / Partner Email (if shared Org):** `___________________________`
- **Family Master Password / Hint:** `___________________________________`

## 2. Server & Network Access (Break-Glass — Keep OUTSIDE Vault)
- **Compute Host / Provider** (`Proxmox` / `EC2` / `VPS`): `_____________________`
- **Host / Hypervisor Login / SSH Key Location:** `___________________________`
- **DNS / Domain Registrar Account + Recovery:** `___________________________`
- **Ingress Access** (Cloudflare Zero Trust / Tailscale / VPS IP): `___________`

## 3. Backup & Restore Recovery
- **Local Backup Location** (USB / NAS path): `_____________________________`
- **Off-Site Cloud Remote** (Google Drive / S3 / B2 path): `_________________`
- **Backup Decryption Passphrase (`BACKUP_PASSPHRASE`):** `___________________`
- **Restore Command:** See [`docs/RESTORE_DRILL.md`](RESTORE_DRILL.md)

## 4. Separate Root Keys (Do NOT Depend Only on Vaultwarden to Access)
- [ ] Primary Email account password + 2FA recovery saved offline
- [ ] GitHub / Cloud / Hosting SSH key & 2FA recovery saved offline
- [ ] Hardware security key / backup YubiKey / paper recovery verified
