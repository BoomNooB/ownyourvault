# Real-World Migration Pitfalls & Fixes

These traps actually bite people during real 1Password / Apple Passwords / Google Chrome → Self-Hosted Vaultwarden migrations. Check them before you get stuck.

---

## 1. Mobile CXP Imports to `bitwarden.com` Cloud Instead of Your Server
- **Symptom:** You tap **Export Data to Another App (CXP)** on iOS/Android, Bitwarden opens, and passwords disappear or hit an error.
- **Cause:** The Bitwarden mobile app defaults to official US/EU cloud unless configured **before** login.
- **Fix:** Open Bitwarden mobile app → log out if logged in → gear icon / **Logging in on: Self-hosted** → set Server URL `https://your-domain` → log in **first**, then run CXP from 1Password / Apple Passwords / Chrome.

## 2. 1Password Passkeys vs Attachments Split (`.1pux` vs Mobile CXP)
- **Symptom:** `.1pux` imports lose FIDO2 **Passkeys**, while Mobile CXP loses **Attachments** and **Archived** items.
- **Fix:** Import Mobile CXP **first** (captures Passkeys), then export `.1pux` on desktop, inspect with `tools/onepux_extract.py`, upload missing files with `tools/onepux_attach.py`, and deduplicate with `tools/vault_plan.py` + `tools/vault_apply.py` (which enforces `passkeys_before == passkeys_after`).

## 3. Vaultwarden Web UI "F5 Re-login" & WebAuthn Passkey 2FA Quirks
- **Symptom A:** Refreshing the web vault (`F5`) prompts for Master Password every time (unless PIN/Biometrics unlock is enabled under Preferences) and re-asks 2FA if "Remember me" isn't checked or passkeys aren't used carefully.
- **Symptom B:** Clicking **"Read Key"** while adding a WebAuthn Passkey 2FA in Vaultwarden throws *"There was a problem reading the security key"* when the browser extension intercepts WebAuthn.
- **Fix:** Temporarily disable/bypass the browser extension's passkey prompt while registering your **hardware key / Touch ID / Windows Hello** on Vaultwarden WebAuthn 2FA. You can keep Vaultwarden's own login entry inside Vaultwarden for convenience once unlocked, **but never store your ONLY copy of Vaultwarden's Master Password / TOTP / 2FA Recovery inside Vaultwarden** — keep them printed on [`EMERGENCY_SHEET.md`](EMERGENCY_SHEET.md).

## 4. Family Organization Member Stuck at "Accepted" Without Access
- **Symptom:** You invite your partner (`SIGNUPS_ALLOWED=false`, `INVITATIONS_ALLOWED=true`), they create an account, yet shared Collections stay invisible.
- **Fix:** Bitwarden Organization onboarding has two steps:
  1. Partner accepts the invite (if host SMTP/Resend isn't configured yet, either register while `SIGNUPS_ALLOWED=true` temporarily or send email via configured mailer).
  2. Admin opens Organization → Members → **Confirm** the accepted member (requires Master Password/key confirmation). Without clicking **Confirm**, org encryption keys are never shared.

## 5. Switching `bw` CLI Between Accounts Overwrites Local State
- **Symptom:** Logging in with a family member's account in terminal breaks your own `bw` session or mixes items.
- **Fix:** Always isolate per account:
  ```bash
  export BITWARDENCLI_APPDATA_DIR=/tmp/bw-partner
  ```
  Run `bw logout && rm -rf /tmp/bw-partner` immediately afterward. Both `vault_audit.py` and `vault_apply.py` enforce this guard by default.

## 6. Browser Auto-Save Junk (`changePassword` Captures, OAuth URLs, `Unnamed Password`)
- **Symptom:** Apple/Google exports include broken captures from password-change forms (random string saved as username), 500-character OAuth callback URLs that clutter AutoFill, or `Unnamed Password` placeholders.
- **Fix:**
  - `tools/vault_plan.py` strips OAuth/reset query URLs cleanly back to `scheme://host[:port]/`.
  - Keep `unnamed_item_ids` out of automatic mass-deletion — review them manually before trashing so you don't accidentally drop an unlabeled secret.
  - Check accidental `changePassword` entries sharing identical `password_hash` with the real login and move them to Trash cleanly (`trash_ids` in `rules.json`).

## 7. Copying Live `db.sqlite3` Corrupts WAL Databases
- **Symptom:** A backup created with raw `cp db.sqlite3` fails SQLite integrity checks on restore because recent writes sit in `db.sqlite3-wal`.
- **Fix:** Always use `sqlite3 "$VW_DATA_DIR/db.sqlite3" ".backup ..."` (built into `backup_runner.sh`) and run [`RESTORE_DRILL.md`](RESTORE_DRILL.md) via `tools/backup_verify.py` at least once.

## 8. Browser Extension + iOS Dual AutoFill Prompts
- **Symptom:** After migrating, Safari/Chrome keeps offering to save passwords back into Google/Apple Password Manager, causing drift.
- **Fix:** Set **Bitwarden** as default OS AutoFill provider, turn **OFF** Chrome's *"Offer to save passwords"* and iCloud Keychain AutoFill (keep Apple Passwords briefly only if checking *Sign in with Apple* accounts, then switch off).

## 9. Saving in `/admin` Creates `/data/config.json` That Overrides `vaultwarden.env`
- **Symptom:** You set `SIGNUPS_ALLOWED=false` and remove `ADMIN_TOKEN` in `vaultwarden.env`, restart Docker, yet `/api/config` still shows signups open or `/admin` still accepts logins.
- **Cause:** Saving any setting inside the `/admin` web panel writes `/data/config.json`, which overrides environment variables in `vaultwarden.env`.
- **Fix:** Before removing `ADMIN_TOKEN`, ensure "Allow new signups" is disabled inside `/admin` (or remove conflicting keys from `/data/config.json`), restart Vaultwarden, and verify with `python3 tools/security_check.py --url https://<DOMAIN>`.
