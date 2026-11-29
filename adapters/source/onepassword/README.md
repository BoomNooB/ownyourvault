# Source Adapter: `onepassword`

Desktop `.1pux` exports preserve **attachments**, **archived items**, **custom fields**, and **TOTP**, while desktop `.1pux` often drops or fails to carry FIDO2 **Passkeys** natively into Bitwarden clients.

**Recommended 2-layer workflow:**
1. Export via mobile app **Export Data to Another App (CXP)** directly into Bitwarden first (captures **Passkeys** cleanly).
2. Export desktop `.1pux` locally, run `python3 tools/onepux_extract.py --1pux export.1pux`, check missing attachments/archived entries, upload missing attachments, then run `vault_audit.py` → `vault_plan.py` → `vault_apply.py` to merge duplicates without losing passkeys.
3. Delete `.1pux` exports immediately (`shred -u export.1pux` on Linux or `rm -P export.1pux` / `rm -f` on macOS) once migration + backup verify succeed.
