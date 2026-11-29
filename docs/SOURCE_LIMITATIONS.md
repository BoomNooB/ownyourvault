# Source Migration Limitations & Strategy Matrix

Different password managers export different subsets depending on whether you export via **file (`.1pux` / `.csv` / `.json`)** or via **Credential Exchange Protocol (CXP — "Export Data to Another App")** on mobile/desktop.

| Data Type | 1Password (`.1pux`) | 1Password (Mobile CXP) | Apple Passwords (CXP) | Google Password Manager (CXP / CSV) |
|---|---|---|---|---|
| **Logins & URLs** | Full | Full | Full | Full |
| **TOTP (2FA Codes)** | Full | Usually included (verify) | Full | Verify per entry |
| **Passkeys (FIDO2)** | Often missing / metadata only | **Preserved** | **Preserved** | **Preserved via CXP**, dropped in CSV |
| **Attachments / Files** | **Preserved inside `files/`** | Not supported | N/A | N/A |
| **Archived Items** | Included (`state=archived`) | Usually omitted | N/A | N/A |
| **Wi-Fi Passwords** | Secure notes if added manually | Not included | **Omitted** (iCloud Keychain) | N/A |
| **Sign in with Apple** | Note/item if saved | Not included | **Omitted** | N/A |
| **Shared Groups / Cards** | Verify separate export per vault | Owned items only | Owned items only; Apple Pay omitted | Google Pay cards/addresses omitted |

## Recommended Rules

1. **Always prefer Mobile CXP first** if your source vault holds **Passkeys**.
2. **Use `.1pux` as the second pass for 1Password** (`python3 tools/onepux_extract.py`) to catch attachments, archived entries, notes, and missing TOTP secrets, then merge duplicates with `tools/vault_plan.py` + `tools/vault_apply.py` (which explicitly conserves 100% of passkeys!).
3. **Never keep unencrypted CSV / `.1pux` exports sitting on disk** (`rm -f` / `shred -u`) once migration and backup verification complete.
