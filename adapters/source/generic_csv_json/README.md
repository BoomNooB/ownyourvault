# Source Adapter: `generic_csv_json`

Fallback for Bitwarden `.json` / `.csv`, LastPass, Dashlane, or KeePass exports. Import into Vaultwarden first, shred plaintext files immediately, then run `tools/vault_audit.py` → `tools/vault_plan.py` → `tools/vault_apply.py`.
