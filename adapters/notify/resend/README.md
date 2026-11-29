# Notify Adapter: `resend`

Sends backup status notifications via [Resend](https://resend.com) API without needing an SMTP daemon or Gmail App Password.

- Set `RESEND_API_KEY`, `NOTIFY_FROM` (must match your **verified Resend sending domain**, e.g. `vault@example.com`, not necessarily `vault@vault.example.com`), and `NOTIFY_TO` in host `.env`.
- Test manually before trusting cron: `./scripts/notify.sh TEST "Vaultwarden alert test"`.
