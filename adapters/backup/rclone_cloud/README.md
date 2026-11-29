# Backup Adapter: `rclone_cloud`

Uploads only the **already-encrypted** `.tar.gz.enc` file via `rclone` to Google Drive, S3, Backblaze B2, or R2 — so your cloud provider never sees unencrypted database or attachment contents.

## Root / Cron Caveat
If `backup_runner.sh` runs under `sudo` or root cron, `rclone` looks in `/root/.config/rclone/rclone.conf`. Either run `sudo rclone config` or export `RCLONE_CONFIG=/home/<user>/.config/rclone/rclone.conf` inside `.env`.
