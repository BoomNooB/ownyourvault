# Backup Adapter: `local_mount`

Writes the single encrypted `.tar.gz.enc` archive produced by `backup_runner.sh` into a local directory, external USB SSD, or mounted NAS share (`BACKUP_LOCAL_DIR`) and prunes files older than `BACKUP_RETENTION_DAYS`.
