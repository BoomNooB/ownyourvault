# Backup Adapter: `local_mount`

Writes the single encrypted `.tar.gz.enc` archive produced by `backup_runner.sh` into a local directory, external USB SSD, or mounted NAS share (`BACKUP_LOCAL_DIR`) and prunes files older than `BACKUP_RETENTION_DAYS`.

## Safety Guards Against Unmounted Disks
- Set `BACKUP_MOUNT_POINT` (and optionally `BACKUP_MOUNT_UUID` from `blkid`) inside host `.env`.
- `backup_local_mount.sh` refuses to run if the target resolves to the root `/` filesystem (preventing an unplugged USB/NAS from silently filling your OS disk) or if UUID mismatches.
