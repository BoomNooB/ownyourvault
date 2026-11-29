# Compute Adapter: `proxmox`

Recommended for homelab deployments on **Proxmox VE**. Isolates Vaultwarden inside a dedicated VM (not LXC) with Docker, host-level firewall rules blocking lateral RFC1918 access into your home LAN, and one-command `vzdump` snapshots before vault deduplication.

## Trade-offs
- **Pros:** Full kernel isolation, native `vzdump` ZFS/LVM snapshots, no cloud VM bill.
- **Cons:** Requires local UPS/backup power discipline and an off-site backup copy (`rclone_cloud`) in case local hardware dies.
