# Contributing to `ownyourvault`

Adding a new infrastructure provider, reverse proxy, backup destination, or notification target works through the **Adapter Contract**.

## Adding an Adapter

1. Pick a category under `adapters/`:
   - `compute` (e.g., `proxmox`, `aws_ec2`, `docker_host`)
   - `ingress` (e.g., `cloudflare_tunnel`, `caddy`, `tailscale`)
   - `source` (e.g., `onepassword`, `apple_passwords`, `google_password_manager`, `generic_csv_json`)
   - `backup` (e.g., `local_mount`, `rclone_cloud`)
   - `notify` (e.g., `resend`, `webhook`, `none`)
2. Create `adapters/<category>/<id>/`:
   - `adapter.json` matching the fields verified by `adapters/registry.py` (`id`, `category`, `name`, `summary`, `supports`, `required_vars`, `templates`, `post_checks`)
   - `README.md` explaining prerequisites, trade-offs, and recovery behavior
   - Any `.tmpl` files referenced in `adapter.json`
3. Register nothing manually — `adapters/registry.py` auto-discovers adapters and validates templates.
4. Run the full test suite before committing:

```bash
python3 -m unittest discover -s tests -v
```
