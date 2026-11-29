# Ingress Adapter: `tailscale`

Zero public internet exposure: binds Vaultwarden only to `127.0.0.1:8080` on the host and serves trusted HTTPS inside your Tailscale tailnet via `tailscale serve --bg http://127.0.0.1:8080`.
