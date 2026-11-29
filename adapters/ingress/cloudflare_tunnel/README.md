# Ingress Adapter: `cloudflare_tunnel`

Connects Vaultwarden to `https://{{DOMAIN}}` using an outbound `cloudflared` container (`TUNNEL_TOKEN` in `.env`).

- **No port forwarding required** on your home router or firewall.
- Supports mobile apps, browser extensions, and WebSocket live sync out of the box.
- Recommended edge rule: block `/admin` in Cloudflare Zero Trust WAF unless explicitly accessed over VPN/Access.
