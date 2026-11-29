# Compute Adapter: `aws_ec2`

Runs Vaultwarden on a small encrypted EBS-backed **AWS EC2** instance (e.g. `t4g.small` Graviton). Ideal if you prefer managed power/network uptime over running a home server.

## Trade-offs
- **Pros:** Built-in power/network redundancy, EBS snapshots, works well with `cloudflare_tunnel` (zero open inbound HTTP ports) or `caddy`.
- **Cons:** Monthly AWS bill and requires keeping your AWS account + SSH key recovery strictly outside Vaultwarden.
