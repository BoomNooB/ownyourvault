# OwnYourVault (คู่มือภาษาไทย)

**ย้ายออกจาก 1Password, Apple Passwords และ Google Password Manager มาใช้ Vaultwarden Self-Host แบบครบวงจร — ให้ AI Assistant ช่วยทำทีละขั้น หรือทำตามเองก็ได้**

อ่านฉบับเต็มและรายการไฟล์ทั้งหมดได้ที่ [English README](README.md)

ดู [เครดิตและแหล่งอ้างอิงต้นทาง](README.md#credits-and-upstream-references)

---

## เริ่มต้นใช้งานภายใน 3 ขั้นตอน (ให้ AI ทำให้ หรือทำเองตามคู่มือ 100%)

- **ให้ AI ช่วยทำ (แนะนำ):** โคลน repo แล้วก๊อป [`PROMPT.md`](PROMPT.md) ไปวางใน AI Assistant
- **ทำเองด้วยมือ 100% (ไม่ใช้ AI):** เปิดทำตามทีละขั้นใน [`docs/MANUAL_GUIDE.md`](docs/MANUAL_GUIDE.md)

1. โคลน repo แล้วเปิดโฟลเดอร์นี้ใน AI Coding Assistant (เช่น Antigravity, Claude Code, Codex, Gemini CLI):

```bash
git clone https://github.com/BoomNooB/ownyourvault.git
cd ownyourvault
```

2. ก๊อปข้อความทั้งหมดใน [`PROMPT.md`](PROMPT.md) ไปวางในแชท แล้วตอบคำถามสั้นๆ ตามสภาพแวดล้อมของคุณ:
   - **Compute:** `proxmox` (แนะนำสำหรับ Homelab), `aws_ec2` (คลาวด์ AWS), หรือ `docker_host` (VPS / Raspberry Pi / Linux ทั่วไป)
   - **Ingress:** `cloudflare_tunnel` (ไม่ต้องเปิดพอร์ต router), `caddy` (HTTPS ตรงบน VPS), หรือ `tailscale` (เข้าเฉพาะวงส่วนตัว)
   - **Source:** `onepassword` (`.1pux` + Mobile CXP), `apple_passwords`, `google_password_manager`, `generic_csv_json`
   - **Backup & Notify:** `local_mount` / `rclone_cloud` + `resend` / `webhook` / `none`
3. คอยกดยืนยันเฉพาะ **จุดที่ต้องใช้คนจริง** เมื่อ AI หยุดถาม:
   - ตั้ง DNS / token ของ Cloudflare หรือ Firewall
   - กด **Export to another app (CXP)** บนมือถือเพื่อให้ Passkeys ย้ายตามมาด้วย
   - ตรวจสรุปแผนรวมซ้ำ (`dry-run`) ก่อนสั่ง `--apply`
   - ปริ้นต์และกรอก [`docs/EMERGENCY_SHEET.md`](docs/EMERGENCY_SHEET.md) เก็บไว้สำรองนอก Vault

## สิ่งที่ต้องมีครบก่อนกดยกเลิกแอปเก่า

- **ความปลอดภัย:** ปิดสมัครสมาชิกสาธารณะแล้ว, ล็อก/ปิด `/admin`, เปิด Argon2id + 2FA (แนะนำ TOTP + WebAuthn Passkey)
- **ข้อมูลครบ & สะอาด:** Passkeys อยู่ครบ (`100%`), ไฟล์แนบจาก `.1pux` ย้ายครบ, ไม่มีรายการชื่อซ้ำ, จัดโฟลเดอร์เรียบร้อย
- **Backup & กู้คืนได้จริง:** Backup เข้ารหัสอัตโนมัตินอกเครื่อง + **ซ้อมกู้คืนผ่านอย่างน้อย 1 รอบ** ([`docs/RESTORE_DRILL.md`](docs/RESTORE_DRILL.md))
- **กันล็อกตัวเอง:** มี Emergency Sheet + เก็บกุญแจฉุกเฉินสำคัญ (SSH server, recovery GitHub/Cloudflare/Email, รหัสแตก Backup) ไว้นอก Vault และปิด AutoFill ของแอปเก่าเรียบร้อย
