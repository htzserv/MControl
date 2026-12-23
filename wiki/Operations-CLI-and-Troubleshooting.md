# Operations, CLI & Troubleshooting

## Master Outbound Proxy (`127.0.0.1:10808`)

Import Xray/V2Ray links or subscriptions into MControl's local Xray Core SOCKS5 outbound proxy with automatic `leastPing` selection. Route specific subsystems independently:

- GitHub & Binary Updates
- Telegram Bot APIs
- Foreign SSH / Peer Connections
- Cloudflare & ACME (`Let's Encrypt`)
- GeoIP Lookups & Hetzner / DO / Linode APIs

---

## Web Terminal, Storage Box & Backups

- **Multi-Tab SSH Terminal & SFTP:** Termius-style browser terminal with split broadcast execution (`Fleet Exec`), saved command Snippets, Keychain credentials, and full root `/` SFTP browser.
- **Master Storage Box:** Store config templates, scripts, or certificates once, push them to any set of nodes in one click, and auto-transfer them whenever a server IP is replaced.
- **Encrypted Backups:** Modular `.zip` archives (`AES-256-GCM`) covering servers, tunnels, DNS/monitoring settings, Panel TLS, and Storage Box, with cross-server restore and scheduled Telegram delivery.

---

## `mcontrol` SSH CLI Menu

Run `sudo mcontrol` on the Master Server to access 14 emergency/admin actions:

- Start / Stop / Restart service & view live journal logs
- Change panel listen port or Secret Web Path
- Disable HTTPS or reset TOTP `2FA` if locked out
- Reset admin password offline (`bcrypt`, zero external dependencies)
- Update panel from Stable / Beta / ParsPack Mirror

---

## Common Troubleshooting

| Symptom | Fix |
| --- | --- |
| **`HOST KEY CHANGED` after VPS OS reinstall** | Open the server's **Rebuilt / Fingerprint** button in the panel, enter new SSH credentials, and trust the new host key + re-pair Peer Agent |
| **Tunnel stays `DISCONNECTED` after creation** | Check firewall rules on both nodes; verify port isn't occupied (`Free Port` finder); test an alternate transport (`tlsmux`, `realitymux`, `xhttpsmux`, `eztunnel`, `wattun`) with **MSmart** |
| **Master in Iran cannot reach GitHub or Foreign SSH** | Configure **Master Outbound (`Xray`)** and enable Outbound routing for GitHub and Foreign servers |
| **Locked out due to `2FA`, domain lock, or lost password** | Run `sudo mcontrol` via Master SSH to reset password, Secret Web Path, or `2FA` immediately |
