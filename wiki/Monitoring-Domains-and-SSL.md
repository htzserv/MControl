# Monitoring, Domains & SSL

## Uptime Monitoring & Fast-Recovery Polling

Monitor servers, panels, ports, DNS records, and live tunnel health with configurable intervals and retry thresholds:

- **Monitor Types:** `HTTP/HTTPS` (with TLS certificate expiry tracking), `TCP Port`, `ICMP Ping`, `DNS Record`, and `Tunnel Live Health`.
- **Multi-Point Origins:** Probe directly from Master, via **Master Outbound Proxy**, or remotely from any managed Iran or Foreign node.
- **Compact Telegram Alerts:** Clean `🔴 DOWN` and `🟢 UP` notifications with country flags, retry threshold filtering, and **5-second fast-recovery polling** after an outage so recovery is detected immediately.
- **Public `/status` Page:** Share a login-free live status page with 6 selectable visual themes.

---

## Cloudflare & ArvanCloud DNS

- Connect **Cloudflare** (Scoped API Token or Global API Key) and **ArvanCloud** (API Key) with encrypted credential storage.
- Filter zones, bulk-toggle proxy status, quick-fill managed server IPs into `A` records, and scan Cloudflare Edge IPs.
- **Smart DNS Auto-Failover:** Automatically shifts a domain's `A` record from a failing primary node to a healthy backup server and optionally fails back once recovered.
- **Domain Expiry Tracking:** Monitors RDAP/WHOIS expiration dates with 60-day and 30-day alerts.

---

## 1-Click Master SSL Certificates

Issue Let's Encrypt certificates directly from the panel via:

- **`DNS-01`** (fully automated TXT verification via Cloudflare or ArvanCloud API — even behind firewalls/NAT or for wildcards)
- **`HTTP-01`** (with optional Outbound proxy fallback)

Download ready-to-deploy `fullchain.pem` + `privkey.pem` inside a single `.zip` archive.
