<div align="center">

<p>
  <img src="https://raw.githubusercontent.com/htzserv/MControl/main/docs/favicon.svg" width="96" height="96" alt="MControl Logo" />
</p>

<h1>MControl Wiki (v1.2.0 — First Public Release)</h1>

<p>
  <b>Unified Multi-Server, Multi-Engine Tunnel, Cloud DNS, SSL &amp; Uptime Control Plane</b>
</p>

<p>
  <a href="https://github.com/htzserv/MControl/releases/latest"><img src="https://img.shields.io/github/v/release/htzserv/MControl?style=for-the-badge&label=RELEASE&color=007ec6" alt="Release" /></a>
  <a href="https://t.me/mcontrolchannel"><img src="https://img.shields.io/badge/TELEGRAM-%40MCONTROLCHANNEL-26A5E4?style=for-the-badge&logo=telegram&logoColor=white" alt="Telegram @mcontrolchannel" /></a>
  <a href="https://htzserv.github.io/MControl/"><img src="https://img.shields.io/badge/DOCS-EN_%7C_FA-6366f1?style=for-the-badge&logo=readthedocs&logoColor=white" alt="Documentation EN / FA" /></a>
</p>

</div>

---

## Overview

**MControl** is a single-binary Go control plane (`AES-256-GCM` encrypted SQLite storage) for managing **Iran (Entry)** and **Foreign (Exit)** Linux servers from a single Master panel without installing databases or web panels on relay servers.

Live user traffic travels directly between your Iran and Foreign nodes, so Master restarts or panel upgrades never interrupt active tunnels.

---

## Quick Install

### Iran Master (ParsPack S3 Mirror)

```bash
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh) --mirror --full
```

### Foreign Master (GitHub Direct)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh) --direct --stable
```

---

## Wiki Pages

| Section | Guide |
| --- | --- |
| **Install & Mirrors** | [Installation and Mirrors](Installation-and-Mirrors) — flags, beta channel, and ParsPack S3 mirror URLs |
| **Servers & Cores** | [Servers and Peer Agent](Servers-and-Peer-Agent) — GeoIP roles, Peer v4.1 (Veil), 6 core engines, Adopt & Live IP Replace |
| **Tunnels & Smart Tunnel** | [Tunnels and Smart Tunnel](Tunnels-and-Smart-Tunnel) — Backhaul, EZTunnel, WatTunnel, Rathole, Paqet, unified GRE & Kernel tunnels, MSmart & Auto-Healer |
| **Monitoring, DNS & SSL** | [Monitoring Domains and SSL](Monitoring-Domains-and-SSL) — anti-flap hysteresis, `ping -c 3`, Telegram bot, `/status`, Cloudflare/ArvanCloud & Let's Encrypt |
| **Operations, CLI & Fixes** | [Operations CLI and Troubleshooting](Operations-CLI-and-Troubleshooting) — Outbound Xray, Web Terminal/SFTP, Storage Box, Backups, Web App & `sudo mcontrol` |
| **راهنمای فارسی** | [راهنمای فارسی MControl](راهنمای-فارسی) — معرفی کامل، نصب سریع و لینک‌های میرور ایران به زبان فارسی |

---

## External Resources

- **Documentation Portal (English):** https://htzserv.github.io/MControl/
- **مستندات کامل فارسی:** https://htzserv.github.io/MControl/fa/
- **Telegram Channel:** https://t.me/mcontrolchannel (`@mcontrolchannel`)
- **Latest Releases:** https://github.com/htzserv/MControl/releases
