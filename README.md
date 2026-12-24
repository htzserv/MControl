<div align="center">

<p>
  <b>🇺🇸 English</b> &nbsp;•&nbsp;
  <a href="README.fa.md">🇮🇷 فارسی</a>
</p>

<p>
  <a href="https://htzserv.github.io/MControl/">
    <img src="docs/favicon.svg" width="112" height="112" alt="MControl Logo" />
  </a>
</p>

<h1>MControl (v1.1.3.6)</h1>

<p>
  <b>Unified Multi-Server, Multi-Engine Tunnel, Cloud DNS, SSL &amp; Uptime Control Plane<br/>
  (Ubuntu / Debian / RHEL · amd64 &amp; arm64)</b>
</p>

<p>
  <a href="https://github.com/htzserv/MControl/releases/latest"><img src="https://img.shields.io/github/v/release/htzserv/MControl?style=for-the-badge&label=RELEASE&color=007ec6" alt="Release" /></a>
  <a href="https://github.com/htzserv/MControl/releases"><img src="https://img.shields.io/github/downloads/htzserv/MControl/total?style=for-the-badge&logo=github&label=DOWNLOADS&color=0ea5e9" alt="Downloads" /></a>
  <img src="https://img.shields.io/badge/GO-1.22%2B-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go 1.22+" />
  <a href="#official-iran-mirror-infrastructure-parspack-s3"><img src="https://img.shields.io/badge/IRAN_MIRROR-PARSPACK_S3-10b981?style=for-the-badge&logo=cloudflare&logoColor=white" alt="Iran Mirror ParsPack S3" /></a>
</p>

<p>
  <a href="https://t.me/mcontrolchannel"><img src="https://img.shields.io/badge/TELEGRAM-%40MCONTROLCHANNEL-26A5E4?style=for-the-badge&logo=telegram&logoColor=white" alt="Telegram @mcontrolchannel" /></a>
  <a href="https://htzserv.github.io/MControl/"><img src="https://img.shields.io/badge/DOCS-EN_%7C_FA-6366f1?style=for-the-badge&logo=readthedocs&logoColor=white" alt="Documentation EN / FA" /></a>
  <a href="https://github.com/htzserv/MControl/wiki"><img src="https://img.shields.io/badge/WIKI-GUIDES-8b5cf6?style=for-the-badge&logo=bookstack&logoColor=white" alt="GitHub Wiki" /></a>
  <img src="https://img.shields.io/badge/ENCRYPTION-AES--256--GCM-22c55e?style=for-the-badge&logo=letsencrypt&logoColor=white" alt="AES-256-GCM Encrypted" />
</p>

<p>
  <a href="https://htzserv.github.io/MControl/">Documentation (EN)</a> &nbsp;·&nbsp;
  <a href="https://htzserv.github.io/MControl/fa/">مستندات فارسی (FA)</a> &nbsp;·&nbsp;
  <a href="https://github.com/htzserv/MControl/wiki">GitHub Wiki</a> &nbsp;·&nbsp;
  <a href="https://t.me/mcontrolchannel">Telegram (@mcontrolchannel)</a> &nbsp;·&nbsp;
  <a href="CHANGELOG.md">Changelog</a>
</p>

</div>

---

## Overview

**MControl** is a single-binary Go control plane (with an embedded SQLite database encrypted via `AES-256-GCM`) built to manage fleets of **Iran (Entry)** and **Foreign (Exit)** Linux servers from one Master node—without installing web panels, databases, or dashboards on your relay nodes.

User traffic flows directly from your Iran server to your Foreign server. You can restart, upgrade, or swap the Master server at any time without interrupting live tunnels.

---

## Key Features

- **Multi-Engine Tunnels & Anti-Drop Tuning:** Deploy **MPulse** (exclusive native engine: `hybrid`, `udp-game`, `tcp-direct`, `tcp-mux`, `tls-mux`, `pulse-l3` 8-vIP GRE, `pulse-mesh` 8-vIP VXLAN), **Backhaul** (`tcpmux`, `tlsmux`, `tls`, `tcp`, `wsmux`, `wssmux`, `xhttpmux`, `xhttpsmux`, `realitymux`, `grpcmux`, `kcpmux`, `quicmux`, `obfsmux`, `failover`, `udp`), **EZTunnel** (`Parallax+FEC`, `Parallax Stream`, `DTLS`, `FEC-RAW`, `SRTP` with native UNIX-socket telemetry & `blake2s` keys), **WatTunnel v4.6.4** (16 carriers including `icmp+tcp` bonding & native `/stats` telemetry), **Rathole** (static `musl` + `rustls` / `Noise` / `WebSocket`), **Paqet** (raw KCP), **WireGuard**, and Multi-Hop 3-server chains. *(Legacy GRE/IPIP/VXLAN & manual `/30` vIP creation are superseded by MPulse's built-in `pulse-l3`/`pulse-mesh` 8-vIP modes.)*
- **Smart Tunnel & MSmart Benchmarker:** Measure bidirectional latency, jitter, packet loss, and real throughput across protocol candidates in under 60 seconds, then automatically deploy the top performer with **Auto-Switch Failover**.
- **Tunnel Auto-Healer:** Continuously monitors tunnel liveness, verifies forwarded ports, restarts stalled endpoints in server-first order, and can fall back via MSmart while keeping the same user ports.
- **Fleet Management & Instant Live IP Replace:** Auto-detect GeoIP roles and IPv6, communicate over the pinned TLS + stream-cipher **Peer Agent v4.1 (Veil)** (wiping SSH passwords after pairing), auto-adopt existing `mcontrol-tun-*` services, or replace a filtered server IP in seconds (updating scoped DNS `A` records, syncing Storage Box files, and rebuilding tunnels automatically).
- **Uptime Monitoring & Anti-Flap Telegram Alerts:** `HTTP/HTTPS` (+ TLS expiry), `TCP`, 3-packet `ICMP Ping` (`ping -c 3`), `DNS`, and `Tunnel Health` checks from Master Direct, Master Outbound, or any remote server—backed by anti-flap hysteresis (3-strike offline / 2-strike recovery, 3-minute sustained Master CPU/RAM/Disk alerts, 30m+ cooldowns) and a 6-theme public `/status` page.
- **Domains, Cloudflare, ArvanCloud & 1-Click SSL:** Manage DNS zones and records in one view, enforce Smart DNS Auto-Failover, track RDAP/WHOIS expiry, and issue Let's Encrypt SSL certificates (`DNS-01` or `HTTP-01`) with instant `.zip` export.
- **Theme Engine v2, Low-RAM Runtime & SVG Mobile Web App (`PWA`):** Refractive **iOS 27 Liquid Glass**, **Material**, and **True Electric Neon** themes with unified floating dock & Gear Menu, circular live tunnel deploy progress ring, low-resource Go/SQLite tuning (`GOGC=50`, `GOMEMLIMIT=128MiB`, pooled Agent TLS transports), **Xray Core Master Outbound** with Auto-Sync subscriptions, multi-tab WebSocket SSH terminal/SFTP, **Master Storage Box**, encrypted `.zip` backups, Datacenter APIs, RBAC/`2FA`, and a 100% vector-SVG **Mobile Web App** (Dark AMOLED + Light + OS Accent sync, single-line expandable rows, 2-row country flags, and live update indicator).

---

## Quick Installation

Run one of the commands below as `root` on your **Master Server**. If you omit the port number at the end, MControl selects a random port between `20000` and `55000` and prints the exact login URL.

### Option A — Iran Master (ParsPack S3 Mirror)

```bash
# Recommended: Stable panel + pre-cached Static Engines Bundle
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh) --mirror --full

# Lightweight: Stable panel only
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh) --mirror --stable

# Rolling Beta + pre-cached Static Engines Bundle
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/beta-latest/install.sh) --mirror --full-beta
```

### Option B — Foreign Master (GitHub Direct)

```bash
# Stable production release
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh) --direct --stable

# Stable release + pre-cached Static Engines Bundle
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh) --direct --full

# Interactive 2-step installer menu
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh)
```

> Pass a custom port at the end (e.g. `2053`), or pass `--wipe` to remove any existing panel data before a clean install.

---

## Official Iran Mirror Infrastructure (`ParsPack S3`)

Every Stable release, Rolling Beta build, and 6-hourly upstream Static Engines Bundle (`Backhaul`, `EZTunnel`, `WatTunnel`, `Xray Core`, `Rathole`, `Paqet`, `jq`, `iperf3`, `Speedtest`, `socat`, `curl`, `unzip`) is automatically mirrored with `.sha256` checksums to ParsPack S3:

| Resource | URL |
| --- | --- |
| **Stable Mirror Base** | `https://c107328.parspack.net/c107328/MControl` |
| **Beta Mirror Base** | `https://c107328.parspack.net/c107328/MControl/beta-latest` |
| **Mirror Installer (`install.sh`)** | `https://c107328.parspack.net/c107328/MControl/install.sh` |
| **Static Engines Bundle (`amd64`)** | `https://c107328.parspack.net/c107328/MControl/mcontrol-bundle-linux-amd64.tar.gz` |
| **Master Panel Binary (`amd64`)** | `https://c107328.parspack.net/c107328/MControl/mcontrol-linux-amd64` |
| **Peer Agent Binary (`amd64`)** | `https://c107328.parspack.net/c107328/MControl/mcontrol-agent-linux-amd64` |
| **Bundle Manifest (`JSON`)** | `https://c107328.parspack.net/c107328/MControl/bundle-manifest.json` |

For private self-hosted mirrors, set `MCONTROL_MIRROR_BASE="https://mirror.example.com/MControl"` before running the installer or update **Settings ➔ Panel & Updates**.

---

## System Requirements & CLI

- **OS:** Ubuntu 20.04+, Debian 11+, AlmaLinux / Rocky / RHEL 9+ (`systemd`, `iptables`, `iproute2`)
- **Hardware:** 1 vCPU, 512 MB+ RAM (Master & nodes; `amd64` and `arm64`)
- **Terminal CLI Menu:** Run `sudo mcontrol` on the Master server anytime for service control, port changes, Secret Web Path management, `2FA` / HTTPS emergency reset, password reset, and updates.

---

## Documentation Guides

- [Overview, Features & Mirror Links](https://htzserv.github.io/MControl/) ([فارسی](https://htzserv.github.io/MControl/fa/))
- [Servers & Adding Nodes](https://htzserv.github.io/MControl/servers.html) ([فارسی](https://htzserv.github.io/MControl/fa/servers.html))
- [Tunnels, Smart & Auto-Healer](https://htzserv.github.io/MControl/tunnels.html) ([فارسی](https://htzserv.github.io/MControl/fa/tunnels.html))
- [Monitoring & Uptime Alerts](https://htzserv.github.io/MControl/monitoring.html) ([فارسی](https://htzserv.github.io/MControl/fa/monitoring.html))
- [Domains, DNS & SSL Certificates](https://htzserv.github.io/MControl/domains.html) ([فارسی](https://htzserv.github.io/MControl/fa/domains.html))
- [Outbound, Web Terminal, SFTP & Storage Box](https://htzserv.github.io/MControl/operations.html) ([فارسی](https://htzserv.github.io/MControl/fa/operations.html))
- [Security, CLI Reference & Troubleshooting](https://htzserv.github.io/MControl/troubleshooting.html) ([فارسی](https://htzserv.github.io/MControl/fa/troubleshooting.html))

---

## Community & Updates

- **Telegram Channel:** [https://t.me/mcontrolchannel](https://t.me/mcontrolchannel) (`@mcontrolchannel` — releases, announcements & community updates)
- **GitHub Wiki:** [https://github.com/htzserv/MControl/wiki](https://github.com/htzserv/MControl/wiki)
- **Releases & Checksums:** [https://github.com/htzserv/MControl/releases](https://github.com/htzserv/MControl/releases)
