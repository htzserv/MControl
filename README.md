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

<h1>MControl v1.2.0 — First Public Release</h1>

<p>
  <b>Unified Multi-Server, Multi-Engine Tunnel, Cloud DNS, SSL &amp; Uptime Control Plane</b><br/>
  <sub>Single-binary Go control plane for Ubuntu, Debian &amp; RHEL · <code>amd64</code> &amp; <code>arm64</code> · Zero panels on relay nodes</sub>
</p>

<p>
  <a href="https://github.com/htzserv/MControl/releases/latest"><img src="https://img.shields.io/github/v/release/htzserv/MControl?style=for-the-badge&label=RELEASE&color=007ec6" alt="Latest Release" /></a>
  <a href="https://github.com/htzserv/MControl/releases"><img src="https://img.shields.io/github/downloads/htzserv/MControl/total?style=for-the-badge&logo=github&label=DOWNLOADS&color=0ea5e9" alt="Total Downloads" /></a>
  <img src="https://img.shields.io/badge/GO-1.23%2B-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go 1.23+" />
  <img src="https://img.shields.io/badge/ARCH-AMD64_%7C_ARM64-334155?style=for-the-badge&logo=linux&logoColor=white" alt="Linux amd64 and arm64" />
</p>

<p>
  <a href="#official-iran-mirror-infrastructure-parspack-s3"><img src="https://img.shields.io/badge/IRAN_MIRROR-PARSPACK_S3-10b981?style=for-the-badge&logo=cloudflare&logoColor=white" alt="Iran Mirror ParsPack S3" /></a>
  <a href="https://t.me/mcontrolchannel"><img src="https://img.shields.io/badge/TELEGRAM-%40MCONTROLCHANNEL-26A5E4?style=for-the-badge&logo=telegram&logoColor=white" alt="Telegram @mcontrolchannel" /></a>
  <a href="https://htzserv.github.io/MControl/"><img src="https://img.shields.io/badge/DOCS-EN_%7C_FA-6366f1?style=for-the-badge&logo=readthedocs&logoColor=white" alt="Documentation EN / FA" /></a>
  <img src="https://img.shields.io/badge/ENCRYPTION-AES--256--GCM-22c55e?style=for-the-badge&logo=letsencrypt&logoColor=white" alt="AES-256-GCM Encrypted" />
</p>

<p>
  <a href="#quick-installation">Quick Install</a> &nbsp;·&nbsp;
  <a href="#supported-tunnel-engines">Tunnel Engines</a> &nbsp;·&nbsp;
  <a href="https://htzserv.github.io/MControl/">Docs (EN)</a> &nbsp;·&nbsp;
  <a href="https://htzserv.github.io/MControl/fa/">مستندات فارسی (FA)</a> &nbsp;·&nbsp;
  <a href="https://github.com/htzserv/MControl/wiki">Wiki</a> &nbsp;·&nbsp;
  <a href="CHANGELOG.md">Changelog</a>
</p>

</div>

---

## Overview

**MControl** is a lightweight, single-binary Go control plane backed by an embedded SQLite database encrypted with `AES-256-GCM`. Installed exclusively on a single **Master Server**, it orchestrates entire fleets of **Iran (Entry)** and **Foreign (Exit)** Linux nodes — without installing web dashboards, databases, or heavy stacks on your relay servers.

**Direct Data Plane:** User traffic flows directly between your Iran and Foreign nodes. You can restart, upgrade, migrate, or replace the Master server at any time without dropping live tunnels.

---

## Supported Tunnel Engines

MControl automatically caches, verifies (`SHA-256`), pushes, configures, and monitors static binaries for every supported engine across `amd64` and `arm64`:

| Engine | Key Transports & Capabilities |
| --- | --- |
| **MPulse v2.0** *(Native)* | `hybrid`, `udp-game`, `tcp-direct`, `tcp-mux`, `tls-mux`, `pulse-l3` (8-vIP GRE), `pulse-mesh` (8-vIP VXLAN), `pulse-ipip` (IPv4/IPv6 XFRM), `pulse-grpc`, `pulse-ws`, `pulse-stealth` (X25519), `pulse-dns` & `pulse-icmp` Rescue; uTLS fingerprints, Multi-Chunk SNI Fragment, HAProxy PROXY v2 & pacing |
| **WatTunnel v4.7** | 15 anti-DPI carriers (`tcp`, `tls`, `wss`, `h2`, `grpc`, `ws`, `udp`, `udp-hop`, `udp-dns`, `icmp`, reverse `tcp-rev` / `tls-rev` / `wss-rev`, and multi-path `tcp+udp` / `tls+udp` bonding) with live `/stats` telemetry |
| **Backhaul** | `tcpmux`, `tlsmux`, `tls`, `tcp`, `wsmux`, `wssmux`, `xhttpmux`, `xhttpsmux`, `realitymux`, `grpcmux`, `kcpmux`, `quicmux`, `obfsmux`, `failover`, `udp` |
| **Rathole** | Static `musl` builds with `Noise`, `TLS (rustls)`, and `WebSocket` transports |
| **Paqet & GOST** | Raw `KCP` tunneling (`Paqet`) and flexible TCP/UDP/TLS/WS/Relay forwarding (`GOST`) |
| **WireGuard & Multi-Hop** | Native WireGuard links and 3-server Multi-Hop relay chains with PROXY Protocol support |

---

## Key Features

### Intelligent Routing, Benchmarking & Self-Healing
- **Ping & Test (Fast Route & DPI Profiler):** Built directly into New Tunnel and Edit Tunnel modals. Runs parallel bidirectional IPv4/IPv6 ping, Direct/Reverse TCP, UDP reachability, TLS/SNI filtering, and kernel IPsec checks in ~5–8 seconds, returning top-3 ranked protocol recommendations with 1-click apply.
- **Smart Tunnel & MSmart Benchmarker:** Benchmarks real latency, jitter, packet loss, and throughput across candidate engines in under 60 seconds, then deploys the winner with optional **Auto-Switch Failover**.
- **Tunnel Auto-Healer & System Doctor:** Continuously checks tunnel liveness and forwarded ports, restarts failed endpoints in strict server-first order, and exposes 1-click **System Doctor** diagnostics & safe repairs (IPv4 forwarding, BBR, stalled tunnels).

### Fleet Management & Resilient Connectivity
- **Hybrid SSH + Peer Agent v4.1 (Veil):** Combines fast direct SSH (with automatic detached fallback on unstable links) and a pinned-TLS, stream-cipher **Peer Agent** that wipes SSH passwords after pairing and accurately detects public IPv4 addresses even behind cloud NAT/VPCs.
- **Live IP Replace & Tunnel Adoption:** Auto-adopt existing `mcontrol-tun-*` services, or replace a filtered node IP in seconds — automatically migrating tunnels, updating scoped DNS `A` records, and syncing Storage Box files.
- **Guard Firewall & Master Outbound:** Built-in `nftables` guard rules with automatic rollback timers, plus an integrated **Xray Core Master Outbound** with auto-syncing subscriptions for reaching restricted APIs or nodes.

### Cloud DNS, SSL & Uptime Monitoring
- **Cloudflare, ArvanCloud & 1-Click SSL:** Manage DNS zones and records in one dashboard, enforce **Smart DNS Auto-Failover**, track domain RDAP/WHOIS expiry, and issue Let's Encrypt certificates (`DNS-01` / `HTTP-01`) with instant `.zip` export.
- **Multi-Location Uptime & Anti-Flap Alerts:** Monitor `HTTP/HTTPS` (+ TLS expiry), `TCP`, 3-packet `ICMP Ping`, `DNS`, and `Tunnel Health` from Master Direct, Master Outbound, or any remote node — with 3-strike/2-recovery anti-flap hysteresis, Telegram alerts, and a 6-theme public `/status` page.

### Security, Multi-Tenant SaaS & Modern UI Suite
- **Production Security:** Mandatory `SHA-256` verification, first-run setup token, `TOTP 2FA`, `Viewer`/`Operator` RBAC, socket-level anti-SSRF guards, encrypted `.mcbak` backups (`scrypt` + `AES-256-GCM`), and isolated **Multi-Tenant SaaS** workspaces.
- **3 Interfaces Included:**
  - **Desktop Control Plane** with **Theme Studio** (6 styles: `Apple Glass`, `Material`, `Neon`, `Graphite`, `Ceramic`, `Obsidian` · Dark / Light / AMOLED · Dual-Color Accents), multi-tab WebSocket SSH Terminal, SFTP Manager, and Master Storage Box.
  - **Test NOC Console** with right-side command rail and `Ctrl+K` quick launcher.
  - **Zero-Emoji Mobile Web App (`PWA`) & Telegram Bot / Mini App** for full on-the-go fleet control.

---

## Quick Installation

Run one of the commands below as `root` on your **Master Server**. If you omit the port at the end, MControl automatically picks a random port (`20000–55000`), generates a one-time setup token, and prints the exact login URL.

### Option A — Iran Master (ParsPack S3 Mirror)

```bash
# Recommended: Stable v1.2.0 panel + pre-cached Static Engines Bundle
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh) --mirror --full

# Lightweight: Stable v1.2.0 panel only
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh) --mirror --stable

# Rolling Beta + pre-cached Static Engines Bundle
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/beta-latest/install.sh) --mirror --full-beta
```

### Option B — Foreign Master (GitHub Direct)

```bash
# Stable v1.2.0 production release
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh) --direct --stable

# Stable v1.2.0 release + pre-cached Static Engines Bundle
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh) --direct --full

# Interactive installer menu
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh)
```

> **Tip:** Pass a custom port at the end (e.g. `2053`), or pass `--wipe` to clear existing panel data for a completely fresh install.

---

## Official Iran Mirror Infrastructure (`ParsPack S3`)

Every Stable release, Rolling Beta build, and 6-hourly Static Engines Bundle (`MPulse`, `WatTunnel`, `Backhaul`, `Xray Core`, `Rathole`, `Paqet`, `GOST`, `jq`, `iperf3`, `Speedtest`, `socat`, `curl`, `unzip`) is mirrored automatically with `.sha256` checksums to ParsPack S3:

| Resource | Mirror URL |
| --- | --- |
| **Stable Mirror Base** | `https://c107328.parspack.net/c107328/MControl` |
| **Beta Mirror Base** | `https://c107328.parspack.net/c107328/MControl/beta-latest` |
| **Mirror Installer (`install.sh`)** | `https://c107328.parspack.net/c107328/MControl/install.sh` |
| **Static Engines Bundle (`amd64`)** | `https://c107328.parspack.net/c107328/MControl/mcontrol-bundle-linux-amd64.tar.gz` |
| **Master Panel Binary (`amd64`)** | `https://c107328.parspack.net/c107328/MControl/mcontrol-linux-amd64` |
| **Peer Agent Binary (`amd64`)** | `https://c107328.parspack.net/c107328/MControl/mcontrol-agent-linux-amd64` |
| **Bundle Manifest (`JSON`)** | `https://c107328.parspack.net/c107328/MControl/bundle-manifest.json` |

To use a private mirror, export `MCONTROL_MIRROR_BASE="https://mirror.example.com/MControl"` before installing or configure it inside **Settings ➔ Panel & Updates**.

---

## System Requirements & CLI

- **Supported OS:** Ubuntu `20.04+`, Debian `11+`, AlmaLinux / Rocky / RHEL `9+` (`systemd`, `iptables`, `iproute2`)
- **Hardware:** `1 vCPU`, `512 MB+ RAM` (Master & nodes · `amd64` and `arm64`, tuned with `GOGC=50` & `GOMEMLIMIT=128MiB`)
- **Interactive CLI:** Run `sudo mcontrol` on the Master server anytime for service status, port changes, Secret Web Path management, `2FA` / HTTPS emergency reset, password reset, channel switching, and verified updates.

---

## Documentation & Guides

- [Overview, Features & Mirror Links](https://htzserv.github.io/MControl/) ([فارسی](https://htzserv.github.io/MControl/fa/))
- [Servers & Adding Nodes](https://htzserv.github.io/MControl/servers.html) ([فارسی](https://htzserv.github.io/MControl/fa/servers.html))
- [Tunnels, Smart Tunnel & Auto-Healer](https://htzserv.github.io/MControl/tunnels.html) ([فارسی](https://htzserv.github.io/MControl/fa/tunnels.html))
- [Monitoring & Uptime Alerts](https://htzserv.github.io/MControl/monitoring.html) ([فارسی](https://htzserv.github.io/MControl/fa/monitoring.html))
- [Domains, DNS & SSL Certificates](https://htzserv.github.io/MControl/domains.html) ([فارسی](https://htzserv.github.io/MControl/fa/domains.html))
- [Outbound, Web Terminal, SFTP & Storage Box](https://htzserv.github.io/MControl/operations.html) ([فارسی](https://htzserv.github.io/MControl/fa/operations.html))
- [Security, CLI Reference & Troubleshooting](https://htzserv.github.io/MControl/troubleshooting.html) ([فارسی](https://htzserv.github.io/MControl/fa/troubleshooting.html))

---

## Community & Releases

- **Telegram Channel:** [https://t.me/mcontrolchannel](https://t.me/mcontrolchannel) (`@mcontrolchannel` — releases, announcements & community updates)
- **GitHub Wiki:** [https://github.com/htzserv/MControl/wiki](https://github.com/htzserv/MControl/wiki)
- **Releases & Checksums:** [https://github.com/htzserv/MControl/releases](https://github.com/htzserv/MControl/releases)
- **Full Changelog:** [CHANGELOG.md](CHANGELOG.md)
