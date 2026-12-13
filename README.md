<div align="center">

# MControl `v1.0.7`

**Unified Multi-Server, Multi-Engine Tunnel, Cloud DNS, SSL & Uptime Control Plane**

**English** · **[فارسی (Persian)](README.fa.md)**

[Documentation (EN)](https://htzserv.github.io/MControl/) · [مستندات فارسی (FA)](https://htzserv.github.io/MControl/fa/) · [Latest Releases](https://github.com/htzserv/MControl/releases) · [Changelog](CHANGELOG.md)

</div>

---

## Overview

**MControl** is a single-binary Go control plane (with an embedded SQLite database encrypted via `AES-256-GCM`) built to manage fleets of **Iran (Entry)** and **Foreign (Exit)** Linux servers from one Master node—without installing web panels, databases, or dashboards on your relay nodes.

User traffic flows directly from your Iran server to your Foreign server. You can restart, upgrade, or swap the Master server at any time without interrupting live tunnels.

---

## Key Features

- **Multi-Engine Tunnels & Anti-Drop Tuning:** Deploy **Backhaul** (`tcpmux`, `tlsmux`, `tls`, `tcp`, `wsmux`, `wssmux`, `xhttpmux`, `xhttpsmux`, `realitymux`, `grpcmux`, `kcpmux`, `quicmux`, `obfsmux`, `failover`, `udp`), **Rathole** (static `musl` + `rustls` / `Noise` / `WebSocket` with PR #690 half-close fix), **GOST v3** (`tls`, `wss`, `mtls`, `mwss`, `grpc`, `quic`), **Paqet** (raw KCP), **GRE / IP6GRE / IPIP / VXLAN / WireGuard**, Multi-Hop 3-server chains, Virtual IP (`/30` vIP) load balancing, and `v1.0.7` right-sized `128 KB / 8 MB` kernel sysctl tuning, dynamic `GOMEMLIMIT`, server-first deploy/restart ordering, and `CLOSE_WAIT` leak detection.
- **Smart Tunnel & MSmart Benchmarker:** Measure bidirectional latency, jitter, packet loss, and real throughput across protocol candidates in under 60 seconds, then automatically deploy the top performer with **Auto-Switch Failover**.
- **Tunnel Auto-Healer:** Continuously monitors tunnel liveness, verifies forwarded ports, restarts stalled endpoints in server-first order, and can fall back via MSmart while keeping the same user ports.
- **Fleet Management & Instant Live IP Replace:** Auto-detect GeoIP roles and IPv6, communicate over the pinned TLS + stream-cipher **Peer Agent v4.1 (Veil)** (wiping SSH passwords after pairing), auto-adopt existing `mcontrol-tun-*` services, or replace a filtered server IP in seconds (updating scoped DNS `A` records, syncing Storage Box files, and rebuilding tunnels automatically).
- **Uptime Monitoring & Compact Telegram Alerts:** `HTTP/HTTPS` (+ TLS expiry), `TCP`, `ICMP Ping`, `DNS`, and `Tunnel Health` checks from Master Direct, Master Outbound, or any remote server, with compact Telegram DOWN/UP notifications, **5-second fast-recovery polling**, and a 6-theme public `/status` page.
- **Domains, Cloudflare, ArvanCloud & 1-Click SSL:** Manage DNS zones and records in one view, enforce Smart DNS Auto-Failover, track RDAP/WHOIS expiry, and issue Let's Encrypt SSL certificates (`DNS-01` or `HTTP-01`) with instant `.zip` export.
- **Ops Suite & Full Mobile Web App (`PWA`):** Built-in **Xray Core Master Outbound** (`127.0.0.1:10808`), multi-tab WebSocket SSH terminal (split broadcast, snippets, root `/` SFTP), **Master Storage Box**, encrypted `.zip` backups, Hetzner / DigitalOcean / Linode Datacenter APIs, `Viewer` / `Operator` RBAC, `2FA`, and a full-parity mobile **Web App**.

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

Every Stable release, Rolling Beta build, and 6-hourly upstream Static Engines Bundle (`Backhaul`, `Xray Core`, `Rathole`, `Paqet`, `Realm`, `GOST v3`, `jq`, `iperf3`, `Speedtest`, `socat`, `curl`, `unzip`) is automatically mirrored with `.sha256` checksums to ParsPack S3:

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
