<div align="center">

# MControl

**Unified Multi-Server, Multi-Engine Tunnel, DNS & Fleet Control Plane**  
*Single-Binary Go Backend • MDesign Web App & Standalone PWA • Native Android Companion App*

[![Version](https://img.shields.io/badge/version-v1.0.6_Stable-10b981?style=for-the-badge)](./VERSION)
[![Go](https://img.shields.io/badge/Go-1.22+-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev)
[![PWA](https://img.shields.io/badge/PWA-Standalone_Ready-10b981?style=for-the-badge)](./web/manifest.json)
[![Android](https://img.shields.io/badge/Android-APK-3DDC84?style=for-the-badge&logo=android&logoColor=white)](./app)

[🇮🇷 نسخه فارسی (Persian README)](./README.fa.md) • [Full Engineering Docs (EN)](./docs/DOCS.md) • [مستندات جامع (FA)](./docs/DOCS.fa.md) • [API Reference](./docs/API-REFERENCE.md) • [Changelog](./CHANGELOG.md)

</div>

---

## Quick Installation

Run as `root` on your **Master Server** (Ubuntu 20.04+ / Debian 11+ / AlmaLinux / Rocky Linux — `amd64` & `arm64`).  
No web panel is ever installed on managed Iran or Foreign nodes.

### Official GitHub (Foreign / Main)

**Stable (Recommended — Production)**
```bash
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh) --direct --stable
```

**Stable + Pre-Cached Tunnel Engines Bundle**
```bash
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh) --direct --full
```

**Beta (Latest Rolling Features)**
```bash
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh) --direct --beta
```

**Beta + Pre-Cached Tunnel Engines Bundle**
```bash
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh) --direct --full-beta
```

---

### Iran Mirror (ParsPack S3 — No Sanctions / Fast Domestic Pull)

**Stable (Iran Mirror)**
```bash
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh) --mirror --stable
```

**Stable + Pre-Cached Tunnel Engines Bundle (Iran Mirror)**
```bash
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh) --mirror --full
```

**Beta (Iran Mirror)**
```bash
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/beta-latest/install.sh) --mirror --beta
```

**Beta + Pre-Cached Tunnel Engines Bundle (Iran Mirror)**
```bash
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/beta-latest/install.sh) --mirror --full-beta
```

---

### Interactive Installer & Useful CLI Flags

```bash
# Interactive Menu (GitHub Main)
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh)

# Interactive Menu (Iran Mirror)
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh)

# Install on a custom port (example: 2053)
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh) --direct --stable 2053

# Clean Wipe & Fresh Reinstall (removes old DB & configs)
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh) --wipe --direct --stable

# Download/Update Static Tunnel Engines Bundle only
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh) --mirror --bundle
```

After installation, run `mcontrol` anytime in SSH to manage the panel (status, restart, reset credentials/port, update, or uninstall).

---

## Architecture Overview

**MControl** is a self-hosted, single-binary Go control plane running centrally on one **Master Server**. Managed Iran and Foreign nodes connect via **SSH** or the encrypted **MControl Peer Agent v4.1** (mTLS certificate-pinned binary with automatic SSH fallback).

* **Zero bloat on managed servers:** Only the tunnel binaries you actually use are deployed to `/usr/local/bin/` with hardened `systemd` units.
* **4-Tier Fault-Tolerant Binary Delivery:** `Iran ParsPack Mirror` ➔ `GitHub Releases` ➔ `Master Local Cache` ➔ `Direct Peer/SSH Push`.
* **Two-Stage Installation Pipeline:**
  * **Stage 1 (Priority):** Tunnel engines (`Backhaul`, `Rathole`, `GOST v3`, `Paqet`, `Xray Core`, `Realm`) + kernel modules.
  * **Stage 2 (Background):** Prerequisites & tools (`curl`, `unzip`, `jq`, `iperf3`, `speedtest`, smart-skip `APT`).

---

## Supported Tunnel Engines (Ranked for Iran)

All engines ship with full **32 MB BBR + `fq` + TCP/UDP kernel tuning** (`tcp_rmem`/`tcp_wmem`, `tcp_mtu_probing`, `tcp_slow_start_after_idle=0`), exact boundary-safe `iptables`/`ip6tables` rules, and `IPAccounting=yes` live throughput telemetry.

| Rank | Engine | Transports | Key Strengths |
| :---: | :--- | :--- | :--- |
| **#1** | **Backhaul MUX** | `REALITYMUX`, `XHTTPSMUX`, `TLSMUX`, `TCPMUX`, `WSSMUX`, `OBFSMUX`, `WSMUX`, `XHTTPMUX` | Anti-DPI TLS 1.3 / HTTP2 with Gigabit smux (`16 MB` stream / `32 MB` recv buffers) |
| **#2** | **Rathole (Rust)** | `TCP`, `WebSocket`, `Noise`, `TLS` | Ultra-low CPU, near-line-rate (~1 Gbps+) reverse tunnel on clean routes |
| **#3** | **Backhaul Direct** | `Failover`, `REALITY`, `XHTTPS`, `TLS`, `TCP`, `gRPC`, `OBFS`, `WSS`, `WS`, `XHTTP` | Direct single-stream throughput + multi-carrier automatic Failover |
| **#4** | **GOST v3** | `TLS` ★, `WSS` ★, `mTLS`, `mWSS`, `gRPC`, `QUIC` | Direct Iran ➔ Foreign encrypted relay + **Virtual IP Architecture** (`mcvip<id>`, Port Split, Round-Robin/Random LB) + dynamic `GOMEMLIMIT` |
| **#5** | **IP6GRE** | Native IPv6 Kernel (`raw`) | Kernel-space L3 IPv6 tunnel with `txqueuelen 10000` & Multi-Range Virtual IPs |
| **#6** | **GRE** | IPv4 / 6to4 Kernel (`raw`) | Zero-overhead Kernel L3 tunnel + Virtual IP Load Balancing (`iptables` / `Realm`) |
| **#7** | **UDP Protocols** | `Paqet` ★ (Raw TCP-Flag KCP), `KCPMUX`, `WireGuard`, `KCP`, `QUICMUX`, `QUIC`, `VXLAN`, `UDP` | Specialized UDP/FEC transports; `Paqet` bypasses standard UDP blocks |

---

## Core Features

| Module | Capabilities |
| :--- | :--- |
| **Smart Tunnel (`✦ SMART`)** | Automated bidirectional IPv4/IPv6 preflight + MSmart benchmark that deploys the highest-scoring tunnel and attaches **Auto-Switch Failover** with a clickable `✦ SMART` badge on tunnel cards. |
| **Smart Tunnel Auto-Healer** | Dedicated **Healer** button & modal in the `Tunnels` tab + per-tunnel `🛡️` shield badge. Restarts genuinely `DISCONNECTED` or frozen tunnels (Foreign-first for direct engines) with configurable fail threshold, cooldown, optional periodic restart (`3h`/`6h`/`12h`/`24h`), and Telegram alerts. |
| **MSmart Benchmark & 2-Phase Test** | Built-in multi-protocol throughput/RTT/loss benchmarker + isolated 2-phase **Ping ➔ Speed** tester in `+ New Tunnel` and Live Tunnel Editor (with 60s Commit-Confirmed auto-rollback). |
| **Instant Live Server Edit & Replace** | Edit server IP (blank password + `Enter` seamlessly reuses stored SSH password), install **only the active tunnel engine(s)** in Stage 1, update DNS & rebuild tunnels in seconds, and finish remaining cores/prerequisites in the background via a stackable **left-side multi-server minimize dock**. |
| **Scoped `A`-Record DNS Manager** | Unified **Cloudflare** & **ArvanCloud** manager with automatic server IP matching, **All / Custom `A`-record picker** during server IP replacement (preserving sibling IPs on multi-IP records), Smart DNS Failover, and live RDAP/WHOIS domain expiry alerts. |
| **Master Storage Box (Files & Folders)** | Upload individual files or **full folders** (button or recursive drag-and-drop), download folders as `.tar.gz`, and push directory trees to `/root` (or any path) across selected servers in one click. |
| **Termius-Style Terminal & SFTP** | Multi-tab WebSocket PTY terminal, split-pane view, persistent **Custom IP History & Saved Credentials**, categorized Snippets, SSH Keychain, and embedded SFTP browser defaulting to filesystem root `/` with symlink directory resolution. |
| **Encrypted Backup & Modular Restore** | Full & Selective Backup/Restore with SHA-256 AES-GCM cross-server credential re-encryption, Panel SSL (`tls.crt` + `tls.key`) and **Storage Box** certificate preservation, plus automated Telegram backup & one-tap restore. |
| **Master Outbound (Xray Core)** | Isolated `mcontrol-outbound.service` (`127.0.0.1:10808`) with subscription import & `leastPing` balancing so Iran Master servers reliably reach Foreign VPSs, GitHub, Cloudflare, and Telegram. |
| **MDesign UI, PWA & Android App** | Responsive dark/light themes, 11-engine distinct color palette, `Ctrl+K` Command Palette, left-anchored fast task notifications, Service Worker v2 PWA, and native Kotlin/Compose Android APK. |

---

## System Requirements & Security

* **Master Server:** 1 vCPU, 512 MB+ RAM, Ubuntu 20.04+ / Debian 11+ / RHEL 9+ (`x86_64` or `arm64`).
* **Encryption at Rest:** All SSH passwords, private keys, API tokens, and terminal saved credentials are encrypted in SQLite using AES-256-GCM derived via `SHA-256(.secret.key)`.
* **Panel Security:** Optional custom web path, strict listen domain, custom/ACME/self-signed HTTPS TLS, TOTP 2FA, and login rate limiting.

## Documentation

* [Full Technical & Operational Guide (English)](./docs/DOCS.md)
* [مستندات جامع فنی و کاربری (فارسی)](./docs/DOCS.fa.md)
* [REST API Reference](./docs/API-REFERENCE.md)
* [Interactive Documentation Site](./docs-site/index.html)
* [Release Changelog](./CHANGELOG.md)
