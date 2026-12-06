<div align="center">

# MControl

**Unified Multi-Server, Multi-Engine Tunnel, DNS & Fleet Control Plane**  
*MDesign Web App & Standalone PWA • Single-Binary Go Backend • Android Companion App*

[![Version](https://img.shields.io/badge/version-v1.0.5.19_Stable-2563eb?style=for-the-badge)](./VERSION)
[![Go](https://img.shields.io/badge/Go-1.23+-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev)
[![PWA](https://img.shields.io/badge/PWA-Standalone_Ready-10b981?style=for-the-badge)](./web/manifest.json)
[![Android](https://img.shields.io/badge/Android-APK-3DDC84?style=for-the-badge&logo=android&logoColor=white)](./app)

[Full Engineering Documentation (EN)](./docs/DOCS.md) • [API Reference (217 Routes)](./docs/API-REFERENCE.md) • [Interactive Docs Site](./docs-site/index.html) • [Changelog](./CHANGELOG.md) • [فارسی](./README.fa.md)

</div>

---

## Overview

**MControl** is a self-hosted Go control plane running on a single central **Master Server** with zero web panels installed on managed nodes. It orchestrates Iran and Foreign Linux servers over **SSH** or the encrypted **Peer Agent v4.1**, deploys high-throughput multi-engine tunnels, automates Cloudflare & ArvanCloud DNS records, monitors uptime, and provides a built-in WebSocket PTY terminal & SFTP file manager—packaged as a responsive **MDesign** Progressive Web App (PWA) and native Android companion app.

## Key Capabilities (v1.0.5.19)

| Module | Highlights |
| :--- | :--- |
| **Multi-Engine Tunnels** | **Backhaul** & **Backhaul MUX**, official pre-built **Rathole** (`glibc` + `libssl3`/`libssl3t64` + BBR/16MB TCP tuning), **Paqet**, **Xray Core**, **Realm**, and Kernel tunnels (**GRE / IP6GRE / VXLAN / WireGuard**). Full IPv4, IPv6, `v64`, and `v46` support. |
| **Live Tunnel Editor & 2-Phase Test** | Instant 2-phase isolated **Ping ➔ Speed** protocol tester (zero buffering, embedded detached Foreign sink), role-filtered **Iran/Foreign server swap**, per-side **IPv4/IPv6** selectors, port-conflict (`409`) & reserved-port guards, and **60s Commit-Confirmed** auto-rollback. |
| **OS Reinstall & Live Replace** | Automatic `HOST KEY CHANGED` detection on both SSH and offline Peer Agent nodes, amber-orange **Server Reinstalled** recovery button, 2-step **Fix & Rebuild Tunnels** vs. **Delete All Linked Tunnels** workflow, and fail-fast **Live Server Replacement** with automatic DNS IP swapping. |
| **Fault-Tolerant Core Delivery** | 4-tier atomic binary delivery (Master Cache ➔ ParsPack Iran Mirror ➔ GitHub Bundle ➔ OS package fallback), live `ⓘ` version popover, **Fresh Install**, and **Remove Cores Only**. |
| **Cloudflare & ArvanCloud DNS** | Multi-provider DNS CRUD, automatic server IP matching, zero-touch DNS IP replacement, Smart DNS Failover, and live RDAP/WHOIS domain expiry tracking. |
| **Master Outbound (Xray 26+)** | Isolated `mcontrol-outbound.service` (`127.0.0.1:10808`) with multi-node subscription import and `leastPing` load balancing so Iran Master nodes reach Foreign VPSs, GitHub, Cloudflare, and Telegram reliably. |
| **Terminal, SFTP & Storage Box** | Multi-tab WebSocket PTY terminal, draggable split-pane broadcast, SSH Keychain, SFTP editor, Server-to-Server copy, and **Master Storage Box** for fleet-wide `/root` SSL & file pushes. |
| **MDesign Web App & PWA** | Advanced v2 and Simple modes, clean top-right utility bar, bottom-left slide-up **Notification Center**, bottom-right **Tab Settings**, `Ctrl+K` Command Palette, Service Worker v2 offline fallback, controlled updates, and mobile safe-area / `100dvh` standalone polish. |

## Quick Installation

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh)
```

For Iran Master hosts using the ParsPack mirror directly:

```bash
MC_SOURCE=mirror bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh)
```

## Documentation

- **[Complete Engineering Guide (31 Chapters, EN)](./docs/DOCS.md)** — Architecture, installation, Peer Agent v4.1, Rathole/Backhaul/Kernel tuning, 2-phase testing, Live Replace, OS reinstall recovery, DNS, Outbound, Firewall Guard, PWA, recipes, and troubleshooting.
- **[API Reference (EN)](./docs/API-REFERENCE.md)** — Complete inventory of all 217 HTTP/WebSocket routes and v1.0.5.19 payload contracts.
- **[Interactive Docs Site](./docs-site/index.html)** — Searchable GitHub Pages documentation portal with interactive install command builder and 10-point production checklist.
- **[Changelog](./CHANGELOG.md)** — Complete release history.
