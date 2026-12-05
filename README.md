<div align="center">

# MControl

**Unified Multi-Server, Multi-Engine Tunnel & DNS Control Plane**  
*Designed with MDesign • Go Backend • PWA Web UI • Android Companion App*

[![Version](https://img.shields.io/badge/version-v1.0.3.2-2563eb?style=for-the-badge)](./VERSION)
[![Go](https://img.shields.io/badge/Go-1.22+-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev)
[![PWA](https://img.shields.io/badge/PWA-Ready-10b981?style=for-the-badge)](./web/manifest.json)
[![Android](https://img.shields.io/badge/Android-APK-3DDC84?style=for-the-badge&logo=android&logoColor=white)](./app)

[فارسی (Persian README)](./README.fa.md) • [Full Documentation (EN)](./docs/DOCS.md) • [مستندات کامل (FA)](./docs/DOCS.fa.md) • [Changelog](./CHANGELOG.md)

</div>

---

## Overview

**MControl** is a self-hosted control plane built for managing fleets of Linux servers, deploying high-stability tunnels between entry (Iran) and exit (Foreign) nodes, automating Cloudflare & ArvanCloud DNS records, and operating SSH/Peer sessions from a single fast interface.

## Core Capabilities

| Module | Highlights |
| :--- | :--- |
| **Tunnel Orchestration** | Backhaul (standard & MUX with distinct electric-blue badges), Rathole, Xray Core, Paqet, and Realm. Full IPv4, IPv6, and mixed `IPv6 ⇄ IPv4` / `IPv4 ⇄ IPv6` support with per-side stack badges. |
| **Port Conflict Guard** | Real-time pre-deploy, edit, and start checks combining database state and live `ss -tulnp` inspection to prevent port collisions (`409 Conflict`). |
| **Fault-Tolerant Engine Setup** | One-by-one binary installation with ELF header & exit-code (`126/127`) verification, instant Master Cache fallback, live progress popover (`ⓘ`), **Fresh Install** (preserves & restarts active tunnels), and **Clean Uninstall**. |
| **Live Server Replacement** | Replace a server IP from **Edit Server** with one-click automatic DNS (`A`/`AAAA`) IP swapping across Cloudflare & ArvanCloud and full tunnel redeployment inside a minimizable live progress modal. |
| **Cloudflare & ArvanCloud DNS** | Instant subdomain/record creation, independent auto-sync intervals, automatic server IP matching, 3-row domain filtering (`All` / `Cloudflare` / `ArvanCloud`), and direct API setup guides. |
| **Termius-Style Terminal** | Built-in web SSH terminal with unified `+` quick-connect bar (`user@ip:port`) and saved SSH Keychain profiles. |
| **Adaptive MDesign UI** | Advanced v2, Classic, and Simple PWA modes; 4 curated navigation layouts (`Island dock`, `Floating glass bar`, `Floating top`, `Floating left`); persistent theme sync; smart `>5` tab icon compaction. |

## Quick Installation

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh)
```

After installation, open the panel URL printed in your terminal and sign in with your configured credentials.

## Architecture

- **Master Panel (`main.go`, `internal/`):** Single static Go binary with embedded web assets, SQLite storage, SSH/Peer client, and SaaS multi-tenant router.
- **Peer Agent (`cmd/mcontrol-agent`):** Lightweight encrypted agent for fast metrics, tunnel control, and reduced SSH overhead.
- **Web & PWA (`web/`):** Zero-build-step responsive frontend with Service Worker caching (`sw.js`).
- **Android App (`app/`):** Native Kotlin/Jetpack Compose client with background outage monitoring.

## Documentation

- [English Technical & User Guide](./docs/DOCS.md)
- [راهنمای کامل فارسی](./docs/DOCS.fa.md)

## Full documentation

For step-by-step instructions covering the panel and its features, start with the [documentation index](./docs/README.md). Read the [complete English guide](./docs/DOCS.md) or the [Persian guide](./docs/DOCS.fa.md).
