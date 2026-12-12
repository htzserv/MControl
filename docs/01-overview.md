# MControl Overview

MControl is a self-hosted control plane for running and watching a fleet of servers, mainly tunnels between **Iran** and **Foreign** (outside Iran) servers. You install one program, the **Master**, on a single Linux server. From its web panel you manage every other server, create tunnels between them, edit DNS records, monitor uptime and more.

This page explains what the project is, how the pieces fit together and what you can do with it. The other guides in this folder walk through each task step by step.

## Contents

- [1. How MControl is built](#1-how-mcontrol-is-built)
- [2. Key concepts](#2-key-concepts)
- [3. What you can do with it](#3-what-you-can-do-with-it)
- [4. Supported tunnel engines](#4-supported-tunnel-engines)
- [5. Security model](#5-security-model)
- [6. Requirements](#6-requirements)
- [7. A typical first-day workflow](#7-a-typical-first-day-workflow)

---

## 1. How MControl is built

| Part | What it is |
| :--- | :--- |
| **Master** | A single Go binary (`mcontrol`) with the web panel and API built in. Data is stored in a local SQLite database. It is the only place you install the panel. |
| **Managed servers** | Your Iran and Foreign servers. **No web panel is installed on them.** MControl only places the tunnel programs you actually use, plus a `systemd` unit for each. |
| **Peer Agent** | A small helper (`mcontrol-agent`) the Master installs on each managed server. The Master talks to it over TLS with a pinned certificate. If the agent is unreachable, the Master falls back to SSH. |
| **Web panel / PWA** | A responsive dark/light interface that can also be installed as a standalone app on a phone or desktop. |
| **Android app** | A native companion app (Kotlin/Compose) that ships as an APK. |
| **`mcontrol` command** | A menu in your SSH session on the Master for status, restart, credential/port reset, update and uninstall. |

```
                    +-----------------------------+
   You (browser) -->|  MASTER  (panel + database) |
                    +--------------+--------------+
                          SSH / Peer Agent (TLS)
              +-------------------+-------------------+
              v                                       v
      +---------------+      tunnel(s)        +---------------+
      |  Iran server  | <-------------------> | Foreign server|
      +---------------+                       +---------------+
```

## 2. Key concepts

**Server.** A machine you added to the panel by IP, SSH port and credentials. Each server has a **role**, *Iran* or *Foreign*. The role can be detected automatically from the server's country.

**Tunnel.** A connection between an Iran server and a Foreign server that carries traffic through a chosen **engine** (for example Backhaul or GOST) and **transport** (for example TLS or WebSocket).

**Engine.** The program that actually carries the traffic. MControl installs engines on demand.

**Smart Tunnel.** A mode that tests several engines and transports, deploys the best-scoring one and can switch automatically if it fails.

**Healer.** A background watcher that restarts a tunnel that is disconnected or frozen.

**Domain.** A DNS zone in Cloudflare or ArvanCloud whose A records can point at your servers, with optional automatic failover.

**Master Outbound.** A local proxy on the Master that lets an Iran-hosted Master reach the internet (GitHub, Telegram, foreign servers) when direct access is blocked.

**Storage Box.** A file area on the Master. You upload files or folders there and push them to any servers.

## 3. What you can do with it

The panel has these main sections (some are hidden by default and can be turned on by editing the tab bar):

| Section | What it does |
| :--- | :--- |
| **Overview** | Live CPU, RAM and disk of the Master, metrics history and alerts. |
| **Servers** | Add and manage Iran and Foreign servers, pair the Peer Agent, check connectivity, open a terminal. Replace a server's IP while keeping its tunnels and DNS in step. |
| **Tunnels** | Create, edit, restart and delete tunnels. Includes Smart Tunnel, the Healer, a two-phase Ping then Speed tester and live throughput. |
| **Terminal** | A multi-tab SSH terminal in the browser with split panes, snippets, a keychain and an SFTP file manager. |
| **Uptime** | Uptime monitors with heartbeat bars, alerts and a public status page. |
| **Outbound (Xray)** | An isolated Xray proxy on the Master, with a single active config or load balancing. |
| **Domains** | Manage Cloudflare and ArvanCloud DNS records and automatic DNS failover. |
| **Datacenter** *(hidden by default)* | Cloud provider APIs (Hetzner, DigitalOcean, Linode, OVH, YottaSrc) including OS rebuild. |
| **Telegram Bot** *(hidden by default)* | A control bot with menus, alerts and automatic backups. |
| **Settings / Update** | Panel settings, security, backup and restore, and updates on the stable or beta channel. |

Beyond the tabs, the platform also provides:

- **Instant server edit and replace.** Give a server a new IP and MControl re-pairs it, installs only the engines it needs, updates matching DNS records and rebuilds its tunnels. Remaining engines and prerequisites finish in the background.
- **Encrypted backup and restore**, full or selective, with optional Telegram delivery.
- **Storage Box** upload, download (folders as `.tar.gz`) and push to servers.
- **Command palette** opened with `Ctrl+K`.
- **English and Persian** interface languages.

## 4. Supported tunnel engines

| Engine | Transports | Typical use |
| :--- | :--- | :--- |
| **Backhaul MUX** | REALITYMUX, XHTTPSMUX, TLSMUX, TCPMUX, WSSMUX, OBFSMUX, WSMUX, XHTTPMUX | Resistant to deep packet inspection, multiplexed, good first choice. |
| **Rathole** | TCP, WebSocket, Noise, TLS | Very low CPU, reverse tunnel on clean routes. |
| **Backhaul Direct** | Failover, REALITY, XHTTPS, TLS, TCP, gRPC, OBFS, WSS, WS, XHTTP | Single-stream throughput and automatic multi-carrier failover. |
| **GOST v3** | TLS, WSS, mTLS, mWSS, gRPC, QUIC | Encrypted relay with virtual IPs, port split and load balancing. |
| **IP6GRE** | Native IPv6 kernel tunnel | Layer-3 IPv6 tunnel in the kernel. |
| **GRE** | IPv4 / 6to4 kernel tunnel | Layer-3 tunnel with virtual-IP load balancing. |
| **UDP protocols** | Paqet, KCPMUX, WireGuard, KCP, QUICMUX, QUIC, VXLAN, UDP | UDP and FEC-based transports. |

Every engine is installed with kernel network tuning (BBR with `fq`, larger TCP/UDP buffers) and live traffic accounting. See [Creating Tunnels](03-creating-tunnels.md) for choosing between them.

## 5. Security model

- **Encryption at rest.** SSH passwords, private keys, API tokens and saved terminal credentials are encrypted in the database with AES-256-GCM, using a key derived from a local secret file on the Master.
- **Panel protection.** Optional custom web path, HTTPS with your own, ACME or self-signed certificates, TOTP two-factor login and login rate limiting.
- **Server trust.** SSH host keys are pinned on first connection, and the Peer Agent uses a pinned certificate.
- **Minimal footprint.** The panel exists only on the Master. Managed servers get tunnel binaries and `systemd` units only.

> **Tip:** Back up your Master regularly. The backup includes the encrypted database and the panel certificate, and can be restored on a new Master.

## 6. Requirements

- **Master:** 1 vCPU, 512 MB RAM or more, Ubuntu 20.04+, Debian 11+, AlmaLinux or Rocky Linux 9+, `amd64` or `arm64`, and root access.
- **Managed servers:** a Linux server reachable over SSH from the Master with a user that can install software (normally `root`).
- **Browser:** any modern browser.

## 7. A typical first-day workflow

1. Install the Master (see the installation section of [Other Features](05-other-features.md)).
2. Open the panel and complete first-time setup.
3. **Add your servers**, one Iran and one Foreign: [Adding Servers](02-adding-servers.md).
4. **Create a tunnel** between them and test it: [Creating Tunnels](03-creating-tunnels.md).
5. **Connect your DNS provider** and point records at your servers: [Domains and DNS](04-domains-dns.md).
6. Turn on a **Healer**, an **uptime monitor** and **Telegram alerts**, and schedule a **backup**: [Other Features](05-other-features.md).
