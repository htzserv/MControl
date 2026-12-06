# MControl Complete Engineering Documentation (v1.0.5 Stable — 31 Chapters)

> Comprehensive technical manual for **MControl v1.0.5** (MDesign Control Plane, Multi-Engine Tunnel Orchestrator, DNS Manager, WebSocket Terminal, and Standalone PWA).

## Table of Contents

1. [Architecture, File Layout & Versioning Policy](#1-architecture-file-layout-versioning-policy)
2. [Production Installation, Hardening & CLI](#2-production-installation-hardening-cli)
3. [CLI Menu & Update Sources Reference](#3-cli-menu-update-sources-reference)
4. [Quick Start: From Install to First Stable Tunnel in 10 Steps](#4-quick-start-from-install-to-first-stable-tunnel-in-10-steps)
5. [Overview Dashboard, Telemetry & Master Toolbox](#5-overview-dashboard-telemetry-master-toolbox)
6. [Servers, Peer Agent v4.1, Live Replace & OS Reinstall Recovery](#6-servers-peer-agent-v41-live-replace-os-reinstall-recovery)
7. [Engines Bundle, Official Rathole, 4-Tier Delivery & Safe Uninstall](#7-engines-bundle-official-rathole-4-tier-delivery-safe-uninstall)
8. [Multi-Engine Tunnels, Live Editor, 2-Phase Test & Anti-Flap](#8-multi-engine-tunnels-live-editor-2-phase-test-anti-flap)
9. [Choosing the Right Engine & Protocol](#9-choosing-the-right-engine-protocol)
10. [Advanced Tunnel Options Reference (Backhaul, Kernel, LB, Rollback)](#10-advanced-tunnel-options-reference-backhaul-kernel-lb-rollback)
11. [Smart Tunnel, MSmart Benchmark, Multi-Hop, PMTU & MikroTik](#11-smart-tunnel-msmart-benchmark-multi-hop-pmtu-mikrotik)
12. [Cloudflare & ArvanCloud DNS, IP Replacement & Domain Expiry](#12-cloudflare-arvancloud-dns-ip-replacement-domain-expiry)
13. [Uptime Monitor, Auto-Heal & Public Status Page](#13-uptime-monitor-auto-heal-public-status-page)
14. [Master Outbound (Xray-core 26+) & Load Balancing](#14-master-outbound-xray-core-26-load-balancing)
15. [Master Storage Box, Split Broadcast Terminal & SFTP File Manager](#15-master-storage-box-split-broadcast-terminal-sftp-file-manager)
16. [Telegram Bot, Scheduler, Fleet Exec & Activity Center](#16-telegram-bot-scheduler-fleet-exec-activity-center)
17. [Automation, Profiles & Full Settings Map](#17-automation-profiles-full-settings-map)
18. [Firewall Guard (Safe Mode), Port Manager & Hardening Stack](#18-firewall-guard-safe-mode-port-manager-hardening-stack)
19. [Access Control: Roles, Sessions, Auto-HTTPS, Audit & Tenants](#19-access-control-roles-sessions-auto-https-audit-tenants)
20. [Licensing (MLicense), Limits & Pro Features](#20-licensing-mlicense-limits-pro-features)
21. [Cloud Datacenters, Pro Fleet Suite & Multi-Tenant SaaS](#21-cloud-datacenters-pro-fleet-suite-multi-tenant-saas)
22. [Backup & Restore, Unified MDesign UI, Android APK & Updates](#22-backup-restore-unified-mdesign-ui-android-apk-updates)
23. [MDesign UI Guide: Spatial Layout, Themes, Shortcuts & PWA](#23-mdesign-ui-guide-spatial-layout-themes-shortcuts-pwa)
24. [GitHub Pages Deployment & Custom Domain Setup](#24-github-pages-deployment-custom-domain-setup)
25. [Real-World Production Recipes & Blueprints](#25-real-world-production-recipes-blueprints)
26. [Operational Runbooks & Command Cheat-Sheet](#26-operational-runbooks-command-cheat-sheet)
27. [Engineering Troubleshooting Playbook](#27-engineering-troubleshooting-playbook)
28. [Frequently Asked Questions](#28-frequently-asked-questions)
29. [Glossary](#29-glossary)
30. [Production Checklist, API Overview & CI/CD Build Guide](#30-production-checklist-api-overview-cicd-build-guide)
31. [Complete API Inventory (217 routes)](#31-complete-api-inventory-217-routes)

---

## 1. Architecture, File Layout & Versioning Policy

*Complete engineering reference for MControl v1.0.5: zero-panel node architecture, systemd units, encrypted SQLite storage, disk paths, and deterministic 4-segment Stable/Beta versioning.*

> ****
>
> Zero-Panel Managed Nodes Architecture

  
**MControl** is a self-hosted Go control plane running solely on a central **Master Server**. Managed Iran and Foreign nodes never run a web panel or expose administrative HTTP dashboards; Master orchestrates them over hardened **SSH** or the encrypted, TLS-pinned **Peer Agent v4.1** (with transparent fallback to SSH).

### 1. Disk Layout & systemd Units

| Path / Unit | Role | Operational Notes |
| --- | --- | --- |
| `/opt/mcontrol/mcontrol` | Static Go Master binary (`CGO_ENABLED=0`) | Managed by `mcontrol.service`; embedded web UI & PWA assets |
| `/var/lib/mcontrol/` | SQLite DB (AES-256-GCM encrypted secrets), `tls.crt/key`, bundle cache, `storage-box/` | Protected with `umask 077` and strict `0600` permissions |
| `/etc/mcontrol/xray-outbound.json` | Auto-generated Xray-core 26+ Outbound config (`0600`) | Managed by isolated `mcontrol-outbound.service` on `127.0.0.1:10808` |
| `/usr/local/bin/mcontrol-agent` | Lightweight encrypted Peer Agent binary on managed nodes | Managed by `mcontrol-agent-
.service` (ports `84, 847, 7483, 24819, 2054`) | | `/etc/mcontrol/tunnels/` & `mcontrol-tun-*.service` | Per-tunnel configs & systemd units on Iran & Foreign nodes | Preserved during `Remove Cores Only` and `Fresh Install` | ### 2. 4-Segment Versioning Policy (`X.Y.Z.W`) MControl enforces deterministic 4-segment versioning across `internal/version/version.go` (`version.IsBeta()`), `.github/workflows/release.yml`, and `android-apk.yml`:

  
- **Official Stable Releases (`W == 0` or 3 segments):** Versions such as `1.0.5` or `1.0.5.0` satisfy `IsBeta() == false` and publish automatically to the official GitHub Release (`Latest`) and the primary ParsPack S3 mirror.
  
- **Rolling Beta Builds (`W > 0`):** Versions such as `1.0.4.19` or `1.0.5.1` satisfy `IsBeta() == true` and publish to the rolling `beta-latest` pre-release channel with `beta-meta.json` build counters.

### 3. Hardware, OS & Kernel Requirements

  
- **Operating System:** Ubuntu 22.04 LTS / 24.04 LTS or Debian 12+ (recommended for full `libssl.so.3` / `glibc` compatibility with official Rathole & Xray releases).
  
- **Master Server Minimums:** 1 vCPU, 512 MB RAM (1 GB recommended for concurrent fleet probes & Storage Box uploads), 2 GB free disk.
  
- **Kernel Capabilities (Managed Nodes):** Linux kernel 5.4+ with `ip_gre`, `ip6_gre`, `vxlan`, `wireguard`, `tcp_bbr`, and `iptables`/`ip6tables` support.

---

## 2. Production Installation, Hardening & CLI

*Interactive & automated Master installation for Iran or Foreign hosts, environment overrides, custom Web Path, native HTTPS/TLS, TOTP 2FA, and systemd CLI operations (v1.0.5).*

### Interactive Install Command Builder

### 1. One-Line Installation

Run as `root` on your dedicated Master server. The installer automatically detects architecture (`amd64`/`arm64`), configures `mcontrol.service`, installs the `mcontrol` CLI wrapper, and falls back to the Iran ParsPack mirror if GitHub is throttled:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh)
```

**Non-Interactive Automated Install (with custom port, secret Web Path, and Iran Mirror):**

```bash
MC_PORT=8338 MC_WEB_PATH=/panel-x9k2 MC_SOURCE=mirror \
  bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh)
```

### 2. Environment Variables & Post-Install Hardening

| Variable | Default | Description |
| --- | --- | --- |
| `MC_PORT` | Random high port / `8338` | HTTP/HTTPS listening port for the Master panel |
| `MC_WEB_PATH` | `/` | Secret URL prefix (e.g. `/admin-7f2a`); root returns `404` to scanners |
| `MC_SOURCE` | `auto` | `github`, `mirror` (ParsPack S3), or `beta` |
| `MC_BIND` | `0.0.0.0` | Bind interface address (use `127.0.0.1` behind a reverse proxy) |

  
- **First-Run Hardening:** Immediately configure a strong admin password, enable **TOTP 2FA** in *Settings ➔ Security*, set a non-guessable **Web Path**, and issue native HTTPS via Let's Encrypt ACME or upload your own `tls.crt`/`tls.key`.
  
- **Service Verification:** Run `systemctl status mcontrol` and `journalctl -u mcontrol -f` to verify startup health and listening ports.

---

## 3. CLI Menu & Update Sources Reference

*All options 0–14 of the mcontrol menu and the 4 update sources.*

### 1. Interactive `mcontrol` menu

| Option | Action |
| --- | --- |
| 1/2/3 | Restart / Start / Stop service |
| 4 | Last 40 log lines |
| 5 | Show current settings |
| 6 | Change port (1–65535) |
| 7 | Change Web Path (3–48 chars) |
| 8 | Disable 2FA |
| 9 | Remove HTTPS certs (back to HTTP) |
| 10 | Backup data dir to `/root/mcontrol-backup-TIMESTAMP.tar.gz` |
| 11 | Reset credentials |
| 12 | Reset panel settings |
| 13 | Update with SHA-256 verification |
| 14 | Uninstall |
| 0 | Exit |

### 2. Update sources (option 13)

| # | Source |
| --- | --- |
| 1 | Stable — Iran mirror |
| 2 | Stable — GitHub |
| 3 | Beta — Iran mirror |
| 4 | Beta — GitHub |

> ****
>
> Tip

`SHA-256 mismatch` aborts the update: try another source.

---

## 4. Quick Start: From Install to First Stable Tunnel in 10 Steps

*A hands-on, step-by-step path for newcomers; every step ends with a verification criterion.*

> ****
>
> Recommended path for newcomers

A linear, testable path: every step has a **verification criterion**. If it fails, stop and open the Troubleshooting chapter.

### 0. Before you start

- One **Master** host (Ubuntu 20.04/22.04/24.04 or Debian 11/12, 1 vCPU, 512MB RAM).
- One **Iran** and one **Foreign** node reachable over SSH.
- Decide whether the Master is in Iran (use the ParsPack mirror, enable Outbound if needed) or abroad.

### 1. Ten steps to the first stable tunnel
1**Install Master** with the one-liner for your location. *Verify:* `systemctl is-active mcontrol` returns `active`.2**Harden:** 14-char password, random Web Path, then HTTPS and 2FA. *Verify:* site root returns `404`.3**Add the Iran node:** Servers ➔ + Add server (role `Iran`) ➔ Test ➔ Save.4**Add the Foreign node** the same way; choose **Via Master Outbound** if direct SSH from an Iran Master is unreliable.5**Pair Peer Agent** on both. *Verify:* Agent online with live CPU/RAM.6**Install engines** via the `ⓘ` popover (Update / Fresh Install). *Verify:* Engines 5/5, Prerequisites 6/6.7**Pick a protocol** — run **MSmart** when unsure.8**Create the tunnel** after **Check Ports**. *Verify:* `CONNECTED` with live RTT.9**Verify real traffic:** CONNECTED alone is not proof. Confirm the destination service listens on the forward port; run **PMTU Measure & Apply** on GRE/IP6GRE/WireGuard.10**Monitor & back up:** add a Tunnel monitor, Telegram bot, scheduled backup, and keep one copy off the Master.
> ****
>
> Done

Then complete the 10-point Production Checklist. Apply firewall rules only in **Safe Mode**.

---

## 5. Overview Dashboard, Telemetry & Master Toolbox

*Real-time Master server telemetry, 2x2 Master Controls Toolbox, 5-minute SQLite metric snapshots (24h/7d), Master Storage Box card, and Fleet Radar.*

### 1. Master Control Strip & 2×2 Toolbox

The **Overview** tab opens with a four-tile fleet strip (**Total Servers**, **Iran Nodes**, **Foreign Nodes**, and **Online Count**), followed by the live **MLocal** Master card displaying real-time CPU, RAM, Load Average, live Network RX/TX sparklines, Disk utilization, IPv4/IPv6 badges, and the streamlined 2×2 **Master Controls Toolbox**:

| Control | Action | Operational Effect |
| --- | --- | --- |
| **Speedtest** | `POST /api/local/speedtest` | Runs an Ookla CLI / direct bandwidth & latency check directly from Master |
| **Tweak** | `POST /api/local/tweak` | Applies safe kernel BBR, FQ qdisc, conntrack, and file-descriptor limits on Master |
| **Clean RAM** | `POST /api/local/clean-cache` | Flushes Linux pagecache/dentries/inodes safely without interrupting services |
| **MSmart** | Opens MSmart Benchmark modal | Launches automated multi-protocol tunnel benchmarking between node pairs |
| **Restart Panel** | `POST /api/local/restart` | Gracefully restarts `mcontrol.service` with automatic UI reconnect |

Directly below the MLocal card sits the dedicated **Master Storage Box** card for uploading SSL certificates, configs, and scripts to Master and pushing them to `/root` on any selected servers in one click.

### 2. 5-Minute SQLite Snapshots & Fleet Radar

  
- **Historical Metrics (`24h` / `7d`):** Master persists compact CPU, RAM, ping, and network snapshots into SQLite every 5 minutes, enabling sparkline inspection on both Master and managed nodes without requiring Prometheus or Grafana.
  
- **Fleet Radar & Outage Signals:** Offline nodes, high-latency routes, and outdated core binaries surface immediately as live status badges in the navbar and clickable alerts in the bottom-left **Notification Center**.

---

## 6. Servers, Peer Agent v4.1, Live Replace & OS Reinstall Recovery

*Complete node lifecycle: SSH & Outbound onboarding, encrypted Peer Agent v4.1, fail-fast Live Server Replacement, and automatic 2-step OS Reinstall (HOST KEY CHANGED) recovery.*

### 1. Node Onboarding & SSH Routing

Managed servers are added with an IP/hostname, SSH port, username, and password or unencrypted PEM/OpenSSH private key (or via a reusable **Saved SSH Profile**). When Master is hosted inside Iran and cannot reach a Foreign VPS directly, enable **Use Master Outbound** on the server record to tunnel all SSH, SFTP, and Peer Agent traffic through Master's local Xray SOCKS5 proxy (`127.0.0.1:10808`).

  
- **Auto-Geo & Role Assignment:** Master resolves Country, Country Code, and Datacenter automatically and classifies nodes into `iran` or `foreign` groups for country-dock filtering and role-safe tunnel pairing.
  
- **Strict Host-Key Pinning (TOFU):** On first successful SSH connection, Master pins the remote server's SHA-256 SSH host key in SQLite to prevent MITM attacks and detect OS reinstalls.

### 2. Peer Agent v4.1 & Transparent SSH Fallback

Pairing a node installs the lightweight Go `mcontrol-agent` service listening on an Anti-DPI Veil-wrapped TLS port (auto-probing `84, 847, 7483, 24819, 2054`). Peer Agent provides sub-second telemetry, command execution, and tunnel management with zero SSH handshake overhead. If the agent becomes unreachable, Master automatically detects the failure and—when a pinned SSH host key exists—runs a fast SSH host-key verification so reinstalled nodes are identified immediately rather than silently stuck as generic `connection refused`.

### 3. Fail-Fast Live Server Replacement (`POST /api/servers/{id}/replace/live`)

When migrating a filtered or retired VPS IP from **Edit Server**, MControl runs an observable, minimizable live pipeline:

  
- **Step 1 — Update & Verify SSH (Fail-Fast):** Saves new endpoint details, clears stale TLS pins and binary caches, and probes SSH. If SSH fails (`connection refused`, timeout, bad credentials), Step 1 is marked **FAILED**, all downstream steps are immediately marked **SKIPPED**, and the job stops cleanly.
  
- **Step 2 — Forced Peer Agent Pairing:** Installs and pairs Peer Agent v4.1 on the new VPS.
  
- **Step 3 — Tunnel Cores & Prerequisites:** Installs and verifies all required engines (Backhaul, Rathole, Paqet, Xray, Realm, Kernel tweaks) plus `libssl3`/`libssl3t64`.
  
- **Step 4 — Automatic DNS Swap (Optional):** Updates matching Cloudflare and ArvanCloud `A`/`AAAA` records from the old IP to the new IP.
  
- **Step 5 — Linked Tunnel Rebuild or Deletion:** Redeploys every attached tunnel with the new server IP (or removes all linked tunnels cleanly on both sides when `delete_tunnels: true` is requested).

### 4. Automatic OS Reinstall (`HOST KEY CHANGED`) 2-Step Recovery

Whenever a server is reinstalled—whether in `ssh` mode or `peer` mode—Master detects the changed SSH host key and surfaces a distinct amber-orange **Server Reinstalled** button on both collapsed and expanded server cards, plus a clickable alert inside the bottom-left **Notification Center**:

  
- **Step 1 (Reconnect):** Displays the reinstall warning and collects the new SSH Username, Port, and Password (or lets you click **Delete Server & All Data**, which deletes linked tunnels on opposite servers before removing the node with `mode=uninstall_all`).
  
- **Step 2 (Tunnel Decision):** Lists every tunnel attached to that node and asks you to choose between: **Fix & Rebuild Tunnels on This Server:** Resets the pinned key, unpairs stale Peer state, installs Peer Agent & cores, and automatically rebuilds all linked tunnels (`force_reinstall: true, rebuild_tunnels: true`).
      
- **Delete All Linked Tunnels:** Reconnects and prepares the reinstalled server cleanly while deleting all old tunnels from both Master and the opposite peer servers (`force_reinstall: true, delete_tunnels: true`).

---

## 7. Engines Bundle, Official Rathole, 4-Tier Delivery & Safe Uninstall

*Smart ⓘ version popover, official pre-built glibc Rathole + libssl3 prerequisite automation, 4-tier fault-tolerant binary delivery, atomic installs, and safe Fresh Install / Remove Cores operations.*

### 1. Smart ⓘ Popover, Official Rathole & Prerequisites

Hovering or clicking the **ⓘ** icon on any server card opens a structured live inventory split into **Engines & Cores (5/5)** (Backhaul, Xray Core, Rathole, Paqet, Realm) and **Prerequisites (6/6)** (`curl`, `unzip`, `APT/DNF`, `jq`, `iperf3`, `socat` + `libssl3`):

  
- **Official Pre-Built Rathole (`glibc`):** Since v1.0.4.9+, `.github/workflows/bundle.yml` ships the official pre-built `rathole-x86_64-unknown-linux-gnu.zip` binary directly from upstream releases—matching native `glibc` allocator throughput under high concurrency with zero Rust/Cargo build breakage.
  
- **Automatic `libssl.so.3` Prerequisite Guard:** Both `mcontrol-apt-prereqs.sh` and `internal/api/setup.go` verify `ldconfig -p | grep libssl.so.3` and install `libssl3` (or `libssl3t64` on Ubuntu 24.04 / `openssl-libs` on DNF/YUM) in an isolated step so core APT package installs never abort on newer distros.
  
- **Iran-Resilient APT Flags:** All APT operations enforce `Acquire::ForceIPv4=true`, 8-second HTTP/HTTPS timeouts, and non-interactive confold defaults so Iran VPS nodes never hang on IPv6 mirrors.

### 2. 4-Tier Delivery Pipeline & Atomic Binary Swaps

Every binary is installed one-by-one through a 4-tier fallback chain (**Master Local Cache ➔ Iran ParsPack S3 Mirror ➔ GitHub Release Bundle ➔ Upstream OS Package Fallback**). Downloads write to a temporary file, validate ELF headers and executable exit codes (rejecting `126/127` or HTML error pages), and swap atomically via `mv -f` to avoid `ETXTBSY` crashes on active tunnels.

### 3. Fresh Install vs. Remove Cores Only vs. Uninstall All

| Operation | Binaries Removed / Refreshed | Active Tunnels | Use Case |
| --- | --- | --- | --- |
| **Fresh Install** | Force-refreshes Master Cache & reinstalls all cores + prereqs | Preserved & gracefully restarted | Upgrading all engines to latest bundle or repairing corrupt binaries |
| **Remove Cores Only** (`uninstall_cores`) | Removes only selected core binaries | All systemd units & iptables rules preserved | Freeing disk or selectively re-provisioning cores |
| **Uninstall All** (`mode=uninstall_all`) | Removes Peer Agent, all `mcontrol-tun-*` units, interfaces & rules | Deleted from node & DB | Decommissioning a server cleanly |

---

## 8. Multi-Engine Tunnels, Live Editor, 2-Phase Test & Anti-Flap

*Backhaul, Backhaul MUX, Rathole, Paqet, and Kernel tunnels; mixed IPv4/IPv6 routing; instant 2-phase Ping -> Speed protocol tester; and role-filtered server/IP-version swapping.*

### 1. Supported Engines & Rathole High-Throughput Tuning

| Engine | Transports / Modes | Best For |
| --- | --- | --- |
| **Backhaul & Backhaul MUX** | `tcp`, `tls`, `ws`, `wss`, `xhttp`, `kcp`, `quic`, `reality`, `obfs`, `grpc`, `udp`, `failover` + `*mux` variants | High-concurrency multi-port forwarding & Anti-DPI evasion |
| **Rathole (Official glibc)** | TCP/UDP reverse tunnel with Noise/TLS, `heartbeat_interval=30/40` (or `0/0` in `many_users` preset), BBR + 16MB socket buffers, `tcp_fastopen=3`, `tcp_mtu_probing=1` | Ultra-low-overhead, raw speed stability matching MRathole |
| **Paqet** | Raw packet-level stealth tunnel | Restricted networks blocking standard TCP/UDP handshakes |
| **Kernel (GRE / IP6GRE / VXLAN / WireGuard)** | Layer-3 / Layer-2 kernel interfaces (`mctun*`) with virtual IP pools & iptables load balancing | Lowest CPU overhead, direct routing, and MikroTik interop |

### 2. Mixed IPv4 / IPv6 Modes (`v4`, `v6`, `v64`, `v46`)

MControl supports full single-stack and cross-stack forwarding:

  
- `v4` / `v6`: Pure IPv4 or IPv6 carrier & port forwarding with live global-unicast IPv6 probing (filtering out temporary/privacy, ULA, and link-local addresses).
  
- `v64` (Iran IPv6 ⇄ Foreign IPv4): Control carrier binds IPv4 while Iran listens on dual-stack `[::]` (`bindv6only=0`) and forwards to Foreign IPv4.
  
- `v46` (Iran IPv4 ⇄ Foreign IPv6): Control carrier binds IPv4 while Foreign forwards transparently to `[::1]` IPv6 services.

### 3. Live Tunnel Editor: Role-Filtered Server Swap & IPv4/IPv6 Selectors

Inside the **Live Tunnel Editor** (`#tun-edit-modal`), enable the **Change Tunnel Servers / IP Version** toggle to migrate an existing tunnel without deleting it or losing forwarded ports and tokens:

  
- **Role-Filtered Dropdowns:** *Entry Server* lists **Iran servers only** and *Exit Server* lists **Foreign servers only**. Both current servers remain pre-selected by default (with a safe *Current / Deleted* fallback if a node was removed) so modifying one side never accidentally alters the other.
  
- **Per-Side IPv4 / IPv6 Selectors:** Underneath each server, choose IPv4 or IPv6 directly (showing that server's real addresses). Selections initialize from the tunnel's existing IP mode, stay preserved when swapping servers, and remain two-way synced with *IP Version / Mode*.
  
- **Safe Teardown & Commit-Confirmed Rollback:** Reserved management ports and active port conflicts (`409 Conflict`) are validated *before* writing SQLite. When servers change, the removed node's old unit is cleaned asynchronously in the background (never blocking if the old server is offline/reinstalled). If **Commit-Confirmed (60s Auto-Rollback)** expires unconfirmed, Master restores the previous tunnel and cleans up the newly assigned server automatically.

### 4. Instant 2-Phase Protocol Test (Ping ➔ Speed)

Clicking **Test** inside the Live Tunnel Editor (or running protocol-switch pre-test) deploys an isolated ephemeral tunnel on random high ports without disturbing live traffic and executes two independent JSON requests (zero proxy/browser buffering):

  
- **Phase 1 (`phase: "ping"`):** Deploys the isolated tunnel with an embedded detached dual-stack Foreign sink (`setsid`, closed FDs) in one parallel round-trip and immediately displays **Line 1 (Ping in ms)** in ~2–4 seconds. If Ping fails, teardown runs immediately and Speed is marked *Skipped*.
  
- **Phase 2 (`phase: "speed"`):** Runs only if Phase 1 succeeded, reusing the warm 16-second server-side session to push 1.8s of real TCP/UDP payload through the tunnel and display **Line 2 (In-Tunnel Speed in Mbps)**.

### 5. Port Guards & 25s Anti-Flap Hysteresis

`checkReservedManagementPorts` blocks tunnels from hijacking SSH, Panel, or Peer Agent ports. Live health monitoring polls every 25 seconds with a 2-strike anti-flap hysteresis threshold before flagging a tunnel `DISCONNECTED` or triggering Smart Failover.

---

## 9. Choosing the Right Engine & Protocol

*Decision matrix, quick decision flow and common pitfalls across Backhaul, Rathole, kernel tunnels and Multi-Hop.*

### 1. Scenario matrix

| Scenario | First choice | Alternative | Why |
| --- | --- | --- | --- |
| DPI / active filtering | Backhaul `WSS` or `TLS` (valid SNI) | Backhaul MUX (`WSSMUX`) | Looks like ordinary HTTPS/TLS |
| Very many concurrent connections | Backhaul MUX (`TCPMUX`/`WSMUX`) | — | Multiplexing cuts connection setup time |
| Low-RAM node | Rathole `TCP` | Realm / Paqet | About 5MB RAM, low latency |
| Max throughput, lowest jitter | Kernel `GRE` / `WireGuard` | `IPIP` / `VXLAN` | Linux L3; needs IP 47/4 or UDP open and MTU tuning |
| Plain TCP/UDP forward | Realm / Xray / Paqet | Backhaul `TCP` | Light config, minimal overhead |
| Direct route degraded | **Multi-Hop** via relay | — | Iran ➔ Relay ➔ Exit |
| Unsure | **MSmart** benchmark | Watchdog Auto-Switch | Data-driven: RTT, loss, stability |

### 2. Quick decision flow
1Heavy DPI? Yes ➔ WSS/TLS or MUX. No ➔ next.2IP 47/4 or UDP open and MTU tunable? Yes ➔ kernel tunnel. No ➔ next.3Constrained resources? Yes ➔ Rathole. No ➔ Backhaul `TCP`/`TLS`.4Always validate for 24h with a Tunnel monitor and MSmart; switch if quality drops.
> ****
>
> Rule of thumb

A 5-minute MSmart benchmark on the real server pair beats hours of guesswork.

---

## 10. Advanced Tunnel Options Reference (Backhaul, Kernel, LB, Rollback)

*Presets, forwarders, LB modes, TLS/REALITY/XHTTP/KCP/gRPC options, game mode, port hop and commit-confirmed.*

### 1. Backhaul presets

| Preset | Pool | MUX | Chan | HB / KA | Recv | Stream |
| --- | --- | --- | --- | --- | --- | --- |
| default | 8 | 8 | 2048 | 10s / 20s | 4MB | 2MB |
| `many_users` | 12 | 16 | 4096 | — | 8MB | 2MB |
| `gaming` | 4 | 4 | 1024 | 5s / 10s | — | 1MB |
| `streaming` | 10 | 8 | 4096 | — | 8MB | 4MB |
| `max_capacity` | 16 | 24 | 8192 | — | 16MB | 4MB |

“—” inherits the default row.

### 2. Forwarder, IP mode & load balance

| Option | Values |
| --- | --- |
| Forwarder | `iptables`, `realm`, `internal` |
| IP mode | `v4`, `v6`, `v64`, `v46` (`dual` maps to v4) |
| LB mode | `port_split`, `roundrobin`, `random`, `lowest_ping`, `lightest`, `least_traffic`; invalid ➔ `none` |

### 3. Advanced Backhaul options

| Group | Fields |
| --- | --- |
| TLS | `sni`, `utls_fingerprint`, `edge_ip`, `tls_fragment`, `fallback_addr` |
| XHTTP | `xhttp_path`, `xhttp_host`, `xhttp_mode` |
| gRPC | `grpc_service_name`, `grpc_authority` |
| REALITY | `reality_dest`, `reality_short_id`, `reality_secret`, `reality_server_names` |
| OBFS | `obfs_pad_max` |
| KCP | `kcp_mode`, `kcp_crypt`, `kcp_nofec` |
| Resilience | `failover_transports`, `failover_restore_sec`, `rate_limit_mbps` |
| Game mode | `game_mode`, `game_copies`, `game_ports` |
| Port hopping | `port_hop_range`, `port_hop_interval` |
| VIP | `vip_port_map`, tunnel `vip_targets` |

### 4. Kernel tunnel options

`kernel_encap`, `kernel_ipsec` (`aes-gcm-128`/`aes-gcm-256`/`chacha20`), `forward_mode` (`nat`/`transparent`), `mtu`. Subnets are auto-allocated without collisions.

### 5. Commit-confirmed 60s rollback

With `commit_confirmed`, a live edit returns a `confirm_token`; unless you call `POST /api/tunnels/{id}/confirm` within **60 seconds**, the previous config is restored automatically.

### 6. Port rotation & test tools

**Rotate Port** picks a random port in `20000–55000` free on both servers. **Link Test** defaults to port `5201`; **Ping8**/**Pair Ping**, **Protocol Test**, **Speedtest** and **Reset Traffic** are per-tunnel actions.

---

## 11. Smart Tunnel, MSmart Benchmark, Multi-Hop, PMTU & MikroTik

*Automated protocol benchmarking, multi-hop relay chaining, Path MTU discovery, free port scanning, MikroTik RouterOS export, and existing tunnel adoption.*

### 1. MSmart Benchmark & Smart Tunnel Failover

  
- **MSmart Benchmark:** Tests multiple tunnel engines and transports sequentially between a selected Iran and Foreign server pair, ranking candidates by connection success, RTT latency, and throughput so you can deploy or auto-switch to the fastest working protocol in one click.
  
- **Smart Tunnel Policy:** Attaches automated health checks and fallback transport switching to critical tunnels while preventing oscillation via hysteresis and configurable restore windows.
  
- **Multi-Hop Relay Chaining (`POST /api/tunnels/multihop`):** Chains *Iran ➔ Middle Relay ➔ Final Foreign Exit* tunnels automatically with coordinated ports and forwarding rules when direct routes suffer packet loss or throttling.

### 2. PMTU Discovery, Free Port Finder, MikroTik & Adopt

  
- **PMTU Probe (`POST /api/tunnels/{id}/pmtu`):** Measures the exact non-fragmented Path MTU across the tunnel path and recommends optimal MTU values to eliminate TCP stalls on GRE/VXLAN/WireGuard links.
  
- **Free Port Scanner:** Checks live `ss -tulnp` listeners on managed nodes to suggest collision-free tunnel control and forwarded ports.
  
- **MikroTik RouterOS Script Generator:** Generates ready-to-paste RouterOS commands for IPv4/IPv6 GRE and routing integration alongside Linux Hetzner/cloud peers.
  
- **Tunnel Adopt (*Tunnel Found*):** Background node inspection detects unmanaged MControl/Backhaul/Rathole services running on a server and displays a blue **Tunnel Found** pill so you can import them into the panel without downtime.

---

## 12. Cloudflare & ArvanCloud DNS, IP Replacement & Domain Expiry

*Multi-provider DNS management, instant A/AAAA record CRUD, automatic IP replacement during server migration, Smart DNS Failover, and live RDAP/WHOIS expiry tracking.*

### 1. Cloudflare & ArvanCloud API Integration

MControl natively integrates with both **Cloudflare** (scoped Zone:DNS:Edit API Token or Global API Key) and **ArvanCloud** (API Key). All credentials are encrypted at rest inside SQLite using AES-256-GCM. If Master is located inside Iran and Cloudflare APIs are unreachable directly, API traffic routes seamlessly through Master Outbound.

  
- **Unified 3-Row Filtering:** Switch instantly between **All**, **Cloudflare**, and **ArvanCloud** zones, with independent background auto-sync intervals and automatic server-to-record IP matching.
  
- **Server Card Domain Popover:** Clicking the **Domains** badge on any server card displays every DNS record currently pointing to that server's IPv4/IPv6.

### 2. Automatic DNS Replacement & Smart DNS Failover

  
- **Zero-Touch IP Swap:** During **Live Server Replace**, checking *Update Linked Domains* automatically rewrites every matching `A` and `AAAA` record across both Cloudflare and ArvanCloud to the new server's IPv4/IPv6 and re-syncs the cache.
  
- **Smart DNS Failover:** Automatically shifts DNS records to a healthy standby node when Uptime Monitors confirm sustained downtime on the primary server.

### 3. RDAP / WHOIS Domain Expiry Engine (`/api/cloudflare/expiry`)

Master queries authoritative RDAP endpoints (with WHOIS fallback) for all synced root domains, caches registration expiration dates, and flags expiring domains with amber/red countdown badges well before renewal deadlines.

---

## 13. Uptime Monitor, Auto-Heal & Public Status Page

*Multi-protocol endpoint checks (HTTP/HTTPS, TCP, ICMP, DNS), per-monitor pause toggles, multi-vantage probing, automated healing, Telegram alerts, and public status pages.*

### 1. Multi-Protocol & Multi-Vantage Monitoring

Create monitors targeting your own managed servers, synced domains, or external URLs using **HTTP/HTTPS** (status code + keyword verification), **TCP Port**, **ICMP Ping**, or **DNS Resolution** checks. Each monitor records live latency history, uptime percentages, and incident timelines in SQLite.

  
- **Own-Server & Domain Quick Pickers:** One-click selector bubbles inside the Add Monitor modal auto-fill IP, port, or domain targets directly from your inventory.
  
- **Uptime Theme Studio:** Choose among 6 visual heartbeat layouts (`Kuma`, `Latency`, `Periods`, `NOC`, `Beacon`, `Ledger`).

### 2. Pause Toggle, Auto-Heal & Public Status Page

  
- **Per-Monitor Pause:** Silence checks and alerts on a single target during planned maintenance without deleting its uptime history.
  
- **Auto-Heal Hooks:** Automatically restart a linked systemd service or tunnel when consecutive probe failures exceed the configured threshold.
  
- **Independent Uptime Notifications & Status Page:** Route downtime/recovery alerts to a dedicated Telegram chat/topic and optionally expose a clean read-only public status page for end users.

---

## 14. Master Outbound (Xray-core 26+) & Load Balancing

*Isolated 127.0.0.1:10808 SOCKS5 architecture, Xray-core 26+ Load-Balancing internals, automatic Trojan TLS enforcement, and live Active Outbound banner.*

### 1. Isolated `mcontrol-outbound.service` Internals

          
Writes `/etc/mcontrol/xray-outbound.json` (`0600`), validates via `xray run -test`, and listens strictly on `127.0.0.1:10808`. Public `trojan://` URIs without TLS are auto-upgraded to TLS to satisfy Xray-core 26+ validation.

          
### 2. Xray-core 26+ Load-Balancing Behavior

          
`leastPing` uses `observatory` (`probeURL` + `fallbackTag: proxy-0`), `leastLoad` uses `burstObservatory` (3-sample), and `roundRobin`/`random` deliberately omit `observatory` so balancing works immediately even when probe endpoints are blocked. UI toggle/strategy/node edits auto-persist and reload Xray.

        
          
### 3. Generated JSON Structure in `/etc/mcontrol/xray-outbound.json`

          
```json
{
  "routing": {
    "domainStrategy": "AsIs",
    "balancers": [{
      "tag": "mc-balancer",
      "selector": ["proxy-"],
      "strategy": { "type": "leastPing" },
      "fallbackTag": "proxy-0"
    }],
    "rules": [{
      "type": "field",
      "inboundTag": ["mc-local-socks"],
      "balancerTag": "mc-balancer"
    }]
  },
  "observatory": {
    "subjectSelector": ["proxy-"],
    "probeURL": "https://www.gstatic.com/generate_204",
    "probeInterval": "30s",
    "enableConcurrency": true
  }
}
```

---

## 15. Master Storage Box, Split Broadcast Terminal & SFTP File Manager

*Centralized file/SSL vault on Master with fleet push to /root, Termius-style multi-tab WebSocket PTY terminal, split-pane command broadcasting, SSH Keychain, and SFTP transfers.*

### 1. Master Storage Box (`/api/storage-box/*`)

The **Master Storage Box** stores reusable SSL certificates (`.crt`, `.key`, `.pem`), configuration templates, and shell scripts securely inside `/var/lib/mcontrol/storage-box/` on Master. From the Overview card or Storage Box modal you can upload, download, delete, or **Push to Servers**—copying selected files directly to `/root` (or a custom path) across multiple nodes in parallel over Peer Agent or SSH.

### 2. WebSocket PTY Terminal, Split Broadcast & SSH Keychain

  
- **Multi-Tab Full PTY Terminal:** Connects to Master (local shell), any managed server, or any ad-hoc host via the unified `+` quick-connect bar (`user@ip:port`) using short-lived authenticated WebSocket tickets (`/api/ws-ticket`).
  
- **Draggable Split Pane & Command Broadcast:** Open two terminals side-by-side (or Terminal + SFTP), drag the divider to resize, and toggle broadcast mode to type into multiple servers simultaneously.
  
- **Snippets & SSH Keychain:** Save reusable command snippets and encrypted SSH credential profiles for one-click access.

### 3. Visual SFTP File Manager & Server-to-Server Copy

Browse remote directories, edit text configs inline with syntax-clean monospace view, upload/download individual files, download entire directories as compressed `.tar.gz` archives, or stream files directly between two remote servers (**Server-to-Server Copy**).

---

## 16. Telegram Bot, Scheduler, Fleet Exec & Activity Center

*Interactive Telegram bot with automated DB backups, cron job scheduler, parallel fleet command execution, audit logging, and the bottom-left slide-up Activity & Notification Center.*

### 1. Telegram Bot & Independent Uptime Channel

Configure your Telegram Bot Token and Admin Chat ID in *Settings ➔ Telegram* (automatically routed through Master Outbound when Master is in Iran). MControl supports:

  
- **Scheduled & On-Demand Encrypted DB Backups:** Send SQLite backups directly to your private Telegram chat on a configurable schedule.
  
- **Real-Time Alert Routing:** Receive instant notifications for server outages, SSH host-key changes (reinstalls), resource spikes, and tunnel failures, with optional separation of Uptime Monitor alerts into a second channel/group.

### 2. Scheduler, Fleet Exec, Audit Log & Notification Center

  
- **Cron Scheduler:** Run recurring shell commands, tunnel restarts, or cache cleanups across targeted server groups.
  
- **Fleet Exec:** Execute a command across all Iran, Foreign, or tagged servers concurrently and inspect per-node stdout/stderr in one modal.
  
- **Activity & Notification Center:** Anchored permanently in the **bottom-left corner** (symmetric to bottom-right *Tab Settings*). Tracks every live background job (engine installs, server replacements, uploads) with progress bars and retains clickable alert history—including one-click jump to the *Server Reinstalled* recovery modal.

---

## 17. Automation, Profiles & Full Settings Map

*Scheduler, Ops Automation & DNS failover, SSH/Port profiles, Settings map and server operations tools.*

### 1. Scheduler

| Field | Notes |
| --- | --- |
| `task` | `clean_ram`, `reboot`, `restart_tunnels` or a custom command |
| `target_id` | Server id; `0` = Master |
| `interval_min` | Minutes; values below 5 become 60 |
| `enabled`/`last_run` | State |

Master tasks require SuperAdmin; part of `fleet_ops`.

### 2. Ops Automation

Telegram alerts for CPU/RAM thresholds and DNS Failover rules (primary/backup server, zone/record, `active_on_backup`) for Cloudflare and ArvanCloud; test via `/api/pro/failover/test`.

### 3. Profiles & defaults

SSH Profiles (encrypted Keychain), Port Profiles, and defaults (SSH user/port/password, normalized `saved_ports`).

### 4. Settings map

| Sub-tab | Purpose |
| --- | --- |
| General | Admin, 2FA, Viewer/Operator, Domain SSL, address, panel name |
| Profiles & Backup | Profiles, defaults, backup/Inspect/Restore |
| Cloud DNS | Cloudflare / ArvanCloud |
| Outbound | Xray Master Outbound |
| Telegram | Bot, backups, notices |
| Ops | Scheduler, thresholds, failover |
| Themes | Theme picker |
| Sections | Tab visibility/order, server groups |

### 5. Server operations

Port Kill, Lock Master (SSH + Agent port 22443 default), Host Key Reset, Iran Check, 3x-ui/Marzban Panel Sync, manual bundle Cache Upload/Delete, and Update via mirror/GitHub/ZIP upload.

---

## 18. Firewall Guard (Safe Mode), Port Manager & Hardening Stack

*Zero-lockout 60-second Commit-Confirmed Firewall Guard, automated management port protection, port inspection, and defense-in-depth hardening.*

### 1. Firewall Guard Safe Mode Rollback Architecture

MControl's **Firewall Guard** protects managed nodes against port scans and unauthorized access without risking permanent SSH lockout:

  
- **Live Scan (`POST /api/servers/{id}/guard/scan`):** Inspects active listening ports (SSH, Peer Agent, active tunnel control/forwarded ports, and panel ports) via `ss -tulnp`.
  
- **Staged Apply with 60s Dead-Man Timer:** Applies hardened `iptables`/`ip6tables` rules while scheduling an automatic rollback timer on the remote node.
  
- **Explicit Confirmation:** Only when Master verifies live post-apply connectivity and you click **Confirm** are the rules locked in permanently. If connectivity drops, the remote node automatically reverts firewall rules after 60 seconds.

### 2. Defense-in-Depth Security Stack

  
- **Encrypted Storage:** All SSH passwords, private keys, API tokens, and Peer codes are encrypted in SQLite using AES-256-GCM.
  
- **Anti-DPI Veil + TLS Pinning:** Peer Agent v4.1 wraps traffic in a per-session Veil stream cipher with pinned TLS certificates.
  
- **Master Lock & Secret Web Path:** Combine secret URL prefixes, TOTP 2FA, native TLS, strict CSP/nosniff/noindex security headers, and session invalidation on logout.

---

## 19. Access Control: Roles, Sessions, Auto-HTTPS, Audit & Tenants

*SuperAdmin, Viewer, Operator and Tenant roles; session TTL, 2FA, Let’s Encrypt, audit log.*

### 1. Roles & permissions

| Role | Can | Cannot |
| --- | --- | --- |
| **SuperAdmin** | Everything incl. settings, Exec, delete, Master host | — |
| **Viewer** | Read dashboards, servers, tunnels, monitors | Any non-GET request returns `403` |
| **Operator** | Probe, ping, restart, rotate tunnel port | No delete, exec, settings or Master scheduled tasks |
| **Tenant** | Isolated panel with its own DB | Server/tunnel/monitor caps and expiry; host-level controls hidden |

Enable the Viewer/Operator account under **Settings ➔ General**; credentials are AES-256 encrypted (`viewer_auth_enc`) and logins are audited as `viewer:`/`operator:`.

### 2. Session, 2FA & username

- Session token TTL: **12 hours**.
- 2FA generates a random Base32 TOTP secret.
- Renaming the admin issues a fresh token automatically.
- Lost password/2FA: CLI options 11 and 8.

### 3. HTTPS: automatic Let’s Encrypt or manual
1Point the panel domain at the Master and keep port 80 free.2**Settings ➔ General ➔ Domain SSL** ➔ enter domain + email ➔ Issue (defaults to `admin@domain`).3Missing `certbot` is installed via apt/dnf/yum; certs land in `/var/lib/mcontrol/tls.crt`/`tls.key`.4Manual: drop both files and restart. Remove with `DELETE /api/settings/tls` or CLI option 9.
### 4. Audit log

Every administrative request is recorded (user, method, path, note) and exposed at `/api/audit`.

### 5. Tenants

Create with username, password, `max_servers`, `max_tunnels`, `max_monitors` and expiry days; update/disable/delete later. Each tenant has its own SQLite DB and a `tenant:` token; SuperAdmin can Impersonate (the impersonator is recorded in the token).

> ****
>
> Recommendation

Give teammates Viewer/Operator and keep SuperAdmin behind Web Path + 2FA + HTTPS.

---

## 20. Licensing (MLicense), Limits & Pro Features

*Feature flags, free/trial policy, activation/sync, lock behavior and Owner Hub.*

> ****
>
> Summary

MControl ships an MLicense system that can cap servers/tunnels/monitors and gate Pro modules. Exact plan values come from the license server and may change.

### 1. Gated features

| Flag | Module |
| --- | --- |
| `msmart` | Smart Tunnel & benchmark |
| `backhaul_pro` | Advanced Backhaul options |
| `multihop` | Multi-Hop |
| `domains` | Cloudflare/ArvanCloud |
| `monitor` | Uptime monitoring |
| `peer_agent` | Peer Agent |
| `fleet_ops` | Fleet automation, scheduler, failover |

### 2. Free / trial policy

Fields: `trial_hours` (default 12), `max_servers`, `max_tunnels`, `max_monitors`, `grace_hours`, notice banner. Gated modules return `402`.

### 3. Activate & Sync
1Enter the token and press **Activate**.2**Sync** pulls status/renewal (also periodic).3Token removal is blocked while the panel is locked or tunnels are cut; enter a valid renewal token instead.
> ****
>
> Lock

After expiry and grace, the panel may lock or tunnels may be cut. Sync early and keep an off-Master backup.

### 4. Owner Hub

`web/owner-hub.html` is the license owner console; `/api/license/owner/rpc` works only on servers where it is enabled.

---

## 21. Cloud Datacenters, Pro Fleet Suite & Multi-Tenant SaaS

*Direct cloud VPS API control, fleet topology map, reachability matrix, script vault, bandwidth quotas, edge scanner, SSL sync, and isolated multi-tenant SaaS workspaces.*

### 1. Cloud Datacenters & Pro Fleet Engineering Suite

  
- **Datacenter API Tab (`/api/datacenters/*`):** Connect cloud provider APIs (e.g. Hetzner, DigitalOcean, Vultr, ArvanCloud) to list instances, check plans/regions, provision new VPS nodes, power-cycle/rebuild servers, and import them directly into MControl.
  
- **Pro Fleet Tools (`/api/pro/*`):** **Topology & Reachability Matrix:** Visualize live server-to-server tunnel links and test full-mesh reachability across Iran and Foreign nodes.
      
- **Script Vault & Tags/Quotas:** Store parameterized operational scripts, organize servers with custom tags, and enforce monthly tunnel traffic quotas.
      
- **Edge Scanner & Panel Sync:** Scan clean Cloudflare/CDN edge IPs and import forwarded ports directly from 3x-ui / Marzban panels into the Tunnel Editor.
    

  

### 2. Multi-Tenant SaaS Isolation & Owner Hub

MControl includes a built-in Multi-Tenant SaaS router (`internal/saas/`) allowing an Owner to provision isolated tenant panels—each with its own SQLite database, encrypted credentials, quotas, and license enforcement—managed centrally through the **Owner Hub** (`web/owner-hub.html`).

---

## 22. Backup & Restore, Unified MDesign UI, Android APK & Updates

*Encrypted full/selective backups with mandatory pre-restore inspection, unified MDesign Advanced & Simple PWA interfaces, native Android companion app, and multi-channel updates.*

### 1. Encrypted Backup & Mandatory Pre-Restore Inspection

Create full or selective backups (Servers, Tunnels, Monitors, DNS configs, Settings) via `POST /api/backup/db`. Before restoring any archive, MControl executes `POST /api/backup/inspect` to validate archive integrity, display exact record counts, and confirm encryption compatibility so you never overwrite a live Master database blindly.

### 2. Unified MDesign UI, Android Companion APK & Multi-Source Updates

  
- **Two Focused Interfaces:** **Advanced v2** (full desktop/mobile control plane with customizable themes and multi-column grids) and **Simple Mode** (streamlined mobile-first operational view)—both powered by the same MDesign design system and PWA Service Worker.
  
- **Native Android Companion App (`app/`):** Jetpack Compose APK built automatically via `android-apk.yml` with persistent foreground outage monitoring (`OutageMonitorService`), push notifications, server/tunnel controls, and embedded WebPanel view.
  
- **Multi-Channel Updater:** Update Master directly from the panel or `mcontrol` CLI using **GitHub Stable**, **Iran ParsPack Mirror**, **Rolling Beta (`beta-latest`)**, or offline ZIP upload—every package is verified against its `.sha256` checksum before atomic binary swap.

---

## 23. MDesign UI Guide: Spatial Layout, Themes, Shortcuts & PWA

*Complete guide to the v1.0.5 MDesign web application: spatial navigation layout, bottom-left Notification Center, Theme Studio, keyboard shortcuts, and full Standalone PWA support.*

### 1. Spatial Layout & Two Modes (Advanced v2 & Simple)

MControl v1.0.5 enforces a clean, collision-free spatial layout across desktop, tablet, and mobile viewports (both English LTR and Persian RTL):

  
- **Top Center Navigation (`#chrome`):** Version/update bubble, license status pill, primary navigation tabs, Backup pill, and Settings pill.
  
- **Top-Right Utility Bar (`#util-bar`):** Collapsible quick controls for **Themes**, **Appearance Mode (Auto/Dark/Light)**, **Language (EN/FA)**, **PWA Install** (when installable), and **Logout**—kept clean with search and bell icons moved out.
  
- **Bottom-Left Notification Center (`#btn-mc-act-center`):** Always-visible floating pill matching *Tab Settings* dimensions (`38px`) with live unread/running counter badge. Clicking slides the **Activity & Notifications** drawer smoothly upward above the pill, while live task cards stack cleanly above it with zero overlap.
  
- **Bottom-Right Tab Settings (`#tab-settings-fab`):** Physically locked to the bottom-right corner (even in Persian RTL) to open per-tab layout, column density, sorting, and visual preferences.
  
- **Strict z-Index Layering:** All 50+ modals and side drawers render strictly above floating bottom pills and toasts, and floating controls hide automatically on Login and Initial Setup screens.

### 2. Theme Studio & Per-Axis Customization

Customize structural axes independently—navigation placement (`dock`, `float-b`, `top-glass`, `bubble-bar`, `side`, `rail`), card surface (`glass`, `flat`, `outline`, `paper`, `hud`, `liquid`), typography, corner radius, density, and Light/Dark/AMOLED palettes with crisp Light Mode surface contrast.

### 3. Keyboard Shortcuts

  
- `Ctrl+K` / `⌘+K`: Opens the unified **Quick Search & Command Palette** (`#mc-cmd-bg`) to jump instantly to any tab, server, tunnel, or action.
  
- `Esc`: Closes active modals, popovers, context menus, and the Command Palette cleanly.

### 4. Custom Documentation Domain

Configure your own documentation URL in *Settings ➔ Panel* so the toolbar **Help** button opens your hosted GitHub Pages / custom domain guide directly.

### 5. Full Progressive Web App (PWA) & Mobile Experience

  
- **Zero-Loop Standalone Launch:** Installing MControl via Chrome/Edge/Android (`Install App`) or iOS Safari (*Share ➔ Add to Home Screen*) launches full-screen standalone mode without reload loops, honoring dynamic `theme-color`, `100dvh`, and `env(safe-area-inset-top/bottom)` notches/gesture bars.
  
- **Controlled Service Worker v2 (`web/sw.js`):** Registered in both Advanced (`index.html`) and Simple (`simple.html`) modes. Uses Network-First navigation with a branded Offline fallback page, Stale-While-Revalidate static assets, and controlled `SKIP_WAITING` updates (never interrupting active terminal or tunnel edits mid-session).
  
- **Smart Touch Pull-to-Refresh:** Pull down from the top of the page on mobile/PWA to refresh live telemetry, automatically ignoring touches inside modals, terminals, file lists, and drawers.

---

## 24. GitHub Pages Deployment & Custom Domain Setup

*Publish docs-site/ automatically with GitHub Actions and bind a custom HTTPS domain via ParsPack, Cloudflare, or ArvanCloud.*

### 1. Automatic GitHub Pages Deployment

The workflow `.github/workflows/docs-pages.yml` automatically publishes `docs-site/` on every push to `main`:

  
- Open your repository **Settings ➔ Pages** on GitHub.
  
- Under **Build and deployment ➔ Source**, select **GitHub Actions**.
  
- Push changes or manually trigger `Deploy Docs Site` in the **Actions** tab.

### 2. Custom Domain DNS & Persistent CNAME

  
- **Subdomain (Recommended, e.g. `docs.yourdomain.com`):** Create a `CNAME` record in Cloudflare, ArvanCloud, or ParsPack DNS pointing `docs` ➔ `.github.io` (set proxy/orange cloud to **DNS Only** initially so GitHub can issue the Let's Encrypt certificate).
  
- **Apex Domain:** Add GitHub Pages `A` records (`185.199.108.153` – `185.199.111.153`).
  
- **Persistent CNAME:** Save your custom domain inside `docs-site/CNAME` and enable **Enforce HTTPS** in GitHub Pages settings, then set the URL in MControl's Help link setting.

---

## 25. Real-World Production Recipes & Blueprints

*Battle-tested end-to-end deployment blueprints for Iran Master setups, zero-downtime filtered IP migration, MikroTik IPv6 GRE tunnels, and fleet SSL distribution.*

### Recipe 1: Iran Master + Foreign Nodes via Master Outbound

  
- Install MControl on your Iran Master VPS using `MC_SOURCE=mirror`.
  
- Open **Outbound**, add one or more VLESS/VMess/Trojan/WireGuard proxy links (or a subscription URL), enable **Load Balancing (`leastPing`)**, and start `mcontrol-outbound.service` (`127.0.0.1:10808`).
  
- Enable **Route Foreign Servers & APIs via Outbound** so Cloudflare API, GitHub updates, Telegram Bot, and Foreign SSH/Peer connections bypass local filtering cleanly.

### Recipe 2: Filtered IP Migration (Live Replace) & OS Reinstall

  
- **Replacing a Filtered VPS:** Open **Edit Server** on the affected node, enter the new VPS IP & SSH credentials, check **Update Linked Domains** and **Rebuild Linked Tunnels**, and click **Save**. Watch the live pipeline pair Peer Agent, install cores, swap Cloudflare/ArvanCloud DNS records, and redeploy every attached tunnel.
  
- **Recovering a Reinstalled VPS:** Click the amber-orange **Server Reinstalled** button on the server card, enter the new SSH credentials, click **Connect to Server ➔**, and pick **Fix & Rebuild Tunnels** (or **Delete All Linked Tunnels**).
  
- **Swapping One End of a Single Tunnel:** Open **Live Tunnel Editor**, check **Change Tunnel Servers / IP Version**, pick the replacement Iran or Foreign server (keeping the other end untouched), click **Test** to verify live Ping + Speed, then click **Save & Redeploy Both Sides**.

### Recipe 3: High-Speed IPv6 GRE Tunnel (MikroTik Iran ⇄ Hetzner Linux)

  
- Verify global IPv6 connectivity on both Hetzner Linux and your MikroTik RouterOS gateway.
  
- Use MControl's **GRE / IP6GRE** tunnel wizard with `6to6` mode and generate the matching RouterOS script.
  
- Run **PMTU Probe** from the tunnel card and clamp TCP MSS / MTU (typically `1420`–`1440`) to guarantee zero fragmentation under load.

### Recipe 4: Fleet-Wide SSL Distribution via Master Storage Box

  
- Upload your wildcard `fullchain.pem` and `privkey.pem` once into **Master Storage Box** on the Overview page.
  
- Click **Push to Servers**, select all target Iran/Foreign servers, and push them directly to `/root` in one parallel batch.

---

## 26. Operational Runbooks & Command Cheat-Sheet

*Ready procedures for IP change, rebuild recovery, panel migration, safe firewall and offline updates.*

> ****
>
> Before any runbook

Take a full backup (**Settings ➔ Profiles & Backup**) and keep a copy off the Master.

### 1. Change a node IP with minimal downtime
1**Edit Server** ➔ enter the new IP.2Enable **Reset pins**, **Update Domains**, **Rebuild Tunnels** and run Replace.3*Verify:* A/AAAA updated, tunnels CONNECTED, monitors green.
### 2. Recover a node after OS reinstall
1Open **Server Setup** and use **Rebuilt / Re-pair**.2Enter the new password and trust the new SSH key; Peer Agent re-pairs.3Run **Fresh Install**; tunnels are restored.
### 3. Move the whole panel to a new Master
1Take a full backup on the old Master.2Install the same channel on the new Master.3Run **Inspect** on the backup file first.4Restore; Outbound and Monitors reconcile automatically. Re-test SSL and Telegram.
### 4. Safe firewall change

Scan ➔ review allowlist ➔ Apply (Safe Mode) ➔ test a fresh SSH session ➔ Confirm. Unconfirmed rules roll back automatically.

### 5. Updating in restricted networks

Use the version badge: Iran mirror, GitHub, or **offline ZIP upload**; hard-reload afterwards.

### 6. Diagnostics cheat-sheet

```bash
systemctl status mcontrol --no-pager
journalctl -u mcontrol -n 80 --no-pager
ss -tulnp | grep mcontrol
journalctl -u mcontrol-outbound -n 40 --no-pager
systemctl status mcontrol-agent
systemctl list-units "mcontrol-tun-*"
```

---

## 27. Engineering Troubleshooting Playbook

*Rapid root-cause diagnosis and fixes for panel startup, SSH/Peer host-key mismatches, Rathole libssl.so.3, 2-phase tunnel tests, Outbound Xray 26+, and PWA caches.*

### 1. Panel Access, SSH & Peer Agent Diagnostics

  
- **404 on Root URL:** Verify your configured `MC_WEB_PATH` in `/etc/systemd/system/mcontrol.service` or `mcontrol` CLI menu.
  
- **Server Shows `OFFLINE` / `connection refused` After OS Reinstall:** Refresh the server; Master automatically probes the SSH host key on offline Peer nodes and surfaces the amber-orange **Server Reinstalled** button. Use its 2-step modal to reset the pinned key, unpair stale Peer state, and re-pair Peer Agent v4.1 cleanly.
  
- **Step 1 Fails During Live Replace:** Live Replace intentionally fails fast when SSH cannot connect—verify SSH port, username, password, and cloud firewall rules (or enable Outbound routing for Foreign nodes).

### 2. Official Rathole `libssl.so.3`, Tunnels, Outbound & PWA

  
- **Rathole Missing `libssl.so.3`:** Official pre-built Rathole requires OpenSSL 3 (standard on Ubuntu 22.04+ / Debian 12+). Click **Update APT Prerequisites** or **Fresh Install** on the server card—MControl automatically installs `libssl3` (Ubuntu 22.04) or `libssl3t64` (Ubuntu 24.04) in an isolated step.
  
- **Rathole Low Throughput Under Heavy Load:** Redeploy the tunnel on v1.0.5+ so the updated TOML config (no aggressive 15s keepalive, `heartbeat=30/40` or `0/0` under `many_users`) and BBR + 16MB TCP buffers apply.
  
- **`409 Conflict` on Tunnel Save:** Either a forwarded/control port is already used by another active tunnel on the same Iran server, or it collides with a reserved management port (SSH/Peer/Panel). Use the **Free Port Finder** to pick a clean port.
  
- **Tunnel `CONNECTED` But Zero Traffic:** Run the **2-Phase Test** in Live Tunnel Editor to verify real end-to-end Ping + Mbps throughput, confirm target services (e.g. 3x-ui/Marzban) are listening on the forwarded ports on the Foreign node, and run **PMTU Probe** on GRE/VXLAN/WireGuard links.
  
- **UI Changes Not Visible After Panel Update:** Click **↻ Reload** on the top Service Worker update pill (`mcontrol-pwa-v239`) or hard-refresh (`Ctrl+Shift+R`).

### 3. Diagnostic One-Liners Toolkit

```bash
# Master panel service & recent logs
systemctl status mcontrol --no-pager -l
journalctl -u mcontrol -n 60 --no-pager

# Managed node: Peer Agent & active tunnel units
systemctl list-units 'mcontrol-*' --no-pager
ss -tlnp | grep -E ':(84|847|7483|24819|2054)'

# Verify OpenSSL 3 & Rathole binary health
ldconfig -p | grep libssl.so.3
/usr/local/bin/rathole --version

# Inspect kernel BBR & IPv6 dual-stack sysctls
sysctl net.ipv4.tcp_congestion_control net.core.default_qdisc net.ipv6.bindv6only
```

---

## 28. Frequently Asked Questions

*Short, precise answers to ten common questions.*

### Do I need to install the panel on managed nodes?

No. Only the Master runs the panel; nodes run engine binaries and optionally `mcontrol-agent`.

### What if the Peer Agent goes offline?

The panel transparently falls back to SSH; only latency increases.

### Stable vs Beta?

A zero 4th segment (e.g. `1.0.5` / `1.0.5.0`) is Stable; a non-zero one (e.g. `1.0.5.1`) ships on `beta-latest`.

### Tunnel is CONNECTED but no traffic passes?

Check the destination listener, both datacenter firewalls and (for kernel tunnels) PMTU.

### Why do I get 409 Conflict?

The port is taken in the database or live sockets; use Free Port Finder.

### Are secrets stored securely?

Passwords, SSH keys and tokens are AES-256 encrypted in SQLite under `umask 077`.

### Master in Iran cannot reach GitHub/Cloudflare/Telegram?

Enable an Outbound config, tick the needed modules and verify with Test.

### UI unchanged after an update

PWA cache; hard-reload or unregister the Service Worker.

### How do I avoid SSH lockout?

Apply in Safe Mode, test a fresh session, then Confirm.

### Can I import existing tunnels?

Yes, Adopt discovers `mcontrol-tun-*.service` units for one-click import.

---

## 29. Glossary

*Concise definitions of terms used across the docs.*

### Key terms

| Term | Meaning |
| --- | --- |
| **Master** | Central server that runs the panel |
| **Peer Agent** | Lightweight encrypted command agent |
| **Master Outbound** | Isolated Xray proxy on `127.0.0.1:10808` |
| **Web Path** | Secret panel path; everything else returns 404 |
| **Engine / Core** | Tunnel engine binary |
| **Transport** | Carrier protocol |
| **MSmart** | Protocol benchmark and auto-switch module |
| **PMTU** | Path MTU without fragmentation |
| **Multi-Hop** | Iran ➔ Relay ➔ Exit chain |
| **Safe Mode** | Firewall apply with automatic rollback until Confirm |
| **Fresh Install** | Re-fetch cache and reinstall engines, keeping tunnels |
| **Storage Box** | Master file store for SSL/scripts (50MB max) |
| **Canary Rollout** | Staged agent update on a subset of nodes |
| **Beta / Stable** | Release channels by 4th version segment |

---

## 30. Production Checklist, API Overview & CI/CD Build Guide

*Interactive 10-point production launch checklist, GitHub Actions CI/CD release pipelines, and building MControl v1.0.5 + Android APK from source.*

### 1. Interactive 10-Point Production Checklist

            
- [ ] Strong password, secret Web Path & TOTP 2FA enabled on Master
            
- [ ] Native HTTPS (`tls.crt`/`tls.key`) verified
            
- [ ] All nodes paired with Peer Agent v4.1 and reporting live telemetry
            
- [ ] Engines (5/5) & Prerequisites (6/6) green in `ⓘ` popover
            
- [ ] Tunnels verified with Check Ports, live RTT, real traffic & PMTU
            
- [ ] Master Outbound verified via Test (GitHub + Telegram)
            
- [ ] Cloudflare / ArvanCloud synced & domain expiry dates reviewed
            
- [ ] Critical SSL files stored in Master Storage Box & `/root` push verified
            
- [ ] Uptime Monitors, Telegram alerts & off-server backups tested
            
- [ ] Firewall Guard applied in Safe Mode, tested & Confirmed
          

### 2. CI/CD Workflows & Building from Source

| Workflow | Trigger | Outputs |
| --- | --- | --- |
| `release.yml` | Push to `main` / manual dispatch | Static Linux `amd64` + `arm64` binaries, `MControl-latest.zip`, SHA-256 checksums, Stable Release (`W == 0`) or Rolling Beta (`W > 0`), and ParsPack S3 sync |
| `bundle.yml` | Schedule / manual (`force: true`) | Official pre-built Rathole (`glibc`), Backhaul, Xray Core, Paqet, Realm, `jq`, `iperf3`, `mcontrol-apt-prereqs.sh` (with `libssl3`/`libssl3t64`) + ParsPack mirror sync |
| `android-apk.yml` | Push / release / manual | Signed release APK for the MControl Android Companion app |
| `docs-pages.yml` | Push to `docs-site/` | Deploys the interactive bilingual documentation site to GitHub Pages |
| `parspack-resync.yml` | Manual dispatch | Force-resyncs release & bundle artifacts to the Iran ParsPack S3 mirror |

```bash
# Build Master & Peer Agent static Linux binaries
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o mcontrol .
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o mcontrol-agent ./cmd/mcontrol-agent

# Run Go static analysis & tests
go vet ./...
go test ./...

# Build Android Companion APK
./gradlew assembleRelease
```

---

## 31. Complete API Inventory (217 routes)

*Auto-extracted list of all 217 HTTP and WebSocket endpoints registered in internal/api/api.go for MControl v1.0.5.*

> ****
>
> Auto-Extracted Route Inventory (v1.0.5)

Every HTTP and WebSocket route registered in `internal/api/api.go` (217 routes across 32 API groups). All routes except `/api/setup/*`, `/api/login`, public status endpoints, and tokenized WebSocket/dist URLs require an authenticated session cookie or `Authorization: Bearer ` header.

### /api/agents (1)

- `POST /api/agents/canary-rollout`

### /api/audit (1)

- `GET /api/audit`

### /api/backup (3)

- `GET /api/backup/db`

- `POST /api/backup/inspect`

- `POST /api/backup/restore`

### /api/cache (3)

- `POST /api/cache/delete`

- `GET /api/cache/list`

- `POST /api/cache/upload`

### /api/cloudflare (9)

- `POST /api/cloudflare/bulk-delete`

- `POST /api/cloudflare/bulk-proxy`

- `GET /api/cloudflare/expiry`

- `DELETE /api/cloudflare/record`

- `POST /api/cloudflare/record`

- `PUT /api/cloudflare/record`

- `POST /api/cloudflare/save`

- `GET /api/cloudflare/status`

- `POST /api/cloudflare/sync`

### /api/custom (1)

- `GET /api/custom/ws-term`

### /api/datacenters (7)

- `POST /api/datacenters/action`

- `POST /api/datacenters/config`

- `POST /api/datacenters/create`

- `POST /api/datacenters/import`

- `GET /api/datacenters/options`

- `GET /api/datacenters/servers`

- `GET /api/datacenters/status`

### /api/files (1)

- `POST /api/files/copy-between`

### /api/fleet (1)

- `POST /api/fleet/exec`

### /api/license (5)

- `POST /api/license/activate`

- `POST /api/license/clear`

- `POST /api/license/owner/rpc`

- `GET /api/license/status`

- `POST /api/license/sync`

### /api/local (12)

- `POST /api/local/clean-cache`

- `POST /api/local/exec`

- `POST /api/local/files`

- `GET /api/local/files/download`

- `POST /api/local/files/upload`

- `GET /api/local/logs`

- `POST /api/local/restart`

- `POST /api/local/speedtest`

- `GET /api/local/stats`

- `POST /api/local/tweak`

- `GET /api/local/tweak/status`

- `GET /api/local/ws-term`

### /api/login (1)

- `POST /api/login`

### /api/logout (1)

- `POST /api/logout`

### /api/monitors (10)

- `GET /api/monitors`

- `POST /api/monitors`

- `GET /api/monitors/config`

- `POST /api/monitors/config`

- `POST /api/monitors/import`

- `GET /api/monitors/incidents`

- `POST /api/monitors/test-notify`

- `DELETE /api/monitors/{id}`

- `PUT /api/monitors/{id}`

- `POST /api/monitors/{id}/check`

### /api/ops (2)

- `GET /api/ops/automation`

- `POST /api/ops/automation`

### /api/outbound (8)

- `POST /api/outbound/install`

- `GET /api/outbound/logs`

- `POST /api/outbound/realdelay`

- `POST /api/outbound/save`

- `GET /api/outbound/status`

- `POST /api/outbound/stop`

- `POST /api/outbound/sub/fetch`

- `POST /api/outbound/test`

### /api/password (1)

- `POST /api/password`

### /api/pro (14)

- `POST /api/pro/edge-scan`

- `POST /api/pro/failover/test`

- `POST /api/pro/matrix`

- `GET /api/pro/metrics`

- `POST /api/pro/panel-sync`

- `GET /api/pro/quotas`

- `POST /api/pro/quotas`

- `DELETE /api/pro/scripts`

- `GET /api/pro/scripts`

- `POST /api/pro/scripts`

- `POST /api/pro/ssl-sync`

- `GET /api/pro/tags`

- `POST /api/pro/tags`

- `GET /api/pro/topology`

### /api/profiles (8)

- `GET /api/profiles/ports`

- `POST /api/profiles/ports`

- `DELETE /api/profiles/ports/{id}`

- `PUT /api/profiles/ports/{id}`

- `GET /api/profiles/ssh`

- `POST /api/profiles/ssh`

- `DELETE /api/profiles/ssh/{id}`

- `PUT /api/profiles/ssh/{id}`

### /api/scheduler (3)

- `DELETE /api/scheduler`

- `GET /api/scheduler`

- `POST /api/scheduler`

### /api/servers (52)

- `GET /api/servers`

- `POST /api/servers`

- `GET /api/servers/binaries-status`

- `POST /api/servers/ping-all`

- `POST /api/servers/probe-all`

- `GET /api/servers/resolve-ipv6`

- `POST /api/servers/test`

- `DELETE /api/servers/{id}`

- `PUT /api/servers/{id}`

- `POST /api/servers/{id}/agent/rotate-key`

- `POST /api/servers/{id}/agent/update`

- `POST /api/servers/{id}/exec`

- `POST /api/servers/{id}/files`

- `GET /api/servers/{id}/files/download`

- `POST /api/servers/{id}/files/upload`

- `POST /api/servers/{id}/firewall`

- `POST /api/servers/{id}/firewall/confirm`

- `POST /api/servers/{id}/fw/lock-master`

- `POST /api/servers/{id}/geo`

- `POST /api/servers/{id}/guard/apply`

- `POST /api/servers/{id}/guard/confirm`

- `POST /api/servers/{id}/guard/disable`

- `POST /api/servers/{id}/guard/scan`

- `POST /api/servers/{id}/hostkey/reset`

- `POST /api/servers/{id}/iran-check`

- `POST /api/servers/{id}/mcontrol/adopt`

- `POST /api/servers/{id}/mcontrol/delete`

- `GET /api/servers/{id}/mcontrol/scan`

- `POST /api/servers/{id}/outbound`

- `POST /api/servers/{id}/pair`

- `POST /api/servers/{id}/ping`

- `GET /api/servers/{id}/ports`

- `POST /api/servers/{id}/ports/kill`

- `POST /api/servers/{id}/probe`

- `POST /api/servers/{id}/rebuild-recover`

- `POST /api/servers/{id}/replace`

- `GET /api/servers/{id}/replace/live`

- `POST /api/servers/{id}/replace/live`

- `POST /api/servers/{id}/service`

- `GET /api/servers/{id}/services`

- `POST /api/servers/{id}/services`

- `GET /api/servers/{id}/setup/live`

- `POST /api/servers/{id}/setup/live`

- `POST /api/servers/{id}/setup/run`

- `GET /api/servers/{id}/setup/status`

- `POST /api/servers/{id}/speedtest`

- `GET /api/servers/{id}/term-auth`

- `POST /api/servers/{id}/term-auth`

- `POST /api/servers/{id}/tweak`

- `GET /api/servers/{id}/tweak/status`

- `POST /api/servers/{id}/unpair`

- `GET /api/servers/{id}/ws-term`

### /api/settings (10)

- `GET /api/settings`

- `POST /api/settings`

- `POST /api/settings/address`

- `POST /api/settings/defaults`

- `POST /api/settings/panel-name`

- `POST /api/settings/security`

- `DELETE /api/settings/tls`

- `GET /api/settings/tls`

- `POST /api/settings/tls`

- `POST /api/settings/tls/acme`

### /api/setup (4)

- `GET /api/setup/bundle-manifest`

- `POST /api/setup/complete`

- `GET /api/setup/status`

- `POST /api/setup/sync-master`

### /api/storage-box (5)

- `GET /api/storage-box/download`

- `DELETE /api/storage-box/file`

- `GET /api/storage-box/list`

- `POST /api/storage-box/push`

- `POST /api/storage-box/upload`

### /api/telegram (4)

- `POST /api/telegram/backup`

- `POST /api/telegram/save`

- `GET /api/telegram/status`

- `POST /api/telegram/test`

### /api/tunnels (31)

- `GET /api/tunnels`

- `POST /api/tunnels`

- `POST /api/tunnels/benchmark`

- `POST /api/tunnels/benchmark/clear`

- `GET /api/tunnels/benchmark/history`

- `GET /api/tunnels/benchmark/status`

- `POST /api/tunnels/benchmark/stop`

- `POST /api/tunnels/check-ports`

- `GET /api/tunnels/free-port`

- `POST /api/tunnels/linktest`

- `GET /api/tunnels/live-pings`

- `POST /api/tunnels/msmart-test`

- `POST /api/tunnels/multihop`

- `POST /api/tunnels/pair-ping`

- `POST /api/tunnels/ping8`

- `GET /api/tunnels/smart/autofailover`

- `POST /api/tunnels/smart/autofailover`

- `POST /api/tunnels/smart/start`

- `GET /api/tunnels/smart/status`

- `POST /api/tunnels/smart/stop`

- `DELETE /api/tunnels/{id}`

- `PUT /api/tunnels/{id}`

- `POST /api/tunnels/{id}/action`

- `POST /api/tunnels/{id}/confirm`

- `GET /api/tunnels/{id}/metrics`

- `GET /api/tunnels/{id}/mikrotik`

- `POST /api/tunnels/{id}/pmtu`

- `POST /api/tunnels/{id}/rotate-port`

- `POST /api/tunnels/{id}/speedtest`

- `POST /api/tunnels/{id}/test-protocol`

- `POST /api/tunnels/{id}/traffic/reset`

### /api/ui (10)

- `GET /api/ui/mode`

- `POST /api/ui/mode`

- `GET /api/ui/nav-tabs`

- `POST /api/ui/nav-tabs`

- `GET /api/ui/server-groups`

- `POST /api/ui/server-groups`

- `GET /api/ui/tab-prefs`

- `POST /api/ui/tab-prefs`

- `GET /api/ui/theme`

- `POST /api/ui/theme`

### /api/update (4)

- `GET /api/update/check`

- `POST /api/update/remote`

- `GET /api/update/status`

- `POST /api/update/upload`

### /api/users (2)

- `GET /api/users/viewer`

- `POST /api/users/viewer`

### /api/ws-custom-ticket (1)

- `POST /api/ws-custom-ticket`

### /api/ws-term (1)

- `POST /api/ws-term/close`

### /api/ws-ticket (1)

- `POST /api/ws-ticket`

---
