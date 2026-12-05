# MControl Comprehensive Engineering Documentation (v1.0.4.1 Beta)

> Interactive bilingual documentation with `Ctrl+K` search and collapsible navigation is available in `docs-site/index.html` and GitHub Pages.


---

## 1. Architecture, File Layout & Versioning Policy

*Complete engineering reference for MControl v1.0.4.1: central control plane architecture, systemd units, SQLite storage layout, disk paths, and 4-segment Stable/Beta versioning.*

> > **Zero-Panel Managed Nodes Architecture**
> >
> **MControl** is a self-hosted Go control plane running solely on a central **Master Server**. Managed nodes never run a web panel; Master controls them over **SSH** or the encrypted **Peer Agent v4.1**.

### 1. Disk Layout & systemd Units

| Path / Unit | Role | Operational Notes |
| --- | --- | --- |
| `/opt/mcontrol/mcontrol` | Static Go Master binary (`CGO_ENABLED=0`) | Managed by `mcontrol.service` |
| `/var/lib/mcontrol/` | SQLite DB (AES-256 encrypted secrets), `tls.crt/key`, bundle cache, `storage-box/` | Protected with `umask 077` |
| `/etc/mcontrol/xray-outbound.json` | Auto-generated Xray-core 26+ Outbound config (`0600`) | Managed by `mcontrol-outbound.service` |
| `mcontrol-tun-*.service` | Per-tunnel systemd units on Iran & Foreign nodes | Preserved during `Remove Cores Only` |

### 2. 4-Segment Versioning Policy (`X.Y.Z.W`)

MControl enforces deterministic 4-segment versioning in `version.IsBeta()`, `release.yml`, and `android-apk.yml`: any build where the 4th segment `W > 0` (e.g. `1.0.4.1`, `1.0.4.2`) automatically publishes to the rolling **Beta (`beta-latest`)** channel; incrementing segments 1–3 with `W = 0` (e.g. `1.0.5`) publishes an official **Stable** release.


---

## 2. Production Installation, Hardening & CLI

*Interactive & automated Master setup for Iran or Foreign hosts, environment overrides, Web Path, HTTPS/TLS, TOTP 2FA, and CLI operations.*

### 1. One-Line Install

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh)
```

```bash
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh) --mirror
```

### 2. CLI Flags & Post-Install Hardening

Supports `--mirror`, `--direct`, `--stable`, `--beta`, `--full`, `--full-beta`, `--bundle`, `--wipe`, custom `[port]`, and `MCONTROL_MIRROR_BASE`. Configure a secret **Web Path**, native HTTPS (`/var/lib/mcontrol/tls.crt` + `tls.key`), and **TOTP 2FA** immediately after first login.

> > **Verification**
> >
> Confirm `systemctl is-active mcontrol` returns `active` and `ss -tulnp | grep mcontrol` shows your listening port.


---

## 3. Overview Dashboard, Telemetry & Master Toolbox

*Live Master telemetry, 24h/7d SQLite metric snapshots, Incident Timeline, and exact behavior of every Master Controls utility.*

### 1. Master Control Strip & Toolbox

Provides panel renaming, **Android APK** shortcut, **Storage Box** access, click-to-copy IPv4/IPv6 badges, and Master disk telemetry. Inside **Master Controls**, run Speedtest, BBR/sysctl Tweak, safe `drop_caches` Clean RAM, MSmart, Storage Box, or Restart Panel.

### 2. 5-Minute SQLite Snapshots & Fleet Radar

`StartProMetricsDaemon` records 5-minute CPU, RAM, and Ping snapshots for 24h/7d charts alongside a real-time Incident Timeline and fleet-wide action buttons.


---

## 4. Servers, Peer Agent v4.1 & Live Replacement

*Detailed node onboarding (Direct/Outbound), Peer Agent v4.1 architecture with SSH fallback, Live Server Replace, OS rebuild recovery, and fleet organization.*

### 1. Node Onboarding & SSH Routing

Add nodes with password, SSH key, or encrypted Keychain profile. Set route to **Direct** or **Via Master Outbound (Xray)** whenever an Iran Master must manage Foreign nodes through `127.0.0.1:10808`.

### 2. Peer Agent v4.1 & Transparent SSH Fallback

Pairing deploys `mcontrol-agent.service` for encrypted, low-latency command execution. On any PeerExec timeout, MControl seamlessly falls back to SSH. The Peer Agent port is automatically guarded against tunnel port conflicts.

### 3. Live Replace & OS Rebuild Recovery

            - **Live Server Replace:** Changing an IP in Edit Server resets stale pins, updates linked Cloudflare/ArvanCloud `A`/`AAAA` records, and rebuilds attached tunnels.

            - **Rebuild Recovery:** Opening Server Setup on a reinstalled OS auto-surfaces **Rebuilt / Re-pair** to trust the new SSH host key, re-pair Peer Agent, and restore tunnels.


---

## 5. Static Bundle, 4-Tier Delivery & Safe Uninstall

*Deep dive into the ⓘ popover, pure-static musl Rathole/curl/unzip, ForceIPv4 APT hardening, atomic .mcnew binary swaps, and Remove Cores Only.*

### 1. Smart ⓘ Popover & Static Musl Binaries

Splits node software into **Engines & Cores (5/5)** (open by default) and **Prerequisites (6/6)** (auto-collapsed when 6/6 healthy, auto-expanded when action is required). `Rathole` (Rust 1.77.2 static musl), `curl`, and `unzip` ship with zero GLIBC/OpenSSL dependencies, and `APT` runs with `Acquire::ForceIPv4=true` and 8s HTTP timeouts so Iran servers never stall.

### 2. 4-Tier Delivery & Atomic Swaps

Cascades automatically through Regional Primary → Alternate Remote → Master HTTP Cache → Direct SSH/Peer push. Binaries are staged to `.mcnew` and swapped via `mv -f` to eliminate `ETXTBSY`, then validated for ELF headers and exit codes.

### 3. Fresh Install vs Remove Cores Only vs Uninstall All

**Remove Cores Only** (`uninstall_cores`) deletes only checked core binaries while preserving every tunnel service and firewall rule. **Fresh Install** force-refreshes Master Cache, reinstalls all binaries, and restarts active tunnels.


---

## 6. Multi-Engine Tunnels, Mixed IP & Anti-Flap

*Complete Engine/Transport matrix, mixed IPv4/IPv6 IPV6_V6ONLY internals, 409 port conflict & management port guards, isolated protocol testing, and 25s anti-flap probing.*

### 1. Mixed IPv4/IPv6 (`v64` / `v46`) Internals

Control carriers bind over IPv4 (`0.0.0.0 ⇄ iranV4`) to prevent Linux `IPV6_V6ONLY` refusals while binding or forwarding service ports on `[::]` / `[::1]` per direction.

### 2. Port Conflict (409) & Management Port Guards

Pre-deploy checks combine SQLite state with live `ss -tulnp` sockets to prevent `409 Conflict` collisions, and strictly block overwriting SSH or Peer Agent ports.

### 3. 25s Live Checker & 2-Strike Anti-Flap Hysteresis

`StartTunnelLiveChecker` probes active Iran nodes every 25s using fast 2-packet pings (`-c 2 -i 0.15 -W 1`) and real incoming RX-byte checks (rejecting TX-only blackholes). `tunFailStreak` requires 2 consecutive probe failures before flipping to disconnected unless `systemd` explicitly reports `service stopped`.


---

## 7. Smart Tunnel, Multi-Hop, PMTU & MikroTik

*Data-driven protocol selection via MSmart Benchmark, Multi-Hop relay chaining, Path MTU discovery, Free Port Finder, and MikroTik RouterOS script generation.*

### 1. MSmart Benchmark & Multi-Hop

Benchmarks candidate protocols for real RTT, packet loss, and stability with optional Watchdog Auto-Switch. **Multi-Hop** chains `Entry ➔ Relay ➔ Exit` when direct international routes degrade.

### 2. PMTU, Free Port Finder, MikroTik & Adopt

**PMTU Measure & Apply** eliminates fragmentation-induced TLS stalls on GRE/IP6GRE/WireGuard. **MikroTik Script** outputs ready-to-paste RouterOS GRE/IP6GRE configs, and **Adopt** discovers existing MControl tunnels for 1-click import or server-side removal.


---

## 8. Cloudflare & ArvanCloud API, Replacement & Expiry

*Exact Cloudflare & ArvanCloud API token creation, 3 domain IP replacement workflows, Smart DNS Auto-Failover, and the RDAP/WHOIS expiry engine.*

### 1. Cloudflare & ArvanCloud API Setup

            - **Cloudflare:** Profile → API Tokens → Create Token → **Edit zone DNS** template → `Include ➔ All zones`. Also supports Global API Key and routing via Master Outbound.

            - **ArvanCloud:** Profile → API Keys → Create New Key with **DNS / CDN** scope (auto-normalizes `Apikey ` prefix).

### 2. Domain IP Replacement & Smart Failover

Automatically rewrite linked `A`/`AAAA` records during **Edit Server ➔ Replace**, run bulk Proxy/Delete actions, or automate Primary/Backup switching with **Smart DNS Auto-Failover**.

### 3. RDAP / WHOIS Domain Expiry Engine

`GET /api/cloudflare/expiry` checks all synced zones concurrently via RDAP and TCP port-43 WHOIS (prioritizing `whois.nic.ir` for `.ir`), caches for 12h, and alerts at **≤60d (Yellow)** and **≤30d / Expired (Red)**.


---

## 9. Uptime Monitor, Auto-Heal & Public Status Page

*Configure HTTP/HTTPS, TCP, Ping, DNS, and Tunnel monitors with multi-node probing, Auto-Heal recovery, and a themed Public Status Page.*

### 1. Multi-Protocol & Multi-Vantage Monitoring

Supports HTTP/HTTPS (with SSL expiry threshold), TCP, ICMP Ping, DNS, and bulk-imported Tunnels. Choose Master, Iran, or Foreign nodes as the probe origin.

### 2. Pause Toggle, Auto-Heal & Status Page

Toggle individual monitors on/off during maintenance, enable Auto-Heal restarts, configure independent Uptime Telegram alerts + Daily Summary, and publish a themed Public Status Page.


---

## 10. Master Outbound (Xray-core 26+) & Load Balancing

*Isolated 127.0.0.1:10808 SOCKS5 architecture, Xray-core 26+ Load-Balancing internals, automatic Trojan TLS enforcement, and live Active Outbound banner.*

### 1. Isolated `mcontrol-outbound.service` Internals

Writes `/etc/mcontrol/xray-outbound.json` (`0600`), validates via `xray run -test`, and listens strictly on `127.0.0.1:10808`. Public `trojan://` URIs without TLS are auto-upgraded to TLS to satisfy Xray-core 26+ validation.

### 2. Xray-core 26+ Load-Balancing Behavior

`leastPing` uses `observatory` (`probeURL` + `fallbackTag: proxy-0`), `leastLoad` uses `burstObservatory` (3-sample), and `roundRobin`/`random` deliberately omit `observatory` so balancing works immediately even when probe endpoints are blocked. UI toggle/strategy/node edits auto-persist and reload Xray.


---

## 11. Master Storage Box, Split Broadcast Terminal & SFTP

*Technical guide to Master Storage Box (chunked atomic push & 0600 key perms), WebSocket multi-tab Split Broadcast terminal, SFTP archive downloads, and S2S Copy.*

### 1. Master Storage Box Internals

Files live in `/var/lib/mcontrol/cache/storage-box/` (50MB upload / 25MB push limit). Pushing runs across up to 6 servers concurrently using 36KB base64 chunks staged to `.mcpush.tmp` and swapped atomically via `mv -f`. Private keys (`.key`/`.pem`/`privkey*`) receive `0600` permissions automatically; `server_id=0` copies locally on Master.

### 2. WebSocket Terminal, Split Broadcast & SFTP

Uses one-time WebSocket tickets, supports Quick Connect, draggable Split panes with simultaneous Broadcast input, AES-256 SSH Keychain profiles, SFTP folder `.tar.gz` downloads, and direct Server-to-Server Copy.


---

## 12. Telegram Bot, Scheduler, Fleet Exec & Activity Center

*Configure Telegram Bot (DM & Forum Topics), scheduled encrypted backups, Cron Scheduler, parallel Fleet Exec, Audit Log, and Activity Center.*

### 1. Telegram Bot & Independent Uptime Channel

Store encrypted Bot Token, Chat ID (`-100...` for supergroups), and optional Topic ID under **Settings ➔ Telegram Bot**. Schedule automated database backups and optionally configure a separate bot/topic for Uptime & SSL alerts.

### 2. Scheduler, Fleet Exec, Audit Log & Activity Center

Automate cron jobs, run saved Script Vault payloads across fleets, audit administrative changes, and monitor background jobs in the flicker-free Activity Center (auto-closes 1.5s after the last active task completes).


---

## 13. Firewall Guard (Safe Mode), Port Manager & Hardening

*Automatic Safe Mode rollback architecture preventing SSH lockout, live socket/systemd inspection, Master IP Lock, and full panel hardening.*

### 1. Safe Mode Rollback Architecture

Always follow **Scan → Verify Allowlist (SSH + Peer + Tunnels) → Apply (Safe Mode ON) → Test fresh SSH session → Confirm**. If unconfirmed, rules automatically roll back to prevent lockout.

### 2. Defense-in-Depth Stack

Combines Master IP Lock, live Port & Service Manager, AES-256 encrypted secrets at rest, TOTP 2FA, hidden Web Path, and native TLS.


---

## 14. Cloud Datacenters, Pro Tools & Multi-Tenant SaaS

*Hetzner, DigitalOcean, Linode & OVH orchestration, Topology Map, Reachability Matrix, Edge IP Scanner, and Multi-Tenant SaaS isolation.*

### 1. Datacenter APIs & Pro Fleet Suite

Provision and import Hetzner, DigitalOcean, Linode, and OVH nodes (optionally via Master Outbound), visualize links in **Topology Map**, measure Iran-to-Foreign latency in **Reachability Matrix**, scan CDN IPs with **Clean Edge IP Scanner**, and roll out agents via **Canary Rollout**.

### 2. Multi-Tenant SaaS Isolation

Each tenant operates on an isolated SQLite database with strict server/tunnel quotas and hidden host-level system controls, managed by SuperAdmin via **Owner Hub** with 1-click Impersonation.


---

## 15. Backup/Restore, Unified UI, Android APK & Updates

*Full/selective backup & pre-restore Inspect, single-file unified MDesign UI, per-section Help buttons, PWA cache, Android APK, and online/offline updates.*

### 1. Backup & Mandatory Pre-Restore Inspect

Export full or selective backups under **Settings ➔ Profiles & Backup** and always run **Inspect** (`/api/backup/inspect`) before restoring. Outbound and Monitors reconcile automatically after restore.

### 2. Unified MDesign UI, Android APK & Updates

Legacy Classic UI is removed in favor of a single unified `web/index.html` (with minimal SVG iconography, `:where(.btn)` safety net, and per-section contextual **Help** buttons) plus lightweight `simple.html`, native **Android APK**, and online/offline panel updates.


---

## 16. GitHub Pages Deployment & ParsPack Custom Domain

*GitHub Actions Pages workflow, avoiding duplicate artifact errors, ParsPack/Cloudflare DNS records, TLS issuance, and linking your custom docs URL inside MControl.*

### 1. GitHub Actions Deployment

Set **Settings ➔ Pages ➔ Source** to **GitHub Actions**. If a deployment fails transiently, trigger a fresh run via **Actions ➔ Run workflow** instead of Re-run to avoid `Multiple artifacts named "github-pages"`.

### 2. ParsPack / Cloudflare DNS & Persistent CNAME

Point `CNAME docs ➔ htzserv.github.io` (or the 4 GitHub Pages `A` records for apex), set Actions Variable `DOCS_CUSTOM_DOMAIN`, wait for **Enforce HTTPS** with CDN proxy off, then optionally re-enable CDN in SSL Full mode.


---

## 17. Engineering Troubleshooting Playbook

*Root-cause diagnostics and exact fixes for the 12 real-world operational issues across systemd, SSH, Peer Agent, Rathole, APT, tunnels, Xray 26+, DNS, and PWA cache.*

### 1. Panel / SSH / Peer Agent

Inspect `journalctl -u mcontrol -n 50` and `ss -tulnp`. Use **Outbound** route for Iran-to-Foreign SSH, and **Server Setup ➔ Rebuilt / Re-pair** after OS reinstalls.

### 2. Engines, Tunnels, Outbound & PWA Cache

Run **Actions ➔ Bundle** (`force: true`) + **Fresh Install** for static musl Rathole. Use **Free Port Finder** for `409 Conflict`, **PMTU** for GRE/WG TLS stalls, `roundRobin` if `probeURL` is unreachable, and `Ctrl + Shift + R` for PWA cache refreshes.


---

## 18. Production Checklist, API Reference & CI/CD

*Interactive 10-point production checklist, complete Go backend API route inventory, source build commands, and all 5 GitHub Actions workflows.*

### 1. Interactive 10-Point Production Checklist

            Strong password, secret Web Path & TOTP 2FA enabled on Master
            Native HTTPS (`tls.crt`/`tls.key`) verified
            All nodes paired with Peer Agent v4.1 and reporting live telemetry
            Engines (5/5) & Prerequisites (6/6) green in `ⓘ` popover
            Tunnels verified with Check Ports, live RTT, real traffic & PMTU
            Master Outbound verified via Test (GitHub + Telegram)
            Cloudflare / ArvanCloud synced & domain expiry dates reviewed
            Critical SSL files stored in Master Storage Box & `/root` push verified
            Uptime Monitors, Telegram alerts & off-server backups tested
            Firewall Guard applied in Safe Mode, tested & Confirmed

### 2. CI/CD Workflows & Source Build

`release.yml` & `android-apk.yml` auto-publish 4-segment versions (`W > 0`) as Beta and 3-segment/`.0` versions as Stable; `bundle.yml` builds static musl engines; `parspack-resync.yml` mirrors assets to Iran; `docs-pages.yml` publishes `docs-site/`.

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o mcontrol .
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o mcontrol-agent ./cmd/mcontrol-agent
./gradlew assembleRelease
```
