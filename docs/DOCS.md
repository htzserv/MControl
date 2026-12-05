# MControl Complete Professional Guide (v1.0.4)

> Interactive bilingual documentation with `Ctrl+K` search is available in `docs-site/index.html` and GitHub Pages.


---

## 1. Introduction & Architecture

*Everything you need to know before starting: what MControl does, how Master communicates with nodes, core terminology, and the complete roadmap.*

> > **At a Glance: Why MControl?**
> >
> Managing multiple entry (Iran) and exit (Foreign) Linux servers manually via terminal — installing tunnel cores, avoiding port conflicts, updating DNS records, and watching for outages — is slow and error-prone. **MControl is a self-hosted central Control Plane** installed on a single **Master Server** that orchestrates your entire fleet, tunnels, Cloud DNS, files, and uptime monitors from one fast web UI, PWA, and Android app.

### System Architecture (Master vs Managed Nodes)

- **1. Master Server:**

Hosts the lightweight Go binary, SQLite database, Master Bundle Cache, **Master Storage Box**, and optional isolated **Master Outbound** (Xray SOCKS5).

- **2. Managed Nodes (Iran & Foreign):**

Require zero web panel software. Master controls them remotely via **SSH** or the encrypted **Peer Agent v4.1**, deploying static engines and systemd tunnel units.

### Core Terminology

| Term | Plain Definition |
| --- | --- |
| **SSH vs Peer Agent** | SSH is used for initial onboarding and automatic fallback; Peer Agent v4.1 provides instant, encrypted remote execution without SSH handshake lag. |
| **Engine & Transport** | Engine is the tunnel software (`Backhaul`, `Rathole`, `Xray`, `Paqet`, `Realm`, `GRE/IP6GRE/IPIP/VXLAN/WireGuard`); Transport is the carrier protocol (`TCP`, `TLS`, `WS/WSS`, `KCP`, `QUIC`, `MUX`). |
| **Master Outbound** | Isolated local SOCKS5 proxy (`127.0.0.1:10808`) strictly for Master's own calls (GitHub, Telegram, Cloudflare, GeoIP, Foreign SSH). |
| **Storage Box** | File vault on Master for storing SSL certs/scripts and pushing them to `/root` on any server. |

### End-to-End Setup Roadmap

1. Install MControl on Master and secure it with HTTPS and 2FA.

2. Add your Iran & Foreign servers and pair Peer Agent v4.1.

3. Install all 5 Engines & 6 Prerequisites from the `ⓘ` popover.

4. Deploy your first tunnel, verify live RTT, and test real forwarded traffic.

5. Connect Cloud DNS, Uptime Monitors, Telegram Backups, and Firewall Guard (Safe Mode).


---

## 2. Installation, First Setup & CLI

*Complete interactive and non-interactive installation for Iran or Foreign Master servers, first-run browser setup, HTTPS/2FA, and CLI management.*

> > **Prerequisites**
> >
> You only need `root` access to your Master Server (Ubuntu 20.04+ or Debian 11+) and `curl`. Use the **ParsPack Iran Mirror** tab for Iran Master servers and **GitHub** for Foreign Master servers.

### 1. Interactive One-Line Install

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh)
```

```bash
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh) --mirror
```

### 2. Non-Interactive CLI Flags

| Flag | Effect |
| --- | --- |
| `--mirror` / `--direct` | Download from ParsPack Iran Mirror or GitHub Releases |
| `--stable` / `--beta` | Install official Stable release or rolling Beta build |
| `--full` / `--full-beta` | Install panel + pre-cache the static engine bundle on Master |
| `--wipe` | Remove existing install & DB cleanly before installing |
| `[port]` | Custom panel HTTP/HTTPS port (e.g. `8443`) |

### 3. First-Run Setup & Verification

            - Open the printed URL in your browser and create your admin credentials + optional secret **Web Path**.

            - Enable **HTTPS (tls.crt/tls.key)** and **2FA (TOTP)** under **Settings ➔ General**.

            - Use `mcontrol` in SSH anytime for port changes, password resets, or live logs (`journalctl -u mcontrol -f`).

> > **How to Verify**
> >
> Confirm `systemctl status mcontrol` shows `active (running)` and that Master CPU/RAM sparklines animate live on the **Overview** tab.


---

## 3. Overview Dashboard & Master Toolbox

*Master the main dashboard: real-time Master telemetry, 1-click Master Controls Toolbox, 24h/7d metrics history, and the Fleet Radar.*

### 1. Master Control Strip

Provides one-click access to rename your panel, check the running version (`v1.0.4`), jump to **Android APK** downloads, open **Storage Box**, and copy Master's IPv4/IPv6 addresses.

### 2. Master Controls Toolbox

| Tool | What It Does |
| --- | --- |
| **Speedtest** | Measures Master Server internet throughput and latency. |
| **Tweak** | Applies BBR congestion control and sysctl network tuning on Master. |
| **Clean RAM** | Drops reclaimable Linux kernel caches without interrupting services. |
| **MSmart & Storage Box** | Launches Smart Tunnel benchmarking or Master's SSL/file Storage Box. |
| **Restart Panel** | Cleanly restarts `mcontrol.service`. |

### 3. Metrics History, Incidents & Fleet Radar

Inspect 5-minute SQLite snapshots (24h / 7d) per server, follow real-time outage and recovery events in the Incident Timeline, and trigger fleet-wide `Ping All`, `SSL Sync`, or `Fresh Install Engines` from the Fleet Radar.


---

## 4. Servers, Peer Agent & Live Replace

*Step-by-step guide to onboarding nodes, pairing Peer Agent v4.1, grouping, live IP replacement, and recovering rebuilt OS servers.*

### 1. Adding a New Server

            - Open **Servers ➔ + Add server**.

            - Set a descriptive name and role (**Iran** or **Foreign**).

            - Enter IP, SSH port, username, and password/Keychain profile.

            - Pick route: **Direct** or **Outbound** (routes SSH via Master Xray SOCKS5).

            - Click **Test** to verify SSH reachability, then **Save**.

### 2. Peer Agent v4.1

Click **Pair** on any server to install the encrypted Peer Agent. It eliminates SSH handshake latency and automatically falls back to SSH on timeout.

### 3. Live Server Replace & Rebuild Recovery

            - **Live Replace (Edit Server):** Change a node's IP with *Rebuild Tunnels* and *Update Domains* checked to migrate DNS records and tunnels automatically.

            - **Rebuilt OS Recovery:** Open **Server Setup** on a reinstalled server to trust the new SSH host key, re-pair Peer Agent, and restore linked tunnels in one click.

> > **How to Verify**
> >
> The server badge turns green (Online), live CPU/RAM/Ping metrics populate, and Peer Agent displays active.


---

## 5. Engines, Prerequisites & Safe Uninstall

*Complete guide to the ⓘ status popover, 4-tier bundle delivery, static musl Rathole, Fresh Install, and Remove Cores Only (Keep Tunnels).*

> > **Zero GLIBC / OpenSSL Errors**
> >
> In `v1.0.4`, Rathole (compiled via Rust 1.77.2 musl), `curl`, and `unzip` are shipped as 100% static binaries on both **GitHub Releases** and the **ParsPack Iran Mirror**.

### 1. The Smart ⓘ Popover

            - **Engines & Cores (5/5):** Backhaul, Xray Core, Rathole, Paqet, Realm (expanded by default).

            - **Prerequisites (6/6):** curl, unzip, APT, jq, iperf3, Speedtest (auto-collapsed when 6/6 healthy; auto-expanded if updates are needed).

### 2. 4-Tier Delivery & Atomic Replacement

Downloads automatically cascade through: 1) Regional primary (Iran Mirror / GitHub) → 2) Alternate remote → 3) Master HTTP Cache → 4) Direct SSH/Peer chunked push. Binaries are installed atomically (`.mcnew` + `mv -f`) to avoid `Text file busy`.

### 3. Fresh Install vs Remove Cores Only vs Clean Uninstall

            - **Fresh Install:** Force-refreshes Master Cache, reinstalls all binaries, and restarts active tunnels.

            - **Remove Cores Only (Keep Tunnels):** Deletes only checked core binaries while leaving all tunnel units, configs, and firewall rules untouched.

            - **Uninstall All:** Wipes selected bundles, tunnels, firewall rules, and optional panels while keeping the server record in MControl.


---

## 6. Creating, Editing & Monitoring Tunnels

*Complete guide to deploying multi-engine tunnels, mixed IPv4/IPv6 stacks, port conflict checks, isolated protocol testing, and 25s anti-flap monitoring.*

### 1. Step-by-Step Tunnel Creation

            - Open **Tunnels ➔ + New Tunnel**, set a unique name, and pick your Iran & Foreign servers.

            - Choose an **Engine** (Backhaul, Backhaul MUX, Rathole, Xray, Paqet, Realm, or kernel GRE/IP6GRE/IPIP/VXLAN/WireGuard) and compatible **Transport**.

            - Select the **IP Mode** (`v4`, `v6`, `v64`, or `v46`).

            - Set the carrier port, forwarded service ports, and a strong random Token.

            - Click **Check Ports** to verify zero collision against DB and live `ss -tulnp` sockets, then click **Create**.

### 2. Live Editor, Isolated Protocol Test, Clone & Anti-Flap

            - **Isolated Protocol Test:** Test alternative transports inside the Live Tunnel Editor without dropping active traffic.

            - **1-Click Clone:** Duplicate any tunnel configuration onto new ports or server pairs.

            - **25s Background Checker & Anti-Flap:** Periodic probing with 2-packet checks and 2-strike hysteresis eliminates false disconnect flaps while immediately reporting real systemd stops.

> > **How to Verify**
> >
> Confirm the status pill shows **CONNECTED** with live RTT, run a Link Test, and verify RX/TX counters increment under real traffic.


---

## 7. Smart Tunnel, Multi-Hop & Network Tools

*Automated protocol benchmarking with MSmart, chained Multi-Hop routes, PMTU tuning, Free Port Finder, and MikroTik RouterOS script generation.*

### 1. MSmart Benchmark & Auto-Switch

Select your Iran and Foreign nodes plus candidate protocols, click **Start**, and compare real RTT, packet loss, and stability scores. Deploy the winning candidate in one click or enable **Auto-Switch / Watchdog** for hands-free failover.

### 2. Multi-Hop Chaining

Route through an intermediate relay node (`Entry ➔ Relay ➔ Exit`) when direct paths suffer packet loss or throttling.

### 3. Specialized Network Utilities

            - **Free Port Finder:** Scans active sockets to suggest conflict-free ports.

            - **PMTU Measure & Apply:** Computes optimal path MTU and applies it to prevent packet fragmentation stalls.

            - **MikroTik RouterOS Script:** Generates ready-to-paste RouterOS commands for GRE/IP6GRE tunnels.

            - **Adopt Existing Tunnels:** Discovers pre-existing MControl tunnels on any server for 1-click import or server-side deletion.


---

## 8. Domains, Cloudflare/Arvan API, Replacement & Expiry

*Step-by-step Cloudflare & ArvanCloud API setup, automatic domain IP replacement, bulk actions, Smart Failover, and 60d/30d expiry alerts.*

### 1. Getting a Cloudflare API Token

            - Log in to Cloudflare → Profile icon → **My Profile → API Tokens → Create Token**.

            - Click **Use template** next to **Edit zone DNS**.

            - Set **Zone Resources** to `Include → All zones`.

            - Click **Continue to summary → Create Token**, copy the token, paste it in MControl's **Domains / Cloud DNS** settings, and click **Save & Sync**.

### 2. Getting an ArvanCloud API Key

            - Log in to ArvanCloud → **Profile → API Keys → Create New API Key**.

            - Grant **DNS / CDN** scope, copy the key, paste it in MControl's ArvanCloud card, and click **Save & Sync**.

### 3. Domain IP Replacement & Smart Failover

            - **Auto-Update on Server Replace:** Enable *Update Domains* when changing a server's IP to rewrite all linked `A`/`AAAA` records automatically.

            - **Bulk Actions:** Select multiple records to toggle `Proxy ON / DNS Only` or bulk-delete.

            - **Smart DNS Auto-Failover:** Define Primary and Backup servers per record for automatic outage switching and failback.

### 4. Domain Expire Date Tracking (60d / 30d)

Queries RDAP and WHOIS port 43 (including `whois.nic.ir`) and flags domains **Green** (>60d), **Yellow** (31–60d), or **Red** (≤30d / Expired).


---

## 9. Uptime Monitor, Auto-Heal & Status Page

*Create HTTP, TCP, Ping, DNS, and Tunnel monitors, configure Auto-Heal restarts, and publish a themed Public Status Page.*

### 1. Creating a Monitor

Open **Uptime ➔ + Add Monitor** (or click **Import Tunnels** to add all tunnels at once). Choose from `HTTP/HTTPS` (with SSL expiry check), `TCP`, `Ping`, `DNS`, or `Tunnel`, set Interval/Timeout/Retries and which node runs the probe, then save.

### 2. Pause Toggle, Auto-Heal & Public Status Page

Pause individual monitors during maintenance without deleting them, enable **Auto-Heal** to auto-restart failed services, and publish a themed **Public Status Page** with uptime bars for end users.


---

## 10. Master Outbound (Xray Core) & Load Balancing

*Set up Master's isolated SOCKS5 proxy (127.0.0.1:10808), manage subscriptions, inspect the Active Outbound banner, and run Xray-core 26+ Load-Balancing.*

### 1. Setting Up Master Outbound

            - Open the **Outbound (Xray)** tab and click **Install Xray** if not installed.

            - Paste a `vless://`, `vmess://`, `trojan://`, `ss://`, or `socks5://` URI in **Quick Single Config** and click **Set & Start** (or toggle on **Subscriptions** to import subscription URLs).

            - Check which Master subsystems should route through Outbound (GitHub, Telegram, Foreign Nodes, Datacenter, Cloudflare, GeoIP).

            - Inspect the live **Active Outbound** banner at the top of the card to confirm the active config, protocol, address, and latency.

### 2. Xray-core 26+ Load Balancing

Toggle **Load Balance & Auto-Failover** and pick `leastPing`, `leastLoad`, `roundRobin`, or `random`. Changes auto-save and reload Xray immediately; `roundRobin`/`random` omit observatory blocking, and public `trojan://` URIs auto-enforce TLS for Xray 26+ compatibility.

> > **How to Verify**
> >
> Click **Test** — the output should return your exit IP alongside successful GitHub and Telegram API checks.


---

## 11. Master Storage Box, Terminal & SFTP

*Store SSL certs on Master and copy to /root across servers, operate Split Broadcast terminals, manage SSH Keychains, and transfer files S2S.*

### 1. Master Storage Box

Open **Storage Box** from Overview's Master Control Strip, Master Controls Toolbox, or `Ctrl+K`. Drag-and-drop SSL certs or scripts (max 50MB/file), pick target servers (including local Master Server, Iran, Foreign, or All), confirm `/root` (or any path), and push atomically with automatic `0600` permissions on private keys.

### 2. Multi-Tab Terminal & Split Broadcast

Open multiple SSH tabs or Quick Connect to any IP, split panes side-by-side with a draggable divider, toggle **Split Broadcast** to type into both panes simultaneously, and reuse saved **Snippets** and **SSH Profiles**.

### 3. SFTP Manager & Server-to-Server Copy

Browse directories, upload whole folders, edit files inline, download entire folders as `.tar.gz`, and copy files directly from Server A to Server B.


---

## 12. Telegram Bot, Scheduler, Fleet Exec & Audit Log

*Configure Telegram alerts and automated backups, schedule recurring jobs, execute fleet-wide scripts, and inspect Audit Logs.*

### 1. Telegram Bot & Scheduled Backups

            - Create a bot via `@BotFather` and copy the **Bot Token**.

            - Retrieve your personal **Chat ID** or supergroup `-100...` ID (plus optional **Topic ID**).

            - Enter them in **Settings ➔ Telegram Bot**, click **Save** and **Test**, and enable scheduled database backups. (If Master is in Iran, check `Telegram Bot` in Outbound.)

### 2. Scheduler, Fleet Exec, Script Vault & Audit Log

Schedule recurring cron jobs, run one-click commands across multiple nodes with **Fleet Exec** and **Script Vault**, and review all administrative actions in **Audit Log**.


---

## 13. Firewall Guard & Server Security

*Harden server ports with rollback-protected Safe Mode, inspect live ports & systemd units, and enable Master IP Lock & 2FA.*

> > **Always Keep Safe Mode Enabled**
> >
> **Firewall Guard Safe Mode** automatically rolls back nftables/iptables rules if you fail to click **Confirm** within the safety window — guaranteeing you never lock yourself out of SSH.

### 1. Safe Firewall Workflow

            - Click **Scan** to detect active SSH, Peer Agent, panel, and tunnel ports.

            - Verify all required ports are in the **Allowlist**.

            - Click **Apply** with **Safe Mode** enabled.

            - Open a fresh SSH session to verify access, then click **Confirm**.

### 2. Panel Hardening

Combine **Master Lock**, **Port & Service Manager**, **TOTP 2FA**, custom **Web Path**, and native **HTTPS/TLS** for full production security.


---

## 14. Datacenter Providers, Pro Tools & Multi-Tenant SaaS

*Manage Hetzner, DigitalOcean, Linode & OVH instances, Topology Map, Reachability Matrix, Clean Edge IP Scanner, and Multi-Tenant SaaS.*

### 1. Cloud Datacenter Integration

Add API tokens for **Hetzner**, **DigitalOcean**, **Linode**, and **OVH** to create, reboot, power-cycle, and 1-click import servers directly from the **Datacenter** tab (with optional Master Outbound routing).

### 2. Pro Fleet Tools

            - **Topology Map:** Visual graph of all nodes and live tunnel links.

            - **Reachability Matrix:** Full Iran-to-Foreign latency matrix.

            - **Clean Edge IP Scanner:** Scan Cloudflare, ArvanCloud, or custom IP lists.

            - **SSL Sync & Canary Agent Rollout:** Sync certs across fleets and roll out agent updates gradually.

### 3. Multi-Tenant SaaS & Owner Hub

Provision isolated tenant accounts with dedicated SQLite databases, server/tunnel quotas, hidden host-level controls, and 1-click SuperAdmin impersonation.


---

## 15. Backup, Restore, Themes, Mobile App & Updates

*Complete guide to full/selective backups, pre-restore inspection, Theme Studio, PWA & Android APK, and safe panel updates.*

### 1. Backup & Pre-Restore Inspection

Download full or selective backups under **Settings ➔ Profiles & Backup**. Always run **Inspect** before clicking **Restore** to preview exact server/tunnel counts inside the archive.

### 2. UI Modes, Theme Studio & Shortcuts

Switch seamlessly between unified **Advanced** (minimal SVG MDesign) and lightweight **Simple** modes, customize colors/nav layouts in **Theme Studio**, press `Ctrl+K` for global search, or click `?` in the top bar for contextual docs.

### 3. PWA, Android APK & Updates

Install as a PWA on any phone, download the native **Android APK** with background outage monitoring from Overview, or update online (Iran Mirror / GitHub) or via offline ZIP upload.


---

## 16. GitHub Pages & ParsPack Custom Domain

*Complete guide to hosting this documentation site for free on GitHub Pages and connecting a custom domain via ParsPack, ArvanCloud, or Cloudflare.*

### 1. Enable GitHub Pages

Push `docs-site/` and `.github/workflows/docs-pages.yml` to `main`, open **Settings ➔ Pages**, and set **Source** to **GitHub Actions**.

### 2. Configure DNS (ParsPack / Cloudflare / ArvanCloud)

Add a `CNAME` record for `docs` pointing to `htzserv.github.io` (or four `A` records `185.199.108.153`–`185.199.111.153` for an apex domain).

### 3. Custom Domain & HTTPS

Save your domain under **Settings ➔ Pages ➔ Custom domain** and set Actions Variable `DOCS_CUSTOM_DOMAIN`. Keep CDN proxy off until TLS issues, then check **Enforce HTTPS**.


---

## 17. Complete Step-by-Step Troubleshooting

*Concrete step-by-step fixes for the 12 most common issues across install, SSH, Peer Agent, Rathole, tunnels, Outbound, DNS, SFTP, and PWA cache.*

### 1. Panel Unreachable or Login Fails

Run `systemctl status mcontrol` and `journalctl -u mcontrol -n 40`, verify firewall port rules and your custom Web Path, or run `mcontrol` via SSH to reset the password.

### 2. SSH Fails or Host Key Changed

Route Foreign nodes via **Master Outbound** when Master is in Iran. After an OS rebuild, open **Server Setup ➔ Rebuilt / Re-pair** to trust the new fingerprint and restore tunnels.

### 3. Rathole `libssl.so.3` or Slow APT

Run **Actions ➔ Bundle** with `force: true` to publish the 100% static musl Rathole/curl/unzip bundle, then run **Fresh Install** on the node.

### 4. `409 Conflict` or No Forwarded Traffic

Use **Free Port Finder** to avoid port collisions. If CONNECTED with no traffic, verify the destination service listens on the forwarded port, check datacenter firewalls, and run **PMTU Measure & Apply**.

### 5. Stale UI After Update

Press `Ctrl + Shift + R` to refresh the PWA Service Worker cache.


---

## 18. Production Checklist, API Reference & Build from Source

*Interactive production readiness checklist, full API route inventory, and commands to compile Master, Peer Agent, and Android APK from source.*

### 1. Interactive Production Checklist

            Strong password, custom Web Path & 2FA enabled on Master
            HTTPS (`tls.crt`/`tls.key`) active and verified
            All managed nodes paired with Peer Agent v4.1
            Engines (5/5) & Prerequisites (6/6) green on every server
            End-to-end tunnel traffic & live RTT verified
            Cloud DNS synced & domain expiry dates checked
            Uptime Monitor, Telegram alerts & off-server backups verified
            Firewall Guard applied & confirmed with Safe Mode

### 2. API Route Inventory

All routes are registered in `internal/api/api.go`: `/api/setup/*`, `/api/servers/*`, `/api/tunnels/*`, `/api/cloudflare/expiry`, `/api/storage-box/*`, `/api/outbound/*`, `/api/monitors/*`, `/api/backup/*`, `/api/guard/*`, and `/api/datacenter/*`.

### 3. Build from Source

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o mcontrol .
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o mcontrol-agent ./cmd/mcontrol-agent
./gradlew assembleRelease
```
