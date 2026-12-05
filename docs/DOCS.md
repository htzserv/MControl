# MControl Complete & Beginner-Friendly Guide (v1.0.4)

> An interactive bilingual version of this documentation with `Ctrl+K` search is included in `docs-site/` for GitHub Pages.


---

## 1. What is MControl & How It Works

*Brand new to MControl? This 2-minute beginner guide explains everything in plain, simple language.*

> > **In Plain English**
> >
> Imagine managing 10 Linux servers every day — logging into each one, creating tunnels, updating DNS records, and checking if anything went down. **MControl is a central control room** installed on one server that lets you control all your servers, tunnels, domains, and files from one clean web interface.

### How It Works

- **1. Master Server (Control Room):**

The single server running the MControl panel. You open it in your browser or Android app to manage everything.

- **2. Managed Nodes (Entry & Exit):**

No panel installation needed on these servers. Master connects remotely over SSH or Peer Agent to deploy engines and tunnels.

### Simple Glossary

| Term | Plain Meaning |
| --- | --- |
| **SSH vs Peer Agent** | Two ways Master talks to servers. `SSH` is the standard key; `Peer Agent v4.1` is a fast, always-ready encrypted direct line. |
| **Tunnel** | A dedicated private lane between your entry (Iran) server and exit (Foreign) server. |
| **Engine vs Transport** | The Engine is the car (`Backhaul`, `Rathole`, `Xray`, `Paqet`, `Realm`, `GRE/WG`); the Transport is how it drives (`TCP`, `TLS`, `WS`, `QUIC`, `MUX`). |
| **Master Outbound** | A private proxy (`127.0.0.1:10808`) strictly for Master itself so it can reach GitHub, Telegram, and Cloudflare reliably. |
| **Storage Box** | A file drawer on Master where you keep SSL certs or scripts and copy them to `/root` on any server in one click. |

### 5-Step Quick Learning Path

1. **Install Master:** Run the one-line installer and create your admin login.

2. **Add Servers:** Register an entry & exit node and pair Peer Agent v4.1.

3. **Install Cores:** Click `ⓘ` on each server to install tunnel engines & prerequisites in the background.

4. **Create Your First Tunnel:** Connect two servers in Tunnels and watch live latency.

5. **Automate:** Enable Cloud DNS, Uptime Monitor, Telegram backups, and Firewall Guard.


---

## 2. Quick Install & First Login

*Install MControl on your Master Server in under 2 minutes with a single copy-paste command.*

> > **Which command should I pick?**
> >
> If your Master Server is **outside Iran**, use the GitHub tab. If it is **inside Iran**, use the ParsPack Mirror tab for fast, unrestricted downloads.

### One-Line Install

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh)
```

```bash
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh) --mirror
```

### Non-Interactive Flags

```bash
# Stable + full static engine bundle from Iran Mirror on port 8443
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh) --mirror --full 8443

# Clean wipe & fresh reinstall
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh) --wipe
```

### First Browser Setup

1. Open the printed URL (`http://IP:PORT`) in your browser.

2. Create your admin username and a strong password.

3. Optionally set a custom **Web Path** (e.g. `/mysecret`) to hide the login page.

4. Go to **Settings ➔ General** to enable **HTTPS (SSL)** and **2FA (TOTP)**.


---

## 3. Overview Dashboard & Master Controls

*Real-time telemetry of your Master Server and entire fleet, plus one-click Master toolbox utilities.*

> > **Your Fleet Dashboard**
> >
> Overview works like a car dashboard: at one glance you see online servers, Master CPU/RAM/Network sparklines, recent incidents, and quick Master utilities.

### Master Control Strip

            - **Panel Name & Version:** Click the edit icon to rename your panel instance.

            - **Android APK & Storage Box:** Instant access to the native Android app download and Master's Storage Box file drawer.

            - **IPv4 / IPv6 / Disk Badges:** Click any IP badge to copy it immediately.

### Master Controls Toolbox

Inside the **Master Controls** card you have one-click buttons for **Speedtest**, **Tweak** (BBR & sysctl tuning), **Clean RAM**, **MSmart**, **Storage Box**, and **Restart Panel**.

### Metrics History & Incident Timeline

View 24-hour or 7-day SQLite snapshots of CPU, RAM, and ping alongside a live timeline of outages, auto-heals, and failovers.


---

## 4. Servers & Peer Agent v4.1

*How to add Iran & Foreign nodes, pair Peer Agent v4.1, organize server groups, and handle live server IP replacements.*

> > **Adding a Server Takes 30 Seconds**
> >
> Just enter the IP, SSH port (usually 22), username (`root`), and password or SSH profile. MControl automatically detects the country flag, CPU, RAM, IPv6, and offers 1-click Peer Agent pairing.

### Adding a Managed Node

1. Open **Servers** and click **+ Add server**.

2. Give it a clear name and choose its role: **Iran (Entry)** or **Foreign (Exit)**.

3. Enter SSH credentials (or pick a saved Keychain profile) and choose **Direct** or **Outbound** route.

4. Click **Test** to verify connectivity, then **Save**.

### Peer Agent v4.1

Pairing **Peer Agent v4.1** replaces slow per-command SSH handshakes with an encrypted, ultra-fast control link — while automatically falling back to SSH if Peer is temporarily unreachable.

### Live Server Replace & Rebuild Recovery

Changing a node's IP in **Edit Server** can automatically update linked Cloudflare/ArvanCloud DNS records and rebuild attached tunnels. If an OS reinstall changes the SSH host key, **Server Setup ➔ Rebuilt / Re-pair** trusts the new fingerprint, re-pairs Peer Agent, and restores tunnels in one step.


---

## 5. Engines, Prerequisites & Safe Uninstall

*Background installation of all static tunnel engines and system prerequisites, plus safe core-only removal.*

> > **Everything Installs in the Background**
> >
> Click `ⓘ` on any server card to see two organized sections: **Engines & Cores (5/5)** and **Prerequisites (6/6)**. Clicking any Install/Update button runs cleanly in the background with live progress in the Activity Center.

### Engines vs Prerequisites

            - **Engines & Cores (5/5):** `Backhaul`, `Xray Core`, `Rathole` (pure static `musl` build with zero `libssl.so.3`/GLIBC errors), `Paqet`, and `Realm`.

            - **Prerequisites (6/6):** Static `curl`, static `unzip`, `APT`, `jq`, `iperf3`, and `Speedtest`. Automatically stays collapsed when 6/6 are healthy and opens automatically if anything is missing or outdated.

### Uninstall Options

            - **Remove Cores Only (Keep Tunnels):** Separate yellow card in the Uninstall tab that deletes only selected core binaries without touching any tunnel service, config, or firewall rule.

            - **Fresh Install:** Force-refreshes Master Cache, atomically replaces all binaries (`mv -f`), and restarts active tunnels.

            - **Clean Uninstall:** Wipes tunnels, firewall rules, and binaries while keeping the server registered in the panel.


---

## 6. Creating & Managing Tunnels

*Step-by-step guide to creating Iran ⇄ Foreign tunnels, picking the right engine & transport, and understanding anti-flap health checks.*

> > **How a Tunnel Works**
> >
> Users connect to a port (e.g. 443) on your **Entry (Iran) server**; the tunnel forwards their traffic through a fast private link to port 443 on your **Exit (Foreign) server**.

### Creating a Tunnel in 6 Steps

1. Go to **Tunnels** and click **+ New Tunnel**.

2. Enter a unique name and pick your **Iran** and **Foreign** servers.

3. Select an **Engine** (Backhaul, Backhaul MUX, Rathole, Xray, Paqet, Realm, GRE/IP6GRE/IPIP/VXLAN/WireGuard) and compatible **Transport**.

4. Pick the **IP Mode** (`v4`, `v6`, `v64`, or `v46`).

5. Set the tunnel carrier port and forwarded service ports, then click **Check Ports** to avoid `409 Conflict`.

6. Click **Create** — MControl configures both ends, starts services, and displays live RTT.

### Built-in Reliability Features

            - **25s Anti-Flap Checker:** Background probing with 2-packet ping and 2-strike hysteresis prevents false disconnect alerts on brief packet loss.

            - **Isolated Protocol Test & 1-Click Clone:** Safely test new transports in Live Tunnel Editor or duplicate existing tunnels instantly.

            - **Management Port Guard:** Blocks accidental overwrite of SSH or Peer Agent ports.


---

## 7. Smart Tunnel, Multi-Hop & Network Tools

*Automated protocol benchmarking (MSmart), chained Multi-Hop routes, Free Port Finder, PMTU tuning, and MikroTik scripts.*

> > **Not Sure Which Protocol Works Best Today?**
> >
> Let **Smart Tunnel (MSmart)** test candidate protocols for you. It measures RTT, packet loss, and throughput between your nodes and deploys the winner automatically.

### Smart Tunnel & MSmart Benchmark

Select your Iran & Foreign servers and candidate protocols, start the benchmark, and inspect live RTT/Loss scores. Enable **Auto-Switch / Watchdog** for hands-free failover when a link degrades.

### Multi-Hop Chaining

Chain traffic through an intermediate relay node (`Entry ➔ Relay ➔ Exit`) whenever direct routing suffers high latency or packet loss.

### Specialized Network Tools

            - **Free Port Finder:** Discovers unused ports across live sockets.

            - **PMTU Measure & Apply:** Detects optimal path MTU to eliminate fragmentation stalls.

            - **MikroTik RouterOS Script Generator:** Outputs ready-to-paste GRE/IP6GRE RouterOS commands.

            - **Adopt Existing Tunnels:** Discovers existing MControl tunnels on newly added servers to import or remove cleanly.


---

## 8. Domains, Expire Date & DNS Failover

*Manage Cloudflare & ArvanCloud DNS records together, track domain expiry dates with 60d/30d alerts, and automate DNS failover.*

> > **All Your Domains in One Place**
> >
> Connect Cloudflare and ArvanCloud once to manage records, bulk-toggle proxy status, track domain expiration dates, and enable automatic DNS failover.

### 1. Connecting Cloudflare & ArvanCloud

Provide a Cloudflare API Token (`Zone:DNS:Edit`) and/or an ArvanCloud API Key. Each provider syncs independently and auto-matches records to your registered servers.

### 2. Domain Expire Date Alerts (60d Yellow / 30d Red)

MControl checks RDAP and WHOIS port 43 (including `whois.nic.ir` for `.ir` domains) and displays expiry pills beside every zone:

            - **> 60 days:** Green badge.

            - **31–60 days (≤ 2 months):** Yellow warning + renewal reminder.

            - **≤ 30 days (≤ 1 month) or Expired:** Red critical alert.

### 3. Smart DNS Auto-Failover

Bind a DNS record to a Primary and Backup server; if the Primary goes down, MControl updates the record automatically and fails back on recovery.


---

## 9. Uptime Monitor & Public Status Page

*24/7 monitoring for websites, TCP ports, DNS, and tunnels with Auto-Heal and a clean public Status Page.*

> > **Your 24/7 Watchguard**
> >
> Monitors continuously check your websites, ports, DNS, and tunnels — alerting you in the panel and Telegram and optionally auto-restarting failed services.

### Supported Monitor Types

Supports **HTTP/HTTPS** (with SSL checks), **TCP Port**, **Ping**, **DNS**, and **MControl Tunnels** (bulk importable via *Import Tunnels*). You can choose which node runs the probe (Master, Iran, or Foreign).

### Controls & Public Status Page

Each monitor features an individual pause/resume toggle, automatic country flag, Auto-Heal triggers, and optional inclusion in your themed **Public Status Page**.


---

## 10. Master Outbound (Xray) & Load Balancing

*Unrestricted outbound proxy for Master traffic (GitHub, Telegram, Cloudflare, Foreign SSH) with live Active Banner and Xray 26+ Load-Balancing.*

> > **A Private Proxy Just for Master**
> >
> Master Outbound runs an isolated SOCKS5 proxy (`127.0.0.1:10808`) strictly for panel traffic (GitHub updates, Telegram bot, Cloudflare API, Foreign SSH) — completely separate from user tunnels.

### Quick Setup & Live Active Banner

Paste any `vless://`, `vmess://`, `trojan://`, `ss://`, or `socks5://` URI (or enable **Subscriptions**), check which Master modules should route through it, and click **Start / Save**. The live **Active Outbound** banner shows running state, protocol, address, latency, or active LB pool.

### Xray-core 26+ Load Balancing

Toggle **Load Balance & Auto-Failover** and pick `leastPing`, `leastLoad`, `roundRobin`, or `random`. Changes save and reload Xray automatically, and public `trojan://` links auto-enforce TLS for Xray 26+ compatibility.


---

## 11. Storage Box, Terminal & SFTP

*Store SSL certs on Master and push to /root across servers, run multi-tab Split Broadcast terminals, and transfer files directly via SFTP.*

### 1. Master Storage Box

Open **Storage Box** from the Overview Master Control Strip, Master Controls Toolbox, or `Ctrl+K`. Upload SSL certificates or scripts (up to 50MB/file), check target servers (including local Master), confirm the destination path (default `/root`), and copy in one click. Private keys automatically receive `0600` permissions.

### 2. Multi-Tab Terminal & Split Broadcast

Connect to saved servers or arbitrary IPs via Quick Connect, open draggable side-by-side Split panes, toggle **Split Broadcast** to type into both terminals simultaneously, and reuse saved **Snippets** and **SSH Keychain** profiles.

### 3. SFTP Manager & Server-to-Server Copy

Browse remote paths, upload files or whole folders, edit text configs inline, download directories as `.tar.gz`, and copy files directly between two servers.


---

## 12. Telegram Bot, Scheduler & Fleet Ops

*Receive instant alerts and scheduled backups on Telegram, run commands across your entire fleet, and review audit logs.*

### 1. Telegram Bot & Backups

Create a bot via `@BotFather`, enter your **Bot Token**, **Chat ID**, and optional **Topic ID** in **Settings ➔ Telegram Bot**, then click **Test**. Uptime notifications and scheduled database backups can be routed independently.

### 2. Scheduler, Fleet Exec & Audit Log

            - **Scheduler / Cron:** Automate recurring restarts, cleanup tasks, or custom scripts.

            - **Fleet Exec & Script Vault:** Execute saved scripts across multiple servers at once and inspect per-node outputs.

            - **Audit Log:** Track every administrative action for accountability.


---

## 13. Firewall Guard & Server Security

*Lock down server ports safely with automatic SSH allowlists, Safe Mode rollback, and Master access lock.*

> > **Zero Lockout Risk with Safe Mode**
> >
> Firewall Guard scans active ports first and applies rules in **Safe Mode** — if you don't confirm connectivity within the safety window, it automatically rolls back so you never lock yourself out of SSH.

### Safe Workflow

Run **Scan** → verify SSH and tunnel ports in the **Allowlist** → apply with **Safe Mode** → test a new SSH connection → click **Confirm**.

### Additional Security Controls

Includes **Master Lock** IP allowlisting, live **Port & Service Manager**, encrypted credential storage, HTTPS/TLS, and TOTP **2FA**.


---

## 14. Datacenter Providers, Topology & Pro Tools

*Provision and manage Hetzner, DigitalOcean, Linode, and OVH servers directly, plus Topology Map, Reachability Matrix, and Edge IP Scanner.*

### 1. Cloud Datacenter Providers

Connect **Hetzner**, **DigitalOcean**, **Linode**, and **OVH** APIs to list, create, reboot, power-cycle, and import VPS instances directly (optionally routed through Master Outbound).

### 2. Pro Fleet Utilities

            - **Topology Map:** Interactive visual map of all nodes and live tunnel routes.

            - **Reachability Matrix:** Full Iran-to-Foreign latency & reachability grid.

            - **Clean Edge IP Scanner:** Scan Cloudflare, ArvanCloud, or custom IP ranges.

            - **SSL Sync & Canary Agent Rollout:** Sync certs across fleets and roll out agent updates safely.

### 3. Multi-Tenant SaaS & Owner Hub

SuperAdmins can provision isolated tenant accounts with per-tenant SQLite databases, server/tunnel quotas, and 1-click support impersonation.


---

## 15. Backup, Restore, Themes & Mobile App

*Full & selective backup/restore with pre-restore inspection, UI modes & Theme Studio, PWA, Android APK, and panel updates.*

### 1. Backup & Inspect Before Restore

Under **Settings ➔ Profiles & Backup**, download full or selective backups (servers, tunnels, DNS, Telegram, Outbound, snippets). Before restoring, **Inspect** previews the exact contents of the backup file.

### 2. UI Modes, Theme Studio & Ctrl+K

Version `v1.0.4` streamlines the UI into unified **Advanced** (with minimal MDesign SVG vectors) and lightweight **Simple** modes, paired with full **Theme Studio** customization and the global `Ctrl+K` Command Palette.

### 3. PWA, Android APK & Updates

Install MControl as a PWA on any phone, download the native **Android APK** with background outage alerts from Overview, or update the panel online/offline via the top-bar version pill.


---

## 16. GitHub Pages & ParsPack Custom Domain

*Host this documentation site for free on GitHub Pages and link your custom domain via ParsPack or any DNS provider.*

### Step 1: Enable GitHub Pages

Push `docs-site/` and `.github/workflows/docs-pages.yml` to `main`, then open **Repository Settings ➔ Pages** and set **Source** to **GitHub Actions**.

### Step 2: Add DNS Record (ParsPack / Cloudflare / Arvan)

For a subdomain (`docs.yourdomain.com`), add a `CNAME` record pointing to `htzserv.github.io`. For an apex domain, point four `A` records to `185.199.108.153` – `185.199.111.153`.

### Step 3: Save Custom Domain & HTTPS

Set **Custom domain** in GitHub Pages settings (and optionally add Actions Variable `DOCS_CUSTOM_DOMAIN`), keep CDN proxy off until TLS issues, then check **Enforce HTTPS**.


---

## 17. Step-by-Step Troubleshooting

*Quick, plain-language fixes for the 12 most common issues.*

### 1. Panel Won't Open

Check `systemctl status mcontrol`, verify firewall port rules, and include your configured **Web Path** in the URL.

### 2. SSH Fails or Host Key Changed

Try routing Foreign nodes via **Outbound** if Master is in Iran. After an OS reinstall, open **Server Setup ➔ Rebuilt / Re-pair** to trust the new fingerprint.

### 3. Rathole `libssl.so.3` Error

Run **Actions ➔ Bundle** with `force: true` to build the 100% static musl Rathole binary, then run **Fresh Install** on the node.

### 4. `409 Conflict` or No Traffic Through Tunnel

Use **Free Port Finder** to resolve port collisions. If the tunnel is active with no traffic, verify the destination app on the Foreign server listens on the exact forwarded port and datacenter firewalls allow it.

### 5. Old UI Still Shows After Update

Press `Ctrl + Shift + R` to force-refresh the PWA Service Worker.


---

## 18. Production Checklist, API & Build from Source

*Interactive production readiness checklist, API route inventory, and commands to compile MControl from source.*

### Interactive Production Checklist

            Strong password & 2FA enabled on Master
            HTTPS (SSL) & custom Web Path configured
            All managed servers paired with Peer Agent v4.1
            Engines (5/5) & Prerequisites (6/6) green on every node
            End-to-end tunnel traffic verified
            DNS synced & domain expiry dates checked
            Telegram alerts & off-server backups verified
            Firewall Guard applied & confirmed via Safe Mode

### API Route Families

Routes are registered in `internal/api/api.go`: `/api/setup/*`, `/api/servers/*`, `/api/tunnels/*`, `/api/cloudflare/expiry`, `/api/storage-box/*`, `/api/outbound/*`, `/api/monitors/*`, `/api/backup/*`, and `/api/guard/*`.

### Build from Source

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o mcontrol .
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o mcontrol-agent ./cmd/mcontrol-agent
./gradlew assembleRelease
```
