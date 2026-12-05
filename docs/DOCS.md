# MControl Complete Engineering Documentation (v1.0.4.14 Beta — 31 Chapters)


---

## 1. Architecture, File Layout & Versioning Policy

*Complete engineering reference for MControl v1.0.4.14: central control plane architecture, systemd units, SQLite storage layout, disk paths, and 4-segment Stable/Beta versioning.*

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

MControl enforces deterministic 4-segment versioning in `version.IsBeta()`, `release.yml`, and `android-apk.yml`: any build where the 4th segment `W > 0` (e.g. `1.0.4.14`, `1.0.4.14`) automatically publishes to the rolling **Beta (`beta-latest`)** channel; incrementing segments 1–3 with `W = 0` (e.g. `1.0.5`) publishes an official **Stable** release.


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

> > **Tip**
> >`SHA-256 mismatch` aborts the update: try another source.


---

## 4. Quick Start: From Install to First Stable Tunnel in 10 Steps

*A hands-on, step-by-step path for newcomers; every step ends with a verification criterion.*

> > **Recommended path for newcomers**
> >A linear, testable path: every step has a **verification criterion**. If it fails, stop and open the Troubleshooting chapter.

### 0. Before you start
- One **Master** host (Ubuntu 20.04/22.04/24.04 or Debian 11/12, 1 vCPU, 512MB RAM).
- One **Iran** and one **Foreign** node reachable over SSH.
- Decide whether the Master is in Iran (use the ParsPack mirror, enable Outbound if needed) or abroad.

### 1. Ten steps to the first stable tunnel

1. **Install Master** with the one-liner for your location. *Verify:* `systemctl is-active mcontrol` returns `active`.
2. **Harden:** 14-char password, random Web Path, then HTTPS and 2FA. *Verify:* site root returns `404`.
3. **Add the Iran node:** Servers ➔ + Add server (role `Iran`) ➔ Test ➔ Save.
4. **Add the Foreign node** the same way; choose **Via Master Outbound** if direct SSH from an Iran Master is unreliable.
5. **Pair Peer Agent** on both. *Verify:* Agent online with live CPU/RAM.
6. **Install engines** via the `ⓘ` popover (Update / Fresh Install). *Verify:* Engines 5/5, Prerequisites 6/6.
7. **Pick a protocol** — run **MSmart** when unsure.
8. **Create the tunnel** after **Check Ports**. *Verify:* `CONNECTED` with live RTT.
9. **Verify real traffic:** CONNECTED alone is not proof. Confirm the destination service listens on the forward port; run **PMTU Measure & Apply** on GRE/IP6GRE/WireGuard.
10. **Monitor & back up:** add a Tunnel monitor, Telegram bot, scheduled backup, and keep one copy off the Master.
> > **Done**
> >Then complete the 10-point Production Checklist. Apply firewall rules only in **Safe Mode**.


---

## 5. Overview Dashboard, Telemetry & Master Toolbox

*Live Master telemetry, 24h/7d SQLite metric snapshots, Incident Timeline, and exact behavior of every Master Controls utility.*

### 1. Master Control Strip & Toolbox

Provides panel renaming, **Android APK** shortcut, **Storage Box** access, click-to-copy IPv4/IPv6 badges, and Master disk telemetry. Inside **Master Controls**, run Speedtest, BBR/sysctl Tweak, safe `drop_caches` Clean RAM, MSmart, Storage Box, or Restart Panel.

### 2. 5-Minute SQLite Snapshots & Fleet Radar

`StartProMetricsDaemon` records 5-minute CPU, RAM, and Ping snapshots for 24h/7d charts alongside a real-time Incident Timeline and fleet-wide action buttons.


---

## 6. Servers, Peer Agent v4.1 & Live Replacement

*Detailed node onboarding (Direct/Outbound), Peer Agent v4.1 architecture with SSH fallback, Live Server Replace, OS rebuild recovery, and fleet organization.*

### 1. Node Onboarding & SSH Routing

Add nodes with password, SSH key, or encrypted Keychain profile. Set route to **Direct** or **Via Master Outbound (Xray)** whenever an Iran Master must manage Foreign nodes through `127.0.0.1:10808`.

### 2. Peer Agent v4.1 & Transparent SSH Fallback

Pairing deploys `mcontrol-agent.service` for encrypted, low-latency command execution. On any PeerExec timeout, MControl seamlessly falls back to SSH. The Peer Agent port is automatically guarded against tunnel port conflicts.

### 3. Live Replace & OS Rebuild Recovery

            - **Live Server Replace:** Changing an IP in Edit Server resets stale pins, updates linked Cloudflare/ArvanCloud `A`/`AAAA` records, and rebuilds attached tunnels.

            - **Rebuild Recovery:** Opening Server Setup on a reinstalled OS auto-surfaces **Rebuilt / Re-pair** to trust the new SSH host key, re-pair Peer Agent, and restore tunnels.


---

## 7. Static Bundle, 4-Tier Delivery & Safe Uninstall

*Deep dive into the ⓘ popover, pure-static musl Rathole/curl/unzip, ForceIPv4 APT hardening, atomic .mcnew binary swaps, and Remove Cores Only.*

### 1. Smart ⓘ Popover & Static Musl Binaries

Splits node software into **Engines & Cores (5/5)** (open by default) and **Prerequisites (6/6)** (auto-collapsed when 6/6 healthy, auto-expanded when action is required). `Rathole` (Rust 1.77.2 static musl), `curl`, and `unzip` ship with zero GLIBC/OpenSSL dependencies, and `APT` runs with `Acquire::ForceIPv4=true` and 8s HTTP timeouts so Iran servers never stall.

### 2. 4-Tier Delivery & Atomic Swaps

Cascades automatically through Regional Primary → Alternate Remote → Master HTTP Cache → Direct SSH/Peer push. Binaries are staged to `.mcnew` and swapped via `mv -f` to eliminate `ETXTBSY`, then validated for ELF headers and exit codes.

### 3. Fresh Install vs Remove Cores Only vs Uninstall All

**Remove Cores Only** (`uninstall_cores`) deletes only checked core binaries while preserving every tunnel service and firewall rule. **Fresh Install** force-refreshes Master Cache, reinstalls all binaries, and restarts active tunnels.


---

## 8. Multi-Engine Tunnels, Mixed IP & Anti-Flap

*Complete Engine/Transport matrix, mixed IPv4/IPv6 IPV6_V6ONLY internals, 409 port conflict & management port guards, isolated protocol testing, and 25s anti-flap probing.*

### 1. Mixed IPv4/IPv6 (`v64` / `v46`) Internals

Control carriers bind over IPv4 (`0.0.0.0 ⇄ iranV4`) to prevent Linux `IPV6_V6ONLY` refusals while binding or forwarding service ports on `[::]` / `[::1]` per direction.

### 2. Port Conflict (409) & Management Port Guards

Pre-deploy checks combine SQLite state with live `ss -tulnp` sockets to prevent `409 Conflict` collisions, and strictly block overwriting SSH or Peer Agent ports.

### 3. 25s Live Checker & 2-Strike Anti-Flap Hysteresis

`StartTunnelLiveChecker` probes active Iran nodes every 25s using fast 2-packet pings (`-c 2 -i 0.15 -W 1`) and real incoming RX-byte checks (rejecting TX-only blackholes). `tunFailStreak` requires 2 consecutive probe failures before flipping to disconnected unless `systemd` explicitly reports `service stopped`.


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

1. Heavy DPI? Yes ➔ WSS/TLS or MUX. No ➔ next.
2. IP 47/4 or UDP open and MTU tunable? Yes ➔ kernel tunnel. No ➔ next.
3. Constrained resources? Yes ➔ Rathole. No ➔ Backhaul `TCP`/`TLS`.
4. Always validate for 24h with a Tunnel monitor and MSmart; switch if quality drops.
> > **Rule of thumb**
> >A 5-minute MSmart benchmark on the real server pair beats hours of guesswork.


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

## 11. Smart Tunnel, Multi-Hop, PMTU & MikroTik

*Data-driven protocol selection via MSmart Benchmark, Multi-Hop relay chaining, Path MTU discovery, Free Port Finder, and MikroTik RouterOS script generation.*

### 1. MSmart Benchmark & Multi-Hop

Benchmarks candidate protocols for real RTT, packet loss, and stability with optional Watchdog Auto-Switch. **Multi-Hop** chains `Entry ➔ Relay ➔ Exit` when direct international routes degrade.

### 2. PMTU, Free Port Finder, MikroTik & Adopt

**PMTU Measure & Apply** eliminates fragmentation-induced TLS stalls on GRE/IP6GRE/WireGuard. **MikroTik Script** outputs ready-to-paste RouterOS GRE/IP6GRE configs, and **Adopt** discovers existing MControl tunnels for 1-click import or server-side removal.


---

## 12. Cloudflare & ArvanCloud API, Replacement & Expiry

*Exact Cloudflare & ArvanCloud API token creation, 3 domain IP replacement workflows, Smart DNS Auto-Failover, and the RDAP/WHOIS expiry engine.*

### 1. Cloudflare & ArvanCloud API Setup

            - **Cloudflare:** Profile → API Tokens → Create Token → **Edit zone DNS** template → `Include ➔ All zones`. Also supports Global API Key and routing via Master Outbound.

            - **ArvanCloud:** Profile → API Keys → Create New Key with **DNS / CDN** scope (auto-normalizes `Apikey ` prefix).

### 2. Domain IP Replacement & Smart Failover

Automatically rewrite linked `A`/`AAAA` records during **Edit Server ➔ Replace**, run bulk Proxy/Delete actions, or automate Primary/Backup switching with **Smart DNS Auto-Failover**.

### 3. RDAP / WHOIS Domain Expiry Engine

`GET /api/cloudflare/expiry` checks all synced zones concurrently via RDAP and TCP port-43 WHOIS (prioritizing `whois.nic.ir` for `.ir`), caches for 12h, and alerts at **≤60d (Yellow)** and **≤30d / Expired (Red)**.


---

## 13. Uptime Monitor, Auto-Heal & Public Status Page

*Configure HTTP/HTTPS, TCP, Ping, DNS, and Tunnel monitors with multi-node probing, Auto-Heal recovery, and a themed Public Status Page.*

### 1. Multi-Protocol & Multi-Vantage Monitoring

Supports HTTP/HTTPS (with SSL expiry threshold), TCP, ICMP Ping, DNS, and bulk-imported Tunnels. Choose Master, Iran, or Foreign nodes as the probe origin.

### 2. Pause Toggle, Auto-Heal & Status Page

Toggle individual monitors on/off during maintenance, enable Auto-Heal restarts, configure independent Uptime Telegram alerts + Daily Summary, and publish a themed Public Status Page.


---

## 14. Master Outbound (Xray-core 26+) & Load Balancing

*Isolated 127.0.0.1:10808 SOCKS5 architecture, Xray-core 26+ Load-Balancing internals, automatic Trojan TLS enforcement, and live Active Outbound banner.*

### 1. Isolated `mcontrol-outbound.service` Internals

Writes `/etc/mcontrol/xray-outbound.json` (`0600`), validates via `xray run -test`, and listens strictly on `127.0.0.1:10808`. Public `trojan://` URIs without TLS are auto-upgraded to TLS to satisfy Xray-core 26+ validation.

### 2. Xray-core 26+ Load-Balancing Behavior

`leastPing` uses `observatory` (`probeURL` + `fallbackTag: proxy-0`), `leastLoad` uses `burstObservatory` (3-sample), and `roundRobin`/`random` deliberately omit `observatory` so balancing works immediately even when probe endpoints are blocked. UI toggle/strategy/node edits auto-persist and reload Xray.

### ۴. Generated JSON Structure in `/etc/mcontrol/xray-outbound.json`

```bash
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

## 15. Master Storage Box, Split Broadcast Terminal & SFTP

*Technical guide to Master Storage Box (chunked atomic push & 0600 key perms), WebSocket multi-tab Split Broadcast terminal, SFTP archive downloads, and S2S Copy.*

### 1. Master Storage Box Internals

Files live in `/var/lib/mcontrol/cache/storage-box/` (50MB upload / 25MB push limit). Pushing runs across up to 6 servers concurrently using 36KB base64 chunks staged to `.mcpush.tmp` and swapped atomically via `mv -f`. Private keys (`.key`/`.pem`/`privkey*`) receive `0600` permissions automatically; `server_id=0` copies locally on Master.

### 2. WebSocket Terminal, Split Broadcast & SFTP

Uses one-time WebSocket tickets, supports Quick Connect, draggable Split panes with simultaneous Broadcast input, AES-256 SSH Keychain profiles, SFTP folder `.tar.gz` downloads, and direct Server-to-Server Copy.


---

## 16. Telegram Bot, Scheduler, Fleet Exec & Activity Center

*Configure Telegram Bot (DM & Forum Topics), scheduled encrypted backups, Cron Scheduler, parallel Fleet Exec, Audit Log, and Activity Center.*

### 1. Telegram Bot & Independent Uptime Channel

Store encrypted Bot Token, Chat ID (`-100...` for supergroups), and optional Topic ID under **Settings ➔ Telegram Bot**. Schedule automated database backups and optionally configure a separate bot/topic for Uptime & SSL alerts.

### 2. Scheduler, Fleet Exec, Audit Log & Activity Center

Automate cron jobs, run saved Script Vault payloads across fleets, audit administrative changes, and monitor background jobs in the flicker-free Activity Center (auto-closes 1.5s after the last active task completes).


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

## 18. Firewall Guard (Safe Mode), Port Manager & Hardening

*Automatic Safe Mode rollback architecture preventing SSH lockout, live socket/systemd inspection, Master IP Lock, and full panel hardening.*

### 1. Safe Mode Rollback Architecture

Always follow **Scan → Verify Allowlist (SSH + Peer + Tunnels) → Apply (Safe Mode ON) → Test fresh SSH session → Confirm**. If unconfirmed, rules automatically roll back to prevent lockout.

### 2. Defense-in-Depth Stack

Combines Master IP Lock, live Port & Service Manager, AES-256 encrypted secrets at rest, TOTP 2FA, hidden Web Path, and native TLS.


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

1. Point the panel domain at the Master and keep port 80 free.
2. **Settings ➔ General ➔ Domain SSL** ➔ enter domain + email ➔ Issue (defaults to `admin@domain`).
3. Missing `certbot` is installed via apt/dnf/yum; certs land in `/var/lib/mcontrol/tls.crt`/`tls.key`.
4. Manual: drop both files and restart. Remove with `DELETE /api/settings/tls` or CLI option 9.
### 4. Audit log

Every administrative request is recorded (user, method, path, note) and exposed at `/api/audit`.

### 5. Tenants

Create with username, password, `max_servers`, `max_tunnels`, `max_monitors` and expiry days; update/disable/delete later. Each tenant has its own SQLite DB and a `tenant:` token; SuperAdmin can Impersonate (the impersonator is recorded in the token).

> > **Recommendation**
> >Give teammates Viewer/Operator and keep SuperAdmin behind Web Path + 2FA + HTTPS.


---

## 20. Licensing (MLicense), Limits & Pro Features

*Feature flags, free/trial policy, activation/sync, lock behavior and Owner Hub.*

> > **Summary**
> >MControl ships an MLicense system that can cap servers/tunnels/monitors and gate Pro modules. Exact plan values come from the license server and may change.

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

1. Enter the token and press **Activate**.
2. **Sync** pulls status/renewal (also periodic).
3. Token removal is blocked while the panel is locked or tunnels are cut; enter a valid renewal token instead.
> > **Lock**
> >After expiry and grace, the panel may lock or tunnels may be cut. Sync early and keep an off-Master backup.

### 4. Owner Hub

`web/owner-hub.html` is the license owner console; `/api/license/owner/rpc` works only on servers where it is enabled.


---

## 21. Cloud Datacenters, Pro Tools & Multi-Tenant SaaS

*Hetzner, DigitalOcean, Linode & OVH orchestration, Topology Map, Reachability Matrix, Edge IP Scanner, and Multi-Tenant SaaS isolation.*

### 1. Datacenter APIs & Pro Fleet Suite

Provision and import Hetzner, DigitalOcean, Linode, and OVH nodes (optionally via Master Outbound), visualize links in **Topology Map**, measure Iran-to-Foreign latency in **Reachability Matrix**, scan CDN IPs with **Clean Edge IP Scanner**, and roll out agents via **Canary Rollout**.

### 2. Multi-Tenant SaaS Isolation

Each tenant operates on an isolated SQLite database with strict server/tunnel quotas and hidden host-level system controls, managed by SuperAdmin via **Owner Hub** with 1-click Impersonation.


---

## 22. Backup/Restore, Unified UI, Android APK & Updates

*Full/selective backup & pre-restore Inspect, single-file unified MDesign UI, per-section Help buttons, PWA cache, Android APK, and online/offline updates.*

### 1. Backup & Mandatory Pre-Restore Inspect

Export full or selective backups under **Settings ➔ Profiles & Backup** and always run **Inspect** (`/api/backup/inspect`) before restoring. Outbound and Monitors reconcile automatically after restore.

### 2. Unified MDesign UI, Android APK & Updates

Legacy Classic UI is removed in favor of a single unified `web/index.html` (with minimal SVG iconography, `:where(.btn)` safety net, and per-section contextual **Help** buttons) plus lightweight `simple.html`, native **Android APK**, and online/offline panel updates.


---

## 23. UI Guide: Modes, Themes, Shortcuts & Mobile

*Advanced vs Simple UI, six themes, Ctrl+K, custom docs link, PWA and Android app.*

### 1. Two interfaces: Advanced and Simple

| UI | File | Best for |
| --- | --- | --- |
| Advanced (MDesign) | `web/index.html` | Full fleet, tunnels, DNS, security, Pro tools |
| Simple | `web/simple.html` | Everyday tasks on a lighter page |

The mode is persisted server-side (`/api/ui/mode`); legacy paths such as `/advanced-2.html` redirect automatically.

### 2. Themes

Six built-in themes: `termius`, `amoled`, `dracula`, `nord`, `monokai`, `matrix`. The choice is stored server-side (`/api/ui/theme`) so it follows you across devices; the Public Status Page has its own light/dark theme.

### 3. Shortcuts

| Action | How |
| --- | --- |
| Command palette | `Ctrl + K` (`⌘ + K` on macOS) |
| Section docs | **Help** button in each tab, or “Open Documentation” in the palette |
| Search these docs | `Ctrl + K` on this site |
| See UI changes after an update | `Ctrl + Shift + R` (PWA cache) |

### 4. Pointing Help to your own docs domain

```bash
localStorage.setItem('mc_docs_url', 'https://docs.yourdomain.com')
```

### 5. Mobile

Install as a PWA (iOS shows an animated Add-to-Home-Screen guide) or use the Android APK for background outage alerts and a mobile terminal.


---

## 24. GitHub Pages Deployment & ParsPack Custom Domain

*GitHub Actions Pages workflow, avoiding duplicate artifact errors, ParsPack/Cloudflare DNS records, TLS issuance, and linking your custom docs URL inside MControl.*

### 1. GitHub Actions Deployment

Set **Settings ➔ Pages ➔ Source** to **GitHub Actions**. If a deployment fails transiently, trigger a fresh run via **Actions ➔ Run workflow** instead of Re-run to avoid `Multiple artifacts named "github-pages"`.

### 2. ParsPack / Cloudflare DNS & Persistent CNAME

Point `CNAME docs ➔ htzserv.github.io` (or the 4 GitHub Pages `A` records for apex), set Actions Variable `DOCS_CUSTOM_DOMAIN`, wait for **Enforce HTTPS** with CDN proxy off, then optionally re-enable CDN in SSL Full mode.


---

## 25. Real-World Production Recipes & Blueprints

*4 battle-tested operational blueprints: Iran Master + Outbound, Zero-Downtime Filtered IP Migration, MikroTik-to-Hetzner IPv6 GRE + PMTU, and Storage Box SSL rollout.*

### Recipe 1: Iran Master + Foreign Nodes via Outbound

Install with `--mirror --full`, configure 2+ Outbound nodes in **Load Balance** mode with GitHub/Telegram/Foreign/Cloudflare checked, onboard Iran nodes as **Direct** and Foreign nodes as **Outbound**, and pair Peer Agent v4.1.

### Recipe 2: Filtered IP Migration (Live Replace)

Open **Servers ➔ Edit** on the affected node, enter the replacement IP, check **Update Domains** + **Rebuild Tunnels**, and let MControl migrate DNS records and rebuild all attached tunnels automatically.

### Recipe 3: MikroTik-to-Hetzner IPv6 GRE + PMTU

Generate the RouterOS script from the Tunnels toolbar (including `clamp-tcp-mss`), verify ping, and run **PMTU Measure & Apply** to eliminate fragmentation stalls.

### Recipe 4: Fleet-Wide SSL Distribution via Storage Box

Upload `fullchain.pem` & `privkey.pem` once to **Master Storage Box**, select your target fleet, and push atomically to `/root` with automatic `0600` permissions on private keys.


---

## 26. Operational Runbooks & Command Cheat-Sheet

*Ready procedures for IP change, rebuild recovery, panel migration, safe firewall and offline updates.*

> > **Before any runbook**
> >Take a full backup (**Settings ➔ Profiles & Backup**) and keep a copy off the Master.

### 1. Change a node IP with minimal downtime

1. **Edit Server** ➔ enter the new IP.
2. Enable **Reset pins**, **Update Domains**, **Rebuild Tunnels** and run Replace.
3. *Verify:* A/AAAA updated, tunnels CONNECTED, monitors green.
### 2. Recover a node after OS reinstall

1. Open **Server Setup** and use **Rebuilt / Re-pair**.
2. Enter the new password and trust the new SSH key; Peer Agent re-pairs.
3. Run **Fresh Install**; tunnels are restored.
### 3. Move the whole panel to a new Master

1. Take a full backup on the old Master.
2. Install the same channel on the new Master.
3. Run **Inspect** on the backup file first.
4. Restore; Outbound and Monitors reconcile automatically. Re-test SSL and Telegram.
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

*Root-cause diagnostics and exact fixes for the 12 real-world operational issues across systemd, SSH, Peer Agent, Rathole, APT, tunnels, Xray 26+, DNS, and PWA cache.*

### 1. Panel / SSH / Peer Agent

Inspect `journalctl -u mcontrol -n 50` and `ss -tulnp`. Use **Outbound** route for Iran-to-Foreign SSH, and **Server Setup ➔ Rebuilt / Re-pair** after OS reinstalls.

### 2. Engines, Tunnels, Outbound & PWA Cache

Run **Actions ➔ Bundle** (`force: true`) + **Fresh Install** for static musl Rathole. Use **Free Port Finder** for `409 Conflict`, **PMTU** for GRE/WG TLS stalls, `roundRobin` if `probeURL` is unreachable, and `Ctrl + Shift + R` for PWA cache refreshes.

### ۷. Diagnostic One-Liners Toolkit

```bash
# بررسی تمام پورت‌های در حال شنود (تشخیص تداخل 409)
ss -tulnp | sort -k5

# بررسی وضعیت تمام تانل‌های MControl روی سرور
systemctl list-units 'mcontrol-tun-*.service' --all --no-pager

# تست مسیر و پکت‌لاس بین سرور ایران و خارج
mtr -rwzc 20 <FOREIGN_IP>

# تست سریع MTU مسیر (برای GRE/IP6GRE/WireGuard)
ping -M do -s 1372 -c 3 <FOREIGN_IP>

# بررسی لاگ‌های زنده اوتباند و مستر
journalctl -u mcontrol -u mcontrol-outbound -f -n 60
```


---

## 28. Frequently Asked Questions

*Short, precise answers to ten common questions.*

### Do I need to install the panel on managed nodes?

No. Only the Master runs the panel; nodes run engine binaries and optionally `mcontrol-agent`.

### What if the Peer Agent goes offline?

The panel transparently falls back to SSH; only latency increases.

### Stable vs Beta?

A zero 4th segment (e.g. `1.0.5`) is Stable; a non-zero one (e.g. `1.0.4.14`) ships on `beta-latest`.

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

## 30. Production Checklist, API Reference & CI/CD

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


---

## 31. Complete API Inventory (217 routes)

*Every route registered in source, grouped by module.*

> > **Complete auto-generated inventory**
> >Generated from every `HandleFunc` registration in source: **217** routes. Routes are not a stability promise.

### /api/agents (1)

| Method | Path |
| --- | --- |
| `POST` | `/api/agents/canary-rollout` |

### /api/audit (1)

| Method | Path |
| --- | --- |
| `GET` | `/api/audit` |

### /api/backup (3)

| Method | Path |
| --- | --- |
| `GET` | `/api/backup/db` |
| `POST` | `/api/backup/inspect` |
| `POST` | `/api/backup/restore` |

### /api/cache (3)

| Method | Path |
| --- | --- |
| `POST` | `/api/cache/delete` |
| `GET` | `/api/cache/list` |
| `POST` | `/api/cache/upload` |

### /api/cloudflare (9)

| Method | Path |
| --- | --- |
| `POST` | `/api/cloudflare/bulk-delete` |
| `POST` | `/api/cloudflare/bulk-proxy` |
| `GET` | `/api/cloudflare/expiry` |
| `DELETE` | `/api/cloudflare/record` |
| `POST` | `/api/cloudflare/record` |
| `PUT` | `/api/cloudflare/record` |
| `POST` | `/api/cloudflare/save` |
| `GET` | `/api/cloudflare/status` |
| `POST` | `/api/cloudflare/sync` |

### /api/custom (1)

| Method | Path |
| --- | --- |
| `GET` | `/api/custom/ws-term` |

### /api/datacenters (7)

| Method | Path |
| --- | --- |
| `POST` | `/api/datacenters/action` |
| `POST` | `/api/datacenters/config` |
| `POST` | `/api/datacenters/create` |
| `POST` | `/api/datacenters/import` |
| `GET` | `/api/datacenters/options` |
| `GET` | `/api/datacenters/servers` |
| `GET` | `/api/datacenters/status` |

### /api/files (1)

| Method | Path |
| --- | --- |
| `POST` | `/api/files/copy-between` |

### /api/fleet (1)

| Method | Path |
| --- | --- |
| `POST` | `/api/fleet/exec` |

### /api/license (5)

| Method | Path |
| --- | --- |
| `POST` | `/api/license/activate` |
| `POST` | `/api/license/clear` |
| `POST` | `/api/license/owner/rpc` |
| `GET` | `/api/license/status` |
| `POST` | `/api/license/sync` |

### /api/local (12)

| Method | Path |
| --- | --- |
| `POST` | `/api/local/clean-cache` |
| `POST` | `/api/local/exec` |
| `POST` | `/api/local/files` |
| `GET` | `/api/local/files/download` |
| `POST` | `/api/local/files/upload` |
| `GET` | `/api/local/logs` |
| `POST` | `/api/local/restart` |
| `POST` | `/api/local/speedtest` |
| `GET` | `/api/local/stats` |
| `POST` | `/api/local/tweak` |
| `GET` | `/api/local/tweak/status` |
| `GET` | `/api/local/ws-term` |

### /api/login (1)

| Method | Path |
| --- | --- |
| `POST` | `/api/login` |

### /api/logout (1)

| Method | Path |
| --- | --- |
| `POST` | `/api/logout` |

### /api/monitors (10)

| Method | Path |
| --- | --- |
| `GET` | `/api/monitors` |
| `POST` | `/api/monitors` |
| `GET` | `/api/monitors/config` |
| `POST` | `/api/monitors/config` |
| `POST` | `/api/monitors/import` |
| `GET` | `/api/monitors/incidents` |
| `POST` | `/api/monitors/test-notify` |
| `DELETE` | `/api/monitors/{id}` |
| `PUT` | `/api/monitors/{id}` |
| `POST` | `/api/monitors/{id}/check` |

### /api/ops (2)

| Method | Path |
| --- | --- |
| `GET` | `/api/ops/automation` |
| `POST` | `/api/ops/automation` |

### /api/outbound (8)

| Method | Path |
| --- | --- |
| `POST` | `/api/outbound/install` |
| `GET` | `/api/outbound/logs` |
| `POST` | `/api/outbound/realdelay` |
| `POST` | `/api/outbound/save` |
| `GET` | `/api/outbound/status` |
| `POST` | `/api/outbound/stop` |
| `POST` | `/api/outbound/sub/fetch` |
| `POST` | `/api/outbound/test` |

### /api/password (1)

| Method | Path |
| --- | --- |
| `POST` | `/api/password` |

### /api/pro (14)

| Method | Path |
| --- | --- |
| `POST` | `/api/pro/edge-scan` |
| `POST` | `/api/pro/failover/test` |
| `POST` | `/api/pro/matrix` |
| `GET` | `/api/pro/metrics` |
| `POST` | `/api/pro/panel-sync` |
| `GET` | `/api/pro/quotas` |
| `POST` | `/api/pro/quotas` |
| `DELETE` | `/api/pro/scripts` |
| `GET` | `/api/pro/scripts` |
| `POST` | `/api/pro/scripts` |
| `POST` | `/api/pro/ssl-sync` |
| `GET` | `/api/pro/tags` |
| `POST` | `/api/pro/tags` |
| `GET` | `/api/pro/topology` |

### /api/profiles (8)

| Method | Path |
| --- | --- |
| `GET` | `/api/profiles/ports` |
| `POST` | `/api/profiles/ports` |
| `DELETE` | `/api/profiles/ports/{id}` |
| `PUT` | `/api/profiles/ports/{id}` |
| `GET` | `/api/profiles/ssh` |
| `POST` | `/api/profiles/ssh` |
| `DELETE` | `/api/profiles/ssh/{id}` |
| `PUT` | `/api/profiles/ssh/{id}` |

### /api/scheduler (3)

| Method | Path |
| --- | --- |
| `DELETE` | `/api/scheduler` |
| `GET` | `/api/scheduler` |
| `POST` | `/api/scheduler` |

### /api/servers (52)

| Method | Path |
| --- | --- |
| `GET` | `/api/servers` |
| `POST` | `/api/servers` |
| `GET` | `/api/servers/binaries-status` |
| `POST` | `/api/servers/ping-all` |
| `POST` | `/api/servers/probe-all` |
| `GET` | `/api/servers/resolve-ipv6` |
| `POST` | `/api/servers/test` |
| `DELETE` | `/api/servers/{id}` |
| `PUT` | `/api/servers/{id}` |
| `POST` | `/api/servers/{id}/agent/rotate-key` |
| `POST` | `/api/servers/{id}/agent/update` |
| `POST` | `/api/servers/{id}/exec` |
| `POST` | `/api/servers/{id}/files` |
| `GET` | `/api/servers/{id}/files/download` |
| `POST` | `/api/servers/{id}/files/upload` |
| `POST` | `/api/servers/{id}/firewall` |
| `POST` | `/api/servers/{id}/firewall/confirm` |
| `POST` | `/api/servers/{id}/fw/lock-master` |
| `POST` | `/api/servers/{id}/geo` |
| `POST` | `/api/servers/{id}/guard/apply` |
| `POST` | `/api/servers/{id}/guard/confirm` |
| `POST` | `/api/servers/{id}/guard/disable` |
| `POST` | `/api/servers/{id}/guard/scan` |
| `POST` | `/api/servers/{id}/hostkey/reset` |
| `POST` | `/api/servers/{id}/iran-check` |
| `POST` | `/api/servers/{id}/mcontrol/adopt` |
| `POST` | `/api/servers/{id}/mcontrol/delete` |
| `GET` | `/api/servers/{id}/mcontrol/scan` |
| `POST` | `/api/servers/{id}/outbound` |
| `POST` | `/api/servers/{id}/pair` |
| `POST` | `/api/servers/{id}/ping` |
| `GET` | `/api/servers/{id}/ports` |
| `POST` | `/api/servers/{id}/ports/kill` |
| `POST` | `/api/servers/{id}/probe` |
| `POST` | `/api/servers/{id}/rebuild-recover` |
| `POST` | `/api/servers/{id}/replace` |
| `GET` | `/api/servers/{id}/replace/live` |
| `POST` | `/api/servers/{id}/replace/live` |
| `POST` | `/api/servers/{id}/service` |
| `GET` | `/api/servers/{id}/services` |
| `POST` | `/api/servers/{id}/services` |
| `GET` | `/api/servers/{id}/setup/live` |
| `POST` | `/api/servers/{id}/setup/live` |
| `POST` | `/api/servers/{id}/setup/run` |
| `GET` | `/api/servers/{id}/setup/status` |
| `POST` | `/api/servers/{id}/speedtest` |
| `GET` | `/api/servers/{id}/term-auth` |
| `POST` | `/api/servers/{id}/term-auth` |
| `POST` | `/api/servers/{id}/tweak` |
| `GET` | `/api/servers/{id}/tweak/status` |
| `POST` | `/api/servers/{id}/unpair` |
| `GET` | `/api/servers/{id}/ws-term` |

### /api/settings (10)

| Method | Path |
| --- | --- |
| `GET` | `/api/settings` |
| `POST` | `/api/settings` |
| `POST` | `/api/settings/address` |
| `POST` | `/api/settings/defaults` |
| `POST` | `/api/settings/panel-name` |
| `POST` | `/api/settings/security` |
| `DELETE` | `/api/settings/tls` |
| `GET` | `/api/settings/tls` |
| `POST` | `/api/settings/tls` |
| `POST` | `/api/settings/tls/acme` |

### /api/setup (4)

| Method | Path |
| --- | --- |
| `GET` | `/api/setup/bundle-manifest` |
| `POST` | `/api/setup/complete` |
| `GET` | `/api/setup/status` |
| `POST` | `/api/setup/sync-master` |

### /api/storage-box (5)

| Method | Path |
| --- | --- |
| `GET` | `/api/storage-box/download` |
| `DELETE` | `/api/storage-box/file` |
| `GET` | `/api/storage-box/list` |
| `POST` | `/api/storage-box/push` |
| `POST` | `/api/storage-box/upload` |

### /api/telegram (4)

| Method | Path |
| --- | --- |
| `POST` | `/api/telegram/backup` |
| `POST` | `/api/telegram/save` |
| `GET` | `/api/telegram/status` |
| `POST` | `/api/telegram/test` |

### /api/tunnels (31)

| Method | Path |
| --- | --- |
| `GET` | `/api/tunnels` |
| `POST` | `/api/tunnels` |
| `POST` | `/api/tunnels/benchmark` |
| `POST` | `/api/tunnels/benchmark/clear` |
| `GET` | `/api/tunnels/benchmark/history` |
| `GET` | `/api/tunnels/benchmark/status` |
| `POST` | `/api/tunnels/benchmark/stop` |
| `POST` | `/api/tunnels/check-ports` |
| `GET` | `/api/tunnels/free-port` |
| `POST` | `/api/tunnels/linktest` |
| `GET` | `/api/tunnels/live-pings` |
| `POST` | `/api/tunnels/msmart-test` |
| `POST` | `/api/tunnels/multihop` |
| `POST` | `/api/tunnels/pair-ping` |
| `POST` | `/api/tunnels/ping8` |
| `GET` | `/api/tunnels/smart/autofailover` |
| `POST` | `/api/tunnels/smart/autofailover` |
| `POST` | `/api/tunnels/smart/start` |
| `GET` | `/api/tunnels/smart/status` |
| `POST` | `/api/tunnels/smart/stop` |
| `DELETE` | `/api/tunnels/{id}` |
| `PUT` | `/api/tunnels/{id}` |
| `POST` | `/api/tunnels/{id}/action` |
| `POST` | `/api/tunnels/{id}/confirm` |
| `GET` | `/api/tunnels/{id}/metrics` |
| `GET` | `/api/tunnels/{id}/mikrotik` |
| `POST` | `/api/tunnels/{id}/pmtu` |
| `POST` | `/api/tunnels/{id}/rotate-port` |
| `POST` | `/api/tunnels/{id}/speedtest` |
| `POST` | `/api/tunnels/{id}/test-protocol` |
| `POST` | `/api/tunnels/{id}/traffic/reset` |

### /api/ui (10)

| Method | Path |
| --- | --- |
| `GET` | `/api/ui/mode` |
| `POST` | `/api/ui/mode` |
| `GET` | `/api/ui/nav-tabs` |
| `POST` | `/api/ui/nav-tabs` |
| `GET` | `/api/ui/server-groups` |
| `POST` | `/api/ui/server-groups` |
| `GET` | `/api/ui/tab-prefs` |
| `POST` | `/api/ui/tab-prefs` |
| `GET` | `/api/ui/theme` |
| `POST` | `/api/ui/theme` |

### /api/update (4)

| Method | Path |
| --- | --- |
| `GET` | `/api/update/check` |
| `POST` | `/api/update/remote` |
| `GET` | `/api/update/status` |
| `POST` | `/api/update/upload` |

### /api/users (2)

| Method | Path |
| --- | --- |
| `GET` | `/api/users/viewer` |
| `POST` | `/api/users/viewer` |

### /api/ws-custom-ticket (1)

| Method | Path |
| --- | --- |
| `POST` | `/api/ws-custom-ticket` |

### /api/ws-term (1)

| Method | Path |
| --- | --- |
| `POST` | `/api/ws-term/close` |

### /api/ws-ticket (1)

| Method | Path |
| --- | --- |
| `POST` | `/api/ws-ticket` |
