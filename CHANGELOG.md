## v1.2.4.2 — Auto Mobile WebApp, Domain Category Grouping, Engine Setup & Proto-Test Port Fix

### Mobile WebApp & Browser Routing (`main.go`, `web/simple.html`, `web/index.html`)
- **Automatic Mobile WebApp in Mobile Browsers (`main.go`):** Opening MControl on mobile Chrome/Safari/Firefox automatically serves the Mobile WebApp (`simple.html`) with proper `Vary` headers, while explicit mode switching (`نسخه دسکتاپ` / `Web App`) is remembered cleanly via `mc_ui_explicit`.
- **WebApp Engine Installation & Server Controls (`web/simple.html`):** Added prominent **Install Engines** (`نصب موتورها`) toolbar button, quick 1-tap engine icon on every collapsed server card, fleet bundle install/update (without wiping settings), **Clean Tunnel Interfaces** button per server, full 8 engines + 6 prerequisites in the server setup modal, live single-engine/prereq installs via `/setup/live`, and accurate version checks for `paqet (static)` and `rathole`.
- **WebApp Domain Category & Zone Grouping (`web/simple.html`):** Replaced the flat 60-record list with provider filter chips (`All` / `Cloudflare` / `ArvanCloud`), live search, record type filter (`A`, `AAAA`, `CNAME`, `TXT`), Expand/Collapse All, and collapsible per-domain category cards with matched-server badges and quick `+` add-record buttons.
- **WebApp MPulse Direct Parity & UI Polish (`web/simple.html`, `web/index.html`):** Added `M6TO4`, `MTCPMUX`, `MWSSMUX`, `MGRPCMUX`, and `MSTEALTH` direct modes with matching colors/labels; fixed narrow-screen header wrapping in WebApp and row/dock overlap in Desktop batch clean-install modals.

### Tunnel Modal & Protocol Test Reliability (`internal/api/tunnels.go`, `internal/api/route_doctor.go`, `web/index.html`)
- **Eliminated `bind: address already in use` in Protocol & Route Tests:** Moved ephemeral test ports out of Linux's default `32768–60999` outbound ephemeral range (`21200–30999`), added live parallel busy-port probing + DB tunnel-port exclusion, pre-stopped stale test units, and added transparent automatic retry on rare bind races.
- **Cleaned Edit Tunnel Modal (`web/index.html`):** Removed the redundant amber `Protocol changed` warning banner.
- **PWA Cache:** Bumped Service Worker cache to `mcontrol-pwa-v380`.

## v1.2.4.1 — Fix Reported Installed Version & Automatic Release ldflags Injection

### Hotfix
- **Fixed Installed Version Still Reporting `v1.2.3` (`internal/version/version.go`, `.github/workflows/release.yml`, `install.sh`, `mcontrol-cli.sh`, `web/*`):**
  - Updated `version.Current` (and all panel/CLI/doc version labels) to `1.2.4.1` so `v1.2.4.1` reports the accurate installed version and stops showing a false update prompt after upgrading.
  - Changed `version.Current` from `const` to `var` and injected `-X github.com/htzserv/MControl/internal/version.Current=${MC_VER}` directly in `release.yml` so compiled binaries can never drift from `VERSION` again.
  - Updated `release.yml` auto-release detection so new 4-segment hotfix tags (such as `v1.2.4.1`) publish cleanly as official releases whenever the tag does not yet exist.
- **PWA Cache:** Bumped Service Worker cache to `mcontrol-pwa-v377`.

## v1.2.4 — Universal Paqet v3.12.9 + Static Fallback, MPulse v2.0.4 Direct MUX/6to4 & Twin-Bubble Route Test

### Universal Paqet Engine Installation & Core Upgrade (`internal/api/setup.go`, `internal/api/tunnels.go`, `.github/workflows/bundle.yml`)
- **Upgraded Primary Paqet Core to `behzadea12/Paqet-Tunnel-Manager` (`v3.12.9`)** with full UI & YAML support for all 11 ciphers (`aes-128-gcm`, `aes`, `aes-128`, `aes-192`, `salsa20`, `sm4`, `blowfish`, `twofish`, `xor`, `none`, `null`), `tcpbuf`/`udpbuf`, `conn`, TCP flags, FEC, IPv4/IPv6, and dual-compat `transport.key` + `transport.kcp.key`.
- **100% OS & Architecture Compatibility Across Old/New Linux Hosts:**
  - Automatically installs `libpcap0.8` / `libpcap0.8t64` / `libpcap` and creates the `libpcap.so.1 → libpcap.so.0.8` symlink + `ldconfig` on RHEL, AlmaLinux, Rocky, CentOS, and Fedora.
  - Bundles the 100% statically linked `paqet-static` (`hanselime/paqet`, zero GLIBC / zero libpcap dependency) inside both the offline `mcontrol-bundle-linux-{amd64,arm64}.tar.gz` archive and ParsPack / GitHub standalone mirrors; older hosts (Ubuntu 20.04, Debian 11, CentOS 8, Alpine) automatically fall back offline/in-Iran with a `/usr/local/etc/mc-paqet-static` marker so they display `v1.0.0-alpha.22 (static)` without entering an infinite upgrade loop.
  - Hardened binary runtime verification (`probe_bin_ver` and live setup jobs) to catch `GLIBC_` symbol mismatches (exit code `1`) and shared-library loader errors cleanly.

### MPulse v2.0.4 Direct Suite, MGRE/MXLAN Fixes & Native 6to4 (`internal/api/mpulse.go`, `internal/api/tunnels.go`, `web/index.html`)
- **Synced MPulse v2.0.4:** Restored reliable kernel **MGRE** and **MXLAN** (pure kernel default without forced IPsec ESP-in-UDP or GRE key mismatch, NAT private `local_addr` auto-detection, safe NIC-derived MTU, and `FORWARD`/`POSTROUTING` TCPMSS clamping) and added native **M6TO4** (`SIT + IP6GRE`).
- **Added Direct MUX Protocols (`MTCPMUX`, `MWSSMUX`, `MGRPCMUX`, `MSTEALTH`):** Full direct-mode encrypted multiplexed transports alongside Reverse protocols (`REV` suffix) with distinct multi-spectrum protocol badge colors across the tunnel list.
- **Synced EZTunnel v0.18.3 & Headless BackPack v2.2.0** with FEC tuning and resilient HTTP/1.1 + mirror-aware downloads.

### New Tunnel UX, Twin-Bubble Route & DPI Test & Server Setup Improvements (`web/index.html`, `internal/api/route_doctor.go`, `internal/api/setup.go`)
- **Segmented Engine Selector (`⇄ Reverse | → Direct` + `IPv4 | IPv6`):** Replaced the long engine dropdown with a clean Direction + IP Version segmented strip and compact per-direction engine menus.
- **Twin Side-Bubble Route & DPI Test:** Split fast inline **Ping** (with country flags and clean hiding of noisy `ICMP blocked` chips) from **Test Route**, which opens a twin side-bubble running 10 parallel live probes (Direct/Reverse TCP, UDP, GRE 47, 6to4/SIT 41, IPIP 4, IPv6 TCP, TLS/SNI, Iran NAT & NIC MTU, and Kernel Modules).
- **One-Click Clean Tunnel Interfaces & Custom Port Groups:** Added a dedicated **Clean Tunnel Interfaces** button on server cards (removes only tunnel interfaces/rules without touching system config), sorted Port Groups alphabetically (A–Z), added an inline prompt to save custom port sets as a new Port Group, and fixed **Install / Update Engines & Prerequisites** to also install missing prerequisites (`curl`, `unzip`, `jq`, `iperf3`, `speedtest`, `apt`).
- **PWA Cache:** Bumped Service Worker cache to `mcontrol-pwa-v376`.

## v1.2.3 — Emergency Self-Update Loop Fix, Xray 26.x Outbound Fix & Monitor CPU/SQLite Optimization

### Critical Crash-Loop & Hardware Spike Fixes
- **Fixed Infinite License Remote Self-Update Restart Loop (`internal/api/license_api.go`, `internal/updater/updater.go`):**
  - Added pre-flight version checking (`updater.CheckAll`) and a 15-minute command signature cooldown before downloading update archives from remote `UpdateCommand` responses, persisting markers *before* launching async updates so missing/rolling `IssuedAt` timestamps can never trigger repeated self-updates.
  - Added executable `SHA-256` comparison (`ErrAlreadyUpToDate`) in `swapPreparedBinary` across ZIP, raw binary, and direct URL updates so an identical binary is never swapped or restarted in a loop.
- **Fixed Xray 26.x Master Outbound Auto-Restore Validation Failure (`internal/api/outbound.go`):** Renamed the atomic test-validation temp file from `/etc/mcontrol/xray-outbound.json.tmp` to `/etc/mcontrol/xray-outbound.tmp.json` so Xray 26.x auto-detects JSON format cleanly during `xray run -test`.

### SQLite, Monitor SSE & Memory Stability Improvements
- **Indexed & Cached 30-Day Monitor Stats (`internal/db/monitor.go`, `internal/db/db.go`, `internal/api/monitor.go`, `web/index.html`):** Added covering index `idx_monitor_beats_stats`, cached `GetAllMonitorStatsBulk()` for 30s, added singleflight coalescing in `buildMonitorsListJSON()`, stopped wiping the monitor JSON cache on unchanged routine beats, and scoped SSE monitor UI reloads to active `monitor`/`overview` tabs.
- **Balanced Default GC Limits (`main.go`):** Raised fallback `GOGC` (`50 → 75`) and `GOMEMLIMIT` (`128 MiB → 256 MiB`) to prevent GC thrashing on Master panels without systemd overrides.
- **UI Cleanup (`web/test-net.js`, `web/sw.js`):** Removed the last leftover port-rotation button in Test NOC dashboard and bumped Service Worker cache to `mcontrol-pwa-v375`.

## v1.2.2 — Rathole Status Accuracy, Tunnel Port Rotation Removal & MPulse v2.0.2 Alignment

### Rathole Health Detection & Heartbeat Stability
- **Eliminated False `DISCONNECTED` Status on Active Rathole Tunnels (`internal/api/tunnels.go`):** Relaxed overly sensitive `mc_tcp_health` thresholds (`retrans >= 24`, `rto >= 30000`) and stopped marking Rathole tunnels with active control/data connections (`active` or `partial`) as disconnected on transient socket retransmissions; expanded the Go-side live-traffic (`rxBps > 0`) fallback to cover `rathole degraded` and `rathole port missing`.
- **Aligned Rathole Heartbeat & Keepalive Margins (`internal/api/tunnels.go`):** Raised Rathole client/server `heartbeat_interval` / `heartbeat_timeout` (`20s / 60s`) and TCP `keepalive_secs` / `keepalive_interval` (`20s / 8s`) so brief jitter or congestion does not drop healthy control sessions.

### Tunnel Control-Port Rotation Removal
- **Removed Automatic & Manual Tunnel Port Rotation (`internal/api/api.go`, `internal/api/tunnels.go`, `web/index.html`, `web/simple.html`, `web/test-core.js`, `web/test-net.js`):** Removed the `/api/tunnels/{id}/rotate-port` endpoint, scheduled Auto-Healer port-rotation logic, and all tunnel port-rotation buttons, modals, and healer checkboxes across Desktop, Mobile PWA, and Test NOC interfaces. Tunnel rebuilds now preserve existing control ports cleanly.
- **PWA Cache:** Bumped Service Worker cache to `mcontrol-pwa-v374`.

## v1.2.1 — UI Polish, Multi-Spectrum Tunnel Badges & Updater Channel Fix

### Tunnel Row Layout, Colors & Clean Badges
- **Right-Aligned Tunnel Status & Connection Pills (`web/index.html`):** Moved `CONNECTED / DISCONNECTED` and `ACTIVE / STOPPED / ERROR` pills to the right end of each tunnel row next to the expand arrow, keeping tunnel name, protocol badge, and live ping cleanly balanced on the left.
- **Conditional Healer Badge (`web/index.html`):** Hidden the muted `OFF` Healer pill completely when Auto-Healer is disabled; the active green Healer badge is now displayed only when Healer is enabled (also fixed `paintTunnelHealerBtn` to honor live `TUN_HEALER_CFG.enabled`).
- **Distinct Multi-Spectrum ColorHexa Tunnel Palette & Concise Labels (`web/index.html`, `web/simple.html`, `web/test-net.js`, `web/test.css`):** Assigned widely separated, high-contrast ColorHexa colors for Light & Dark modes (Royal Blue `MGRE`, Charcoal Black `RATHOLE`, Crimson Red `MREALITY-MUX`, Tangerine Orange `MTLS-MUX`, Golden Yellow `MXHTTPS`, Purple, Brown, Slate Gray, Olive, Indigo), shortened MPulse labels (`MPULSE MUX:MREALITY-MUX` → `MREALITY-MUX`, `MPULSE DIRECT:MGRE` → `MGRE`), and removed protocol suffixes from `RATHOLE`.
- **Cleaner Spacing & Simplified Tunnel Modals (`web/index.html`, `web/simple.html`, `web/test-net.js`, `internal/api/mpulse.go`):** Added generous breathing room between the floating top navigation bar, page action toolbar, and lists; widened `#nav-compact-menu` so `Appearance` never clips; removed manual uTLS/SNI Fragment/PROXY v2/Pacing fields and the 3 Ping & Test recommendation cards from UIs while automatically applying the strongest Chrome uTLS (`TLS 1.3`) and hardware AEAD/IPsec encryption on the backend.

### Stable ↔ Beta Updater Channel Tracking Fix
- **Fixed Beta Marker Overwrite & Stable Channel Reset (`internal/updater/updater.go`, `internal/api/api.go`, `internal/api/tg_ops.go`, `main.go`):** Removed a stray `syncChannelMarkers(false, ...)` call that overwrote `.channel` back to `stable` after installing Beta (which previously caused `main.go` to reset `installed_beta_build` to `0` on restart), added fallback `beta-meta.json` fetching, stopped settings saves from clobbering `.channel`, and cleared `beta_builds` cleanly when switching back to Stable.
- **PWA Cache:** Bumped Service Worker cache to `mcontrol-pwa-v373`.

## v1.2.0 — First Public Release

> **MControl v1.2.0** marks the **First Public Release** — a production-hardened milestone uniting multi-engine tunneling (**MPulse v2.0**, **WatTunnel v4.7**, **Backhaul**, **Rathole**, **Paqet**, **GOST**, **WireGuard**, and **Multi-Hop**), fast **Ping & Test** Route/DPI profiling, **System Doctor**, **Peer Agent v4.1 (Veil)**, **Cloud DNS & 1-Click SSL**, **Uptime Monitoring**, **Multi-Tenant SaaS**, and **Desktop / Mobile PWA / Telegram Mini App** interfaces after a full end-to-end security, networking, and reliability audit.

### Public IPv4 Detection & NAT / VPC Server Accuracy
- **Fixed Internal / Private IPv4 Display on Cloud & NAT Nodes (`sshclient/ssh.go`, `cmd/mcontrol-agent/main.go`, `sysinfo.go`, `api.go`, `tunnels.go`):**
  - On NAT/VPC servers where `ip -4 route get 1.1.1.1` returns a private RFC 1918 or CGNAT interface address (such as `10.x.x.x`, `172.16.x.x`, `192.168.x.x`, or `100.64.x.x`), server cards previously displayed the internal NIC IP instead of the reachable public IPv4.
  - Peer Agent, SSH probes, and local `sysinfo` now scan global interfaces for a routable public IPv4 first; the Master API (`pickServerPublicIPv4`, `resolveServerPublicIPv4`, `effectiveServerIPv4`) falls back cleanly to the configured public `Host` (or its DNS `A` record) and normalizes existing server records immediately on load.
  - Applied consistently across Server Cards, Master Local Stats, Live Tunnel Pings, Smart Tunnel, Route Profiler, Server Replace, and DNS Auto-Failover.

### Security, RBAC & Multi-Tenant SaaS Hardening
- **Socket-Level Anti-SSRF & Tenant Isolation (`sshclient/ssh.go`, `api.go`, `outbound.go`, `datacenter.go`, `cert_issuer.go`, `tg_ops.go`, `saas/manager.go`):**
  - Added `PublicOnly` enforcement with a socket-level `net.Dialer.Control` guard blocking loopback, RFC 1918, CGNAT, link-local, and multicast destinations against DNS rebinding in tenant mode.
  - Isolated Master Outbound, host `sysctl` Doctor checks, local certificate issuance, and backup uploads from multi-tenant contexts; stopped starting host-only ops daemons on tenant instances; bound SuperAdmin impersonation tokens to password tags so password changes immediately revoke them.
- **Injection, Path Traversal & Secret Redaction Fixes (`outbound.go`, `cert_issuer.go`, `storagebox.go`, `cloudflare.go`, `datacenter.go`, `monitor.go`, `telegram.go`):**
  - Quoted mirror and cache paths with `sshclient.ShQuote` in Xray Outbound install/reinstall scripts and validated replacement binaries before replacing active cores.
  - Hardened SSL `.zip` download path checks (`validDomainRe` + `filepath.Abs` prefix check + safe `Content-Disposition`), rejected ASCII control characters in Storage Box paths, validated Cloudflare domain expiry queries, masked `OVH.AppKey` in status responses, and redacted Telegram bot tokens from error logs.
- **Auth, RBAC, Terminal & Installer Verification (`api.go`, `sftp.go`, `terminal.go`, `telegram.go`, `install.sh`, `mcontrol-cli.sh`, `setup.go`):**
  - Allowed `viewer` and `operator` roles to request `POST /api/live/ticket` while restricting operator speedtests away from `/api/local/speedtest`.
  - Resolved Telegram Mini App `tg:<id>` admin sessions properly across password, security, and logout-all endpoints, and verified Telegram authorization against `from.id` alongside license-lock guards on SFTP downloads, custom WS terminals, and bot actions.
  - Enforced mandatory SHA-256 checksum verification in `mcontrol-cli.sh`, fixed SSL error propagation in `install.sh`, removed automatic TLS `-k` downgrade on remote fetches in `setup.go`, and locked Peer Agent `peers.json` permissions to `0600`.

### Tunnels, MPulse v2.0, Route Profiler & Networking Reliability
- **MPulse v2.0, WatTunnel & Multi-Hop Fixes (`mpulse.go`, `tunnels.go`, `ops.go`, `pro.go`, `adopt.go`, `tg_tunnels.go`, `route_doctor.go`):**
  - Added IPv6 XFRM `proto 41` support for `pulse-ipip`, wired `PROXY Protocol` into Multi-Hop creation, and synced MPulse v2 options (`ws_path`, `ws_plain_http`, `grpc_service_name`, `dns_domain`, `rate_limit_mbps`) across tunnel updates.
  - Fixed WatTunnel metrics port mapping (`19000 + id%1000`), direct port validation, bonded carrier adoption, and strict server-first restart ordering across `mpulse`, `wattun`, `paqet`, `gost`, `backhaul`, and `rathole`.
  - Hardened **Ping & Test Route Profiler** timing, temporary `iptables` locking (`/run/mc-pt-ipt.lock`), UDP-before-TCP probing, and `TLSFragment` recommendation accuracy (disabled on clean/healthy links, enabled only on SNI filtering or severe restriction).
- **Hybrid SSH, Peer Agent v4.1, Guard Firewall & Server Replace (`sshclient/ssh.go`, `cmd/mcontrol-agent/main.go`, `guard.go`, `server_replace.go`, `ops.go`, `pro.go`):**
  - Guarded `client.NewSession()` with timeouts, skipped detached retry on non-idempotent append/upload commands, made detached exit-code writes atomic with `setsid` process-group cleanup, and upgraded existing Peer Agent binaries via SHA-256 comparison pointing to stable `releases/latest/download`.
  - Added Peer Agent `peers.json` force-reload on mismatch (fixing multi-Master `JOINED` 403s), excluded `mpip_` virtual interfaces from traffic counters, and validated TLS cert/key pairs on startup.
  - Allowed `mpl3_*`, `mpmsh_*`, `mpip_*`, `mcvip*`, and agent port `2054` in Guard firewall rules with rollback armed *before* applying `nft -f`; added pre-mutation SSH probe checks and MPulse/WatTunnel kernel flags to Server Replace; preserved Cloudflare/ArvanCloud `proxied`/`ttl` flags and reset streaks in DNS Auto-Failover.
- **Updater, License Client & Database Integrity (`updater.go`, `license/client.go`, `db/db.go`, `db/backup.go`):**
  - Hardened Updater downloads (true HTTP/1.1 stability, `no-cache` headers, mirror-newer version selection, `fsync` before atomic binary swap, and channel marker sync).
  - Added config-generation race protection and grace-period fixes to the License client; cascaded `tunnel_traffic` cleanup on server tunnel deletion and scoped selective backup restores cleanly.

### Frontend UI, Mobile PWA, Scripts & Release Pipeline
- **Desktop, Mobile WebApp & Test NOC UI (`web/index.html`, `web/simple.html`, `web/test-*.js`, `web/owner-hub.html`, `main.go`):**
  - Fixed ReferenceErrors in Manual Smart Tunnel candidate counters, excluded portless carriers (`pulse-l3`, `pulse-ipip`, `pulse-icmp`, `wattun icmp`) from port rotation across all UIs, wired MPulse v2 pacing/options into Edit & New Tunnel modals, and restored crisp SVG controls on Monitor Pause/Resume & Activity views.
  - Eliminated inline `onclick` XSS/escaping bugs in Mobile WebApp SFTP/S2S rows using `data-*` attributes; fixed Test UI updater status polling, Ctrl+K updater launcher, `Content-Disposition` downloads, and `.mcbak` restore file filter.
  - Updated CSP headers to permit Google Fonts and synced `install.sh`/`mcontrol-cli.sh` beta channel metadata cleanly.
  - Redesigned tunnel protocol badges across Desktop, Mobile PWA, and Test NOC UIs with a 67-color **ColorHexa** family-harmonized per-protocol palette (Light & Dark tuned, distinct from `CONNECTED`/`ACTIVE` status pills) and shortened redundant MPulse labels (`MPULSE MUX:MREALITY-MUX` → `MREALITY-MUX`, `MPULSE DIRECT:MGRE` → `MGRE`, `MPULSE REV:MXHTTPS` → `MXHTTPS`, with full family names in hover tooltips); bumped PWA Service Worker cache to `mcontrol-pwa-v369`.
- **CI & Mirror Sync Reliability (`.github/workflows/release.yml`, `bundle.yml`, `parspack-resync.yml`):**
  - Added workflow concurrency groups, automatic `CHANGELOG.md` release title & notes extraction, full-featured static Go `unzip` for `arm64`, `no-cache` headers on `.sha256` assets, and two-pass ParsPack S3 uploads (binaries first, manifests last).

## v1.1.5 (MPulse v2.0.0 Full Integration, Ping & Test Route Profiler, Hybrid SSH & Doctor)

### Ping & Test (Fast Route & DPI Profiler) in Manual Create & Edit Tunnel
- **Route & DPI Profiler (`POST /api/tunnels/route-profile`):** Runs parallel bidirectional IPv4/IPv6 ping alongside Direct TCP, Reverse TCP, UDP reachability, TLS/SNI filtering, and Kernel IPsec module checks in ~5–8 seconds, returning a live diagnosis and top-3 ranked protocol recommendations.
- **1-Click Apply in Both Modals (`web/index.html`, `web/simple.html`):** Integrated **Ping & Test** directly into both Manual New Tunnel and Edit Tunnel modals (desktop, mobile web app, and Telegram Mini App); clicking any recommendation applies Engine, Transport, IP Mode, uTLS Fingerprint, and SNI Fragment automatically.

### Full MPulse v2.0.0 Direct & Phase 1/2 Wiring
- **6 New MPulse Direct Transports:** Added `MIPIP` (`pulse-ipip`), `MGRPC` (`pulse-grpc` over uTLS HTTP/2), `MWS` (`pulse-ws` over uTLS WebSocket), `MStealth` (`pulse-stealth` X25519), `MDNS` (`pulse-dns` RFC 1035 Rescue), and `MICMP` (`pulse-icmp` Rescue) across Backend (`mpulse.go`, `tunnels.go`, `ops.go`, `tg_tunnels.go`), Desktop, Mobile/Mini App, and Test UI.
- **MPulse v2.0 Options:** Wired `tls_fingerprint` (uTLS browser profiles), `tls_fragment` (Multi-Chunk SNI), `proxy_protocol` (HAProxy PROXY v2), and `pacing_rate_mbps` into Create, Edit (both protocol switch and in-place PUT), and deploy JSON generation.

### Reliability, System Doctor & Polish
- **Fixed Update & Bundle Downloads (`updater.go`, `setup.go`):** Removed `?t=` query-busting from binary/ZIP asset downloads, re-enabled HTTP/2, raised header timeout to `35s`, and relaxed stall guards (`30s / 2KB/s` and `20s / 4KB`).
- **Hybrid SSH Engine (`sshclient/ssh.go`):** Keeps fast direct SSH by default, automatically falling back to short-connection detached job polling whenever an unstable link drops a long SSH session mid-flight.
- **System Doctor (`GET /api/ops/doctor`, `POST /api/ops/doctor/fix`):** Added read-only health diagnostics and safe 1-click repairs (IPv4 forwarding, BBR, errored tunnel restart).
- **Zero-Emoji Cleanliness & PWA Cache:** Removed all remaining emojis across `web/index.html` and `web/simple.html` and bumped service worker cache to `mcontrol-pwa-v366`.

## v1.1.4 (Security Hardening Release)

### Security
- **Installer & CLI:** removed the fallback that disabled TLS verification; SHA-256 files are now mandatory for the panel binary and engines bundle.
- **First-run setup token:** completing or restoring a new panel requires a one-time token (`/var/lib/mcontrol/setup.token`, also printed by the installer and service log).
- **Encrypted backups:** optional passphrase (scrypt + AES-256-GCM, `.mcbak`) for downloads and Telegram backups. Set it in Settings.
- **Viewer / operator:** API reads are now allow-listed; tunnel tokens and secret fields are stripped.
- **2FA:** enabling requires a valid code; disabling requires the password or a code.
- **SaaS tenants:** monitors and panel port sync can no longer reach internal or local addresses of the master.
- **TLS:** panel port sync verifies certificates unless explicitly allowed; agents pin self-signed master certificates.
- **Terminal:** session tokens are no longer accepted in the WebSocket query string; custom SSH hosts have pinned host keys.
- **Login throttling:** real client IP is honoured behind a local reverse proxy or Cloudflare.

### Upgrade notes
- Set a backup passphrase after upgrading; without one, backups stay unencrypted.
- Re-install/update peer agents to apply the new heartbeat certificate check.
- Release mirrors must publish the `.sha256` files.

## v1.1.3.7 (Dual-Accent Universal Palette & Distinct Theme Backdrops)

### Universal Dual-Color Accents & Distinct Style Canvases (`web/index.html`)
- **Dual-Color Accents Everywhere:** Enabled Primary + Secondary accents (`--accent` & `--accent2`) across all 6 styles (in both Theme Studio and the Login Theme Drawer) with unified dual-tone active tabs, primary buttons, and live preview thumbnails.
- **Restored Apple Liquid Glass Backdrop:** Restored a vibrant, silky macOS / iOS 26 dual-accent liquid aurora mesh behind optical frosted crystal cards (`blur(30px) saturate(215%)`) on an elevated sapphire-slate canvas (`#141c2f` dark / `#eaf0fb` light).
- **6 Distinct Dark & Light Canvases (Elevated Non-Pitch-Black Darks):**
  - **Apple Glass:** Vibrant macOS liquid mesh aurora (`#141c2f`) + refractive crystal cards.
  - **Material:** Elevated tonal slate (`#192030`) with smooth diagonal dual-accent wash + zero-blur solid cards (`#232c40`).
  - **Neon:** Elevated midnight indigo (`#131a32`) with vivid dual-neon blooms + glowing tubes.
  - **Graphite:** Warm carbon (`#1b1e26`) with precision `22px` **dot-matrix canvas** + studio top spotlight.
  - **Ceramic:** Warm Apple titanium (`#211f28`) with silky studio gradient waves + sculpted Bento pillow cards (`#2d2b37`).
  - **Obsidian:** Tactical slate (`#151822`) with `32px` **technical blueprint grid** + sharp dual-accent top-edge cards (`#1f2332`).
  - Pure `#000000` remains strictly dedicated to the **AMOLED** toggle.
- **PWA Cache:** Bumped service worker cache to `mcontrol-pwa-v361`.

## v1.1.3.6 (Apple Liquid Glass & 6-Style Expandable Theme Studio)

### Modern Apple Liquid Glass & Balanced Minimal Navbar (`web/index.html`)
- **Rebuilt Apple Glass (`data-te-style="glass"`):** Replaced 2020-era loud dual-accent background blobs with a clean neutral studio canvas (`#0d0f14` dark / `#f4f5f8` light), optical frosted glass surfaces, crisp directional 1px top specular highlight, and refined Apple vibrancy active capsules.
- **Balanced Minimal Navigation Bar (`data-te-navmodel="minimal"`):** Lightened the overly dark outer `#chrome` tray in Dark Mode and harmonized the inner `#nav` pill across Top, Bottom, Left, and Right positions so there is no heavy double-frame contrast.

### 3 New Modern Visual Styles Behind a Clean Expandable Drawer
- **6 Full Styles (Dark + Light + AMOLED):** Added **Graphite** (Linear/Vercel carbon DevOps minimalism), **Ceramic** (Apple Bento soft studio cards), and **Obsidian** (deep monochrome NOC monitoring where real status colors pop) alongside **Apple Glass**, **Material**, and **Neon**.
- **Clean 3+3 Expandable Picker:** Theme Studio and the Login Theme Drawer continue to display only the 3 primary styles by default, with a smooth expandable chevron button (`More Styles`) revealing the extra 3 styles on demand (auto-highlighting when one of the extra styles is active).
- **PWA Cache:** Bumped service worker cache to `mcontrol-pwa-v360`.

## v1.1.3.5 (Release Candidate Audit Fixes)

### Backend Audit Fixes (`pro.go`, `tunnels.go`, `setup.go`)
- **WatTunnel Reverse Ordering Everywhere (`tunnels.go`, `pro.go`):** Added Iran-first start/restart/deploy ordering for reverse WatTunnel (`tcp-rev`, `tls-rev`, `wss-rev`) across Start/Restart, Control Port Rotation, Manual Heal, Reinstall/Redeploy, and Auto-Failover (`pro.go`).
- **WatTunnel Control Port Conflict Guard (`tunnels.go`):** Added non-bare-IP WatTunnel tunnels to both DB and live `ss -tulnp` port conflict checks during Create and Start.
- **Single-Engine WatTunnel Fallback (`setup.go`):** Added direct standalone GitHub/Mirror fallback when installing `wattun` individually via Setup Modal even before full bundle resync.

### Frontend Audit Fixes (`web/index.html`, `web/simple.html`, `web/test-net.js`, `web/sw.js`)
- **Test UI Control Port Fix (`web/test-net.js`):** Fixed wrong DOM ID (`tm-tport` → `tm-cport`) in `testProtocolInModal` so new-tunnel protocol tests honor the selected control port, and enabled Rotate Port + default transport (`tcp`) + `#0ea5e9` badge color for WatTunnel.
- **Unified WatTunnel Badge Palette (`web/index.html`, `web/simple.html`):** Added `.eng-wattun` and `.is-eng-wattun` distinct sky-blue styling (Dark & Light modes), plus WatTunnel Rotate Port and Master Bundle Manifest listing in Mobile Web App (`simple.html`).
- **PWA Cache:** Bumped service worker cache to `mcontrol-pwa-v359`.

## v1.1.3.4 (UI & Engines List Polish)

### WatTunnel Added to All Binary Status Popovers & Smart Update Lists
- **Server Engines & Cores Popover (`web/index.html`):** Added `WatTunnel` (`wattun`) to `engineItems` (`6/6` cores), Setup Modal `engineRows` (alongside `MPulse`), Add Server custom checkboxes, manifest summary banner, smart fleet update `coreSet`, and port-rotation lists. Replaced Unicode `⬇`/`⬆` arrows in `.m4-bt-act-pill` with crisp inline SVGs.

### Slim, Pixel-Uniform Vertical Left/Right Navigation Dock
- **Vertical Icon-Only Dock (`web/index.html`):** Reduced outer tray width from `74px` to a sleek `56px` (`padding: 5px`, `gap: 6px`), and unified the outer width of **Account Type (Crown)**, **Update**, **#nav capsule**, and **Settings Gear** to an exact **`44px`** (`44×44px` circles with `19px` SVG icons, and `36×36px` tab items centered inside the `44px` capsule) so all vertical buttons align flush with zero side gaps.
- **PWA Cache:** Bumped service worker cache to `mcontrol-pwa-v358`.

## v1.1.3.3 (UI Polish Hotfix)

### Fixed Raw SVG HTML Showing Inside Plain-Text Progress & Modal Labels
- **Protocol Tester & Switch Labels (`web/index.html`):** Stripped raw `<span class="mc-vi"><svg>` tags from plain-text `.textContent` / `esc(...)` variables (`ptLbl`, `teProgLbl`, `steps[].txt`, `sumEl.textContent`, and `title` in replace drawer).
- **Test UI Modals, Progress Bars & Filter Chips (`web/test-net.js`, `web/test-ops.js`):** Stripped raw SVG markup from `openModal(...)` titles and `prog.finish(...)` `.textContent` labels, and fixed tunnel status filter chips (`statusChips`) to render SVG icons cleanly.
- **PWA Cache:** Bumped service worker cache to `mcontrol-pwa-v357`.

## v1.1.3.2 (Critical Hotfix)

### Fixed Instant Browser Freeze / Tab Crash on Load
- **Removed Empty-Match `VI_RE` Infinite Loop (`web/index.html`, `web/owner-hub.html`):** When emojis were converted to build-time SVGs in `v1.1.3.1`, the legacy runtime `VI_MAP` retained an empty `""` key, generating a zero-length regex match in `while ((m = VI_RE.exec(txt)) !== null)` that hung the browser on `DOMContentLoaded`. Replaced the dead runtime scanner with a zero-overhead no-op while preserving `window.mcVecIconHtml`, and bumped PWA Service Worker cache to `mcontrol-pwa-v356`.
- **Cleaned Remaining `<option>` & `esc()` SVG Wrappers (`web/index.html`, `web/test-net.js`, `web/test-ops.js`):** Fixed unescaped SVG fallback icons in custom server groups and removed inline `<svg>` tags inside `<option>` elements.

## v1.1.3.1 (Stable)

### WatTunnel v4.7.0 Native Integration & MPulse v1.6.0 Sync
- **Full WatTunnel v4.7.0 Support (`tunnels.go`, `setup.go`, `ops.go`, `adopt.go`, `smart_tunnel.go`, `msmart.go`, `tg_tunnels.go`, `server_replace.go`, `bundle.yml`):**
  - Integrated official **WatTunnel v4.7.0** (`wattun` + `wattun-wprobe`, `amd64` + `arm64`) with auto-sync in `bundle.yml` and guaranteed Master Direct SSH/Peer binary push (`ensureWatTunnelCachedOnMaster`).
  - Supported 15 high-speed anti-DPI carriers: `TCP Pool` (8-conn multi-flow), `TLS Stealth`, `WSS`, `HTTP/2`, `gRPC`, `WS`, `UDP`, `UDP-Hop`, `UDP-DNS`, `ICMP`, Reverse modes (`TCP-Rev`, `TLS-Rev`, `WSS-Rev`), and Multi-Path Bonding (`TCP+UDP`, `TLS+UDP`).
  - Wired native `/stats` live RTT, connection health, and traffic accounting (`127.0.0.1:19xxx`), `*.yml` tunnel adoption, Smart Tunnel auto-benchmarking, MSmart Benchmark Lab, Edit/Create Protocol Testing, Telegram Bot wizard, and Server Replace.
  - Added full WatTunnel v4.7 controls across Desktop UI (`web/index.html`), Mobile Web App (`web/simple.html` with `0` emojis), and Test UI (`web/test-net.js`), plus `mcontrol-pwa-v354` cache refresh.
- **MPulse v1.6.0 Turbo Bundle Sync:** Updated bundle sync reference to `MPulse v1.6.0` (hardware `AES-128-GCM` negotiation, `writev` frame batching, 64 KB read buffering, `TCP_NOTSENT_LOWAT`, 8-lane default striping).

## v1.1.3 (Stable)

### Full Test Subsystem Overhaul (`internal/api/tunnels.go`, `smart_tunnel.go`, `msmart.go`, `web/*`)
- **Test UI Protocol Tester Fixed (`web/test-net.js`):** Normalized `mpulse_direct` / `mpulse_rev` / `mpulse_mux` to `mpulse` (fixing `400 unsupported engine` errors), enabled **Test Protocol** for both New Tunnel (`msmart-test`) and Edit Tunnel (`test-protocol`) modals, and added stale-run guards.
- **Edit Tunnel Protocol Test Hardening (`internal/api/tunnels.go`):** Normalized UI engine categories on backend, extended ephemeral UDP/TCP sink TTL from `25s`/`30s` to `65s` (eliminating Phase 2 Speed `N/A` dropouts), balanced `127.0.0.1` / `::1` ping probe timeout budgets so both hosts are always tried, parallelized kernel MPulse (`pulse-l3` / `pulse-mesh`) deploy, and surfaced live MPulse v1.5.1 `/stats` `last_error` + `journalctl` diagnostics on failure.
- **MSmart Single Test, Smart Tunnel & Benchmark Lab (`internal/api/smart_tunnel.go`, `internal/api/msmart.go`, `web/index.html`, `web/simple.html`):**
  - Tightened `smartPingOnlyTcpPy` (`4 × 1.3s ≤ 11.6s`) so hanging ports always report `WORK_ERR` cleanly inside the 16s SSH timeout; moved teardown to async goroutine to eliminate `Network error (Failed to fetch)`.
  - Isolated MSmart Benchmark firewall lock (`/run/mc-pt-ipt.lock`, `flock -w 3`), removed blocking `systemctl daemon-reload` from ephemeral teardown, applied fast ephemeral deploy optimizations, parallelized kernel MPulse deploy, and extracted MPulse `/stats` `last_error` across Smart Tunnel & Benchmark failures.
  - Removed duplicate `pulse-l3` / `pulse-mesh` checkboxes in `#ms-cands`, fixed `paqet:kcp`, removed legacy `fec-raw` checks, synced Mobile Web App selected-candidate counter on init, and added `MTLS Direct` to manual Smart Tunnel picks.

### Control Center Pause / Resume / Cancel & Clean Install All Servers
- **Clean Install All Servers (`web/index.html`, `web/simple.html`, `internal/api/setup.go`):** One-click clean reinstall of all managed engines across all servers while preserving & restarting active tunnels.
- **Control Center Live Pause / Resume & Cancel (`internal/api/api.go`, `internal/api/setup.go`, `web/index.html`, `web/simple.html`):** Added `POST /api/servers/{id}/setup/live/control` (`pause`, `resume`, `cancel`) with per-server and global controls in Desktop Activity Center, Batch Modal, and Mobile Web App Setup Modal.
- **MPulse Guaranteed Delivery (`internal/api/setup.go`, `.github/workflows/bundle.yml`):** Fixed `wget` 300s hang (`--tries=1`), added `ensureMPulseCachedOnMaster()` + `pushSingleBinaryDirect()` over SSH/Peer (`amd64` + `arm64`), and preserved `bundle-latest` MPulse binaries on mirror hiccups.

### Multi-Tenant SaaS Isolation, Outbound & Stability Hardening
- Preserved all custom Handler-scoped job isolation (`srvSpeedJobs`, `protoTestSess`, `smartJob`, `msmartSingleSess`, `certJobCur`), SaaS admin/quota hardening, `outboundApplyMu` serialization across Save/Stop/Reinstall/Uninstall, TLS keypair restore validation, `mpulse.json` + `yaml` adoption, manual IPv6 persistence, and `mcontrol-pwa-v353` cache refresh.

## v1.1.2 (Stable)

### Streamlined Engine Lineup & MPulse v1.5.0 Integration
- **3-Category MPulse Native Architecture (`internal/api/mpulse.go`, `tunnels.go`, `smart_tunnel.go`, `msmart.go`, `tg_tunnels.go`, `web/*`):**
  - Organized **MPulse** cleanly into **MPulse Direct** (`MGRE`, `MXLAN`, `MTLS`), **MPulse Reverse** (`MReality`, `MXHTTPS`, `MXHTTP`, `MTLS-Rev`, `MKCP`, `MHybrid`, `MSplice`), and **MPulse MUX** (`MReality-MUX`, `MXHTTPS-MUX`, `MXHTTP-MUX`, `MTLS-MUX`, `MKCP-MUX`, `MTCP-MUX`) with automatic 8-vIP kernel support, BBR, and anti-DPI stealth profiles.
  - Hardened **MPulse** installation on Foreign & Iran servers (`internal/api/setup.go`) with smart source prioritization (GitHub `bundle-latest` standalone binary + Iran Mirror + bundle fallback) and `curl` / `curl -k` / `wget` resilience.
  - Fixed false `"tls"` log matching in `smart_tunnel.go` that masked real failure diagnostics on `pulse-tls` / `MTLS-Rev` tests, adding live `/stats` peer-lane checks.
- **Full Legacy Engine Purge & Unified Backhaul:**
  - Completely removed **WatTunnel**, **EZTunnel**, and **WireGuard** across all backend handlers, static bundle workflow (`.github/workflows/bundle.yml`), Telegram bot wizards, Desktop UI, Mobile Web App, and Test UI — focusing MControl on **MPulse + Backhaul + Rathole + Paqet**.
  - Unified **Backhaul** and **Backhaul MUX** into a single cohesive engine & color identity.

### Master Outbound (Xray-core 26.12+) Overhaul (`internal/api/outbound.go`, `web/index.html`, `web/simple.html`)
- **Xray-core 26.12+ Flat VLESS Compatibility:** Automatically generates flat VLESS outbound `settings` (`address`, `port`, `id`, `encryption`, `flow`) on Xray `25.10+` / `26.12+` (where `settings.vnext` was removed), fixing both Outbound startup and per-node Real Delay probes while preserving backward compatibility for older Xray versions.
- **Extended Stream Parser & Atomic Config Validation:** Added `xhttp` `mode`/`extra`, `grpc` `authority`/`multiMode`, safe `reality` `serverName` fallback, and valid `flow` gating; configs are now validated on a temporary `.tmp` file before atomic `os.Rename` so an invalid node can never break a live running Outbound.
- **Concurrency & Reliability Hardening:** Added `outboundOpMu` merge protection to `handleOutboundRealDelay` and `syncAllOutboundSubs` (preventing concurrent user edits from being overwritten), added 15s timeouts to all `systemctl` calls, invalidated version/active caches on install/reinstall/uninstall, fixed dynamic `cacheDir` + `arm64` bundle paths, increased Desktop Xray install timeout to `125s`, and fixed active-node cleanup on Mobile Web App deletion (`waObDel`).

### Inline Protocol Test & Tunnel Color System (`internal/api/tunnels.go`, `smart_tunnel.go`, `web/*`)
- **Zero-Freeze Protocol Testing:** Isolated ephemeral test firewall locks (`/run/mc-pt-ipt.lock`, `flock -w 3`), removed blocking `systemctl daemon-reload` and redundant sysctl mangle flushes from ephemeral test runs, paused background `live-pings` polling while a protocol test is active, and added `AbortController` + `runId` cancellation with smooth elapsed-time progress bars across Desktop & Mobile UIs.
- **Unified Engine Color Palette:** Assigned a 3-shade **Light Purple (`#c084fc`) / Orchid Plum (`#e056b8`) / Deep Burgundy (`#c4284e`)** spectrum to **MPulse Direct / Reverse / MUX**, unified **Backhaul** to Orange (`#ff7a18`), shifted **Rathole** to Emerald (`#10b981`) and **VXLAN** to Teal (`#2dd4bf`), and synced the exact palette across Desktop Dark/Light modes, Mobile Web App (`0` emojis, 100% vector SVG), and Test UI (`mcontrol-pwa-v350`).

## v1.1.1 (Stable)

### New Tunnel Engines & Protocol Upgrades
- **EZTunnel Full First-Class Integration (`internal/api/eztunnel.go`, `tunnels.go`, `adopt.go`, `setup.go`, `ops.go`, `.github/workflows/bundle.yml`, `web/index.html`, `web/simple.html`, `web/test-net.js`):**
  - Integrated official unmodified `EZTunnel` releases (`Parallax Stream`, `Parallax+FEC`, `DTLS`, `FEC-RAW`, `SRTP`) with deterministic `blake2s` key derivation, pre-deploy config validation (`--check`), and live telemetry via native `EZTUNNEL_CONTROL` UNIX sockets.
  - Added full Pro option support (`Parallax Lanes`, `FEC Parity Max`, `Forward UDP`, `Direct Dial`) across Desktop UI, Mobile Web App, and Test UI.
- **WatTunnel (`v4.6.4`) Full First-Class Integration (`internal/api/setup.go`, `tunnels.go`, `msmart.go`, `smart_tunnel.go`, `adopt.go`, `ops.go`, `pro.go`, `server_replace.go`, `tg_tunnels.go`, `web/*`):**
  - Auto-syncs official static `wattun` and `wattun-wprobe` binaries (`linux/amd64` + `linux/arm64`) into the MControl Static Bundle and ParsPack S3 mirror.
  - Supports 16 carriers (`tcp`, `tls`, `wss`, `udp-dns`, `udp-hop`, `icmp`, `tcp-rev`, `tls-rev`, `wss-rev`, `udp`, `h2`, `grpc`, `ws`, `ptcp`, `spray`, `icmp+tcp` bonding), native `/stats` live telemetry, and full MSmart / Smart Tunnel / Speedtest / Port Rotation / Adopt / Telegram Wizard integration.
- **Unified `GRE` Engine & Legacy Core Cleanup (`web/*`, `internal/api/tunnels.go`, `setup.go`, `.github/workflows/bundle.yml`):**
  - Merged `GRE` and `IP6GRE` into a single `GRE` engine selector (`IPv4`, `6to4`, `IPv6`) while preserving 100% backward compatibility with existing `ip6gre` tunnels.
  - Deprecated legacy `GOST v3` and `Realm` from new setups and unified concise engine naming across all interfaces.

### Theme Engine v2 & Desktop UI Overhaul (`web/index.html`)
- **iOS 27 Liquid Glass & True Electric Neon Styles:**
  - Rebuilt **Glass** as refractive iOS 27 Liquid Glass (`blur(32px) saturate(215-225%)`, specular top/bottom edge reflections, optical lens active pills).
  - Redesigned **Neon** from scratch as glowing neon-tube outlines with luminous text/SVG drop-shadows, smooth atmospheric dark blooms (zero checkerboard grid), and unmistakable separation between **Dark Neon** and **AMOLED Pure Black (`#000000`)**.
- **Unified Floating Dock & Consolidated Gear Menu:**
  - Unified the responsive outer dock tray across `Top`, `Bottom`, `Left`, and `Right` with distinct dark/AMOLED surface depth and smooth transitions.
  - Permanently consolidated utility controls into the always-visible **Gear Menu** (removing the redundant floating `#util-bar`), with independent **Compact Bar** and **Show Text** toggles.
- **Circular Live Deploy Progress UI (`#m4-new-tun-modal` & `Live Tunnel Editor`):**
  - Added a circular `0%-100%` live progress ring, step-by-step SVG log, and 3-tile result summary (`Route`, `Protocol`, `Current Ping`) to the **New Tunnel** modal with automatic timer cleanup on close.
  - Fixed duplicate checkmarks and replaced remaining emojis with inline SVG icons in **Live Tunnel Editor**.
- **Happ-Style Outbound Subscriptions & Server Operations:**
  - Added configurable background Auto-Sync (`30m`-`24h`) and one-click **Sync All** for Outbound Subscriptions.
  - Added single-server & fleet **Clean Reset**, **Sequential Rebuild All + Control Port Rotation**, and a complete **Tunnel Info Modal**.

### Mobile Web App (`web/simple.html` — PWA Redesign)
- **100% Vector SVG Icons (Zero Emojis):** Replaced all 278 emojis across the Mobile Web App with a lightweight inline SVG icon set (`WA_IC` / `waIco`) and crisp inline SVG country flags.
- **Dark AMOLED + Light + Automatic Device Accent Sync:** Simplified themes to pure `#000000` **Dark AMOLED** and **Light**, automatically syncing light/dark mode and system `AccentColor` on Android (Material You) and modern iOS.
- **Compact Expandable Lists & 2-Row Country Filter:** Redesigned **Servers**, **Tunnels**, and **Monitors** into compact single-line expandable rows that preserve open state during live refreshes, and replaced the generic `Foreign` chip with a 2-row horizontal **Country Flags** filter bar.
- **Streamlined Tunnel Modal & Live Update Indicator:** Replaced the multi-chip engine block with a clean Engine dropdown, moved optional settings (including `EZTunnel` options) into a collapsible Advanced drawer, fixed `preset`/`sni` saving on tunnel edit, and added a live **Panel Update Indicator** in the top bar and slide-out drawer.

### Performance & Low-Resource Runtime
- **Low-CPU / Low-RAM Go & SQLite Tuning (`main.go`, `cmd/mcontrol-agent/main.go`, `internal/db/db.go`, `install.sh`):**
  - Set balanced Go runtime defaults (`GOGC=50`, `GOMEMLIMIT=128MiB` on Master; `GOGC=40`, `GOMEMLIMIT=48MiB` on Peer Agent) and SQLite cache/WAL limits (`cache_size`, `journal_size_limit`, `temp_store=MEMORY`).
  - Pooled keep-alive TLS HTTP transports in `internal/sshclient/ssh.go` to eliminate repeated full TLS handshakes on Peer Agent polling.
  - Switched Master socket counting in `internal/sysinfo/sysinfo.go` to `/proc/net/sockstat` + `/proc/net/sockstat6` with 1.5s result caching.
  - Added in-flight singleflight deduplication (`tunLiveRunning`) to `handleTunnelLivePings()` and throttled background/hidden-tab polling.

### Alert Hardening & Stability Fixes
- **Anti-Flap Telegram Bot & Uptime Alerts (`internal/api/api.go`, `telegram.go`, `ops.go`, `tunnels.go`, `monitor.go`):**
  - Consolidated Master CPU/RAM/Disk resource alerts into `ops.go` with **3-minute sustained hysteresis** (`45m` CPU/RAM cooldown, `6h` Disk cooldown) and removed the duplicate hardcoded 15-minute resource check from `telegram.go`.
  - Added **3-strike offline / 2-strike online** hysteresis for background server auto-probes and server monitors (keeping manual `Probe` and `Pair` immediate), paired `OFFLINE` / `RECOVERED` notifications (`srvAlertedDown`), and added `clearServerRuntimeState()` cleanup on server deletion.
  - Eliminated false tunnel disconnect storms when the Master cannot reach an Iran server (`res.Err != nil`), added **2-strike** Watchdog & recovery hysteresis, enforced Telegram `AlertServers` / `AlertTunnels` toggles, and raised repeat tunnel alert cooldown to `30m`.
  - Upgraded ICMP uptime checks to `ping -c 3` with **2-strike UP recovery** and eliminated duplicate linked-tunnel alerts when the dedicated Uptime bot already notified.
- **WireGuard, VXLAN, Terminal & Backup Fixes:** Hardened WireGuard/VXLAN port checks and ARP/MTU defaults, prevented wrong SSH passwords in Web Terminal from logging out the panel, and preserved `uptime_notify_cfg` on selective monitor backups.

## v1.0.8.1 (Beta)
- **Telegram Control Bot v2 — Full Panel Parity & Clean Single-Message UX (`internal/api/telegram.go`, `tg_servers.go`, `tg_tunnels.go`, `tg_ops.go`):**
  - **Single-Message Navigation (`editMessageText`):** Updates the active menu and wizard steps in place without flooding the Telegram chat, with configurable pagination (`4`–`10` items/page) and bilingual support (`فارسی` / `English`).
  - **Server Management & 6-Step Add Server Wizard:** Paginated server list (`All / IR / EX`), probe all, individual server status, SSH probe, multi-arch (`amd64`/`arm64`) bundle setup with ELF verification, quick remote `Exec`, 2-step confirmed delete, and guided 6-step Add Server wizard with auto-deletion of password messages.
  - **Tunnel Management, 7-Step Manual Wizard & Smart Tunnel:** Start/stop/restart/logs, live port editor, protected Force Kill busy ports, guided 7-step tunnel builder with pre-deploy live port conflict check, and 3-step Smart Tunnel auto-benchmark with live progress updates.
  - **Monitors, Cloud DNS & SSL, Outbound, Storage Box & System:** Add/probe/toggle uptime monitors, browse Cloudflare & ArvanCloud zones, add DNS records with server IP quick-pick, issue SSL certificates (auto-mirrored to Storage Box `cert/<domain>/` and delivered as `.zip` in Telegram), toggle Master Outbound nodes, push Storage Box items to `/root`, and run panel updates/emergency tools.
- **Telegram Bot Studio in Panel UI (`web/index.html`, `web/test-ops.js`, `internal/api/api.go`, `web/sw.js`):**
  - Added clean vector-SVG Telegram Bot management controls across Desktop (`#sub-telegram`), Test UI (`Settings -> Telegram Bot`), and Mobile Web App (`view-telegram`): language switcher, pagination size, single-message toggle, secret auto-delete, 2-step confirmation, 6 per-module permission switches, domain expiry alerts (`<= 30d`), and `POST /api/telegram/sync-commands`.
- **Telegram Bot v2 Audit & Hardening Fixes (`internal/api/telegram.go`, `tg_ops.go`, `tg_tunnels.go`, `tg_servers.go`, `web/test-ops.js`, `web/simple.html`):**
  - Added compact FIFO callback token store (`tgPutTok`/`tgGetTok`) so long Storage Box filenames, subdomains, and ArvanCloud zone IDs never exceed Telegram's 64-byte `callback_data` limit.
  - Fixed domain expiry alert cooldown (24h per domain, non-blocking 6h background sweep), temp backup ZIP cleanup on cancel, `mc:bundle:sync` permission guard, and partial-preserve `POST /api/telegram/save` so Mobile/Test UI never overwrites omitted fields.
  - Fixed `GOST v3` deploy order (Foreign first, Iran second) in Telegram tunnel wizard & port editor, enforced license quota/cut checks, added Smart Tunnel live Stop button + 15m safety timeout, added 2-step confirmation for monitor deletion + proper `FailStreak`/`AddMonitorBeat` tracking, added Storage Box fallback & non-empty guard for SSL ZIP delivery, added Master Cache + Direct SSH push fallback to Telegram server bundle setup, and paginated all server pickers.

## v1.0.8 (Stable)

### 🚀 New Features & Major Upgrades
- **Full Dual-Architecture Support (`amd64` + `arm64`) Across All Bundles, Prerequisites & Mirrors (`internal/api/setup.go`, `install.sh`, `.github/workflows/bundle.yml`, `release.yml`, `parspack-resync.yml`):**
  - Auto-builds and publishes complete `mcontrol-bundle-linux-arm64.tar.gz` alongside `mcontrol-bundle-linux-amd64.tar.gz` (covering Backhaul, Xray, Rathole, Paqet, Realm, GOST v3, jq, static curl, static unzip, and Ookla Speedtest) on both GitHub Releases and ParsPack S3 Mirror.
  - Automatically detects remote server CPU architecture (`uname -m`) during Setup, Live Install, Adopt, and `install.sh`, auto-cleans any previously misinstalled wrong-architecture binaries from `/usr/local/bin/`, and validates ELF `e_machine` headers (`x86_64` vs `aarch64`) before installing every binary.
- **Backhaul `v1.3.2` Full Integration (`internal/api/tunnels.go`, `msmart.go`, `smart_tunnel.go`, `web/index.html`):**
  - Integrated native **`/health` live telemetry** polling (`connected` + real control-channel `rtt_ms`) directly from Backhaul `v1.3.0+` instances, improving accuracy for `kcpmux`, `quicmux`, `realitymux`, `xhttpsmux`, and `failover` tunnels (with automatic fallback to `ss`/`ping` on older binaries).
  - Enabled anti-DPI **`heartbeat_jitter = 20`** in generated Backhaul server configs, automatic pre-start config validation (`bh -check -c ...`), and zero-downtime systemd reload (`ExecReload=/bin/kill -HUP $MAINPID`).
- **Force Kill Busy Ports & Live Port Conflict Verification (`internal/api/tunnels.go`, `ops.go`, `api.go`, `web/index.html`, `web/test-net.js`, `web/simple.html`):**
  - Added `POST /api/tunnels/force-kill-ports` to forcefully terminate lingering processes and orphan `mcontrol-tun-*.service` units occupying TCP/UDP ports, with strict protection guards for SSH, Peer Agent, MControl Panel, Outbound, and core system services.
  - Added **🔥 Force Kill Busy Ports** buttons inside port-conflict warning banners across all three interfaces (Desktop, Test UI, and Mobile Web App).
  - Added `exclude_tunnel_id` to `POST /api/tunnels/check-ports` and live `ss -tulnp` port verification (`probeBusyListeningPorts`) inside `handleUpdateTunnel` and the Live Tunnel Editor (`#tun-edit-modal`) so newly added ports are checked without false-flagging the edited tunnel's own ports.
- **Dual-Pane SFTP & Folder-to-Server Transfer (`internal/api/pro.go`, `internal/api/storagebox.go`, `web/index.html`, `web/test-ops.js`, `web/simple.html`):**
  - Upgraded `POST /api/files/copy-between` to transfer both individual files and **complete directories** (recursive copy on Master or safe `tar.gz` streaming/extraction up to 25MB across servers).
  - Added **◫ 2x SFTP** side-by-side dual file managers inside the Terminal workspace (with draggable split resizer, `📦 Box` and `🔐 /root/cer` shortcuts, one-click `→`/`←` copy, inter-pane drag-and-drop, and OS file/folder drag-and-drop upload on both panes).
  - Added **◫ Dual SFTP** tab directly inside Master Storage Box alongside full subfolder browsing (`?path=`) and subfolder-aware uploads across all three UIs.
- **Automatic SSL Certificate Mirroring to Storage Box (`internal/api/cert_issuer.go`, `storagebox.go`, `api.go`):**
  - Every SSL certificate issued via Get SSL, Setup, TLS Settings, or Panel ACME is automatically mirrored as an uncompressed folder (`cert/<domain>/`) inside Master Storage Box (`/var/lib/mcontrol/cache/storage-box/cert/<domain>/`) in addition to `/root/cer/<domain>/`.
- **Domains Vertical Collapsible Sidebar & `...` Tools Menu (`web/index.html`, `web/test.css`, `web/test-ops.js`, `web/test-core.js`):**
  - Redesigned the Domains workspace into a 2-column Master-Detail layout matching Uptime Monitor, featuring a collapsible left sidebar grouped by **Cloudflare** and **ArvanCloud**, per-domain expandable record-type & matched-server summaries, inline expiry badges, a focused domain hero bar, collapsible domain accordions, click-to-copy records, and a compact **`...`** dropdown consolidating Sync, Sort, View, Expiry Check, and Settings.
- **Test UI (`MLicense NOC` Aesthetic) & Live Telemetry (`web/test.html`, `web/test.css`, `web/test-core.js`, `web/test-net.js`, `web/test-ops.js`):**
  - Redesigned the third interface ("Test / تست") with the boxed collapsible NOC sidebar, live background `probe-all` server polling, progressive per-server `live-pings` tunnel polling, country & custom server group management, tunnel grouping by server/engine, monitor heartbeat bars, DNS `🔒 SSL` shortcuts, improved multi-tunnel Topology SVG layout, and topbar update badge.

### 🐛 Critical Bug Fixes
- **Fixed Tunnel Delete Self-Termination Bug (`internal/api/tunnels.go`):** Replaced unsafe `pkill -9 -f 'mcontrol-tun-<id>'` (which killed the cleanup script's own `bash -c` shell before deleting `.service` files, interfaces, or `iptables` rules) with safe sequential teardown, PID-guarded orphan cleanup, `ip fou` and `ip xfrm policy` removal, kernel `ExecStop` iptables cleanup, and orphan tunnel-port sweeping (`buildOrphanTunnelPortSweepScript`).
- **Fixed `Get SSL` Certificate ZIP Download (`web/index.html`, `web/test-ops.js`, `web/simple.html`, `internal/api/cert_issuer.go`):** Replaced the unauthenticated `?token=` download link in `downloadMasterCertZip()` (which triggered `401 Unauthorized`) with authenticated `fetch()` + `Authorization: Bearer` Blob download, added `Content-Length`/`no-store` headers, and added Storage Box fallback lookup.
- **Fixed Domains Sort & Legacy Server Install Route (`web/index.html`):** Fixed `setMiniPref` for `domains` sort so both sidebar domains and records re-sort properly, fixed `#dom-more-pop` provider sync row layout, and redirected legacy `runInstall` from nonexistent `/api/servers/{id}/install` to `POST /api/servers/{id}/setup/run`.

### 🔒 Security, Reliability & CI/CD Hardening
- **Command Timeouts & Full Server Wipe (`internal/api/api.go`, `outbound.go`, `cert_issuer.go`, `sshclient/ssh.go`, `setup.go`):** Added `context.WithTimeout` guards to `journalctl`, `ping`, `systemctl is-active`, and Outbound `curl`/Xray scripts; added `pkill -9 -x gost` to full server wipe; removed unused certbot helper from `helpers.go`.
- **Fresh Bundle Manifests & PWA Cache (`internal/api/setup.go`, `.github/workflows/bundle.yml`, `web/sw.js`):** Added cache-busting query params and `Cache-Control: no-cache` headers for `bundle-manifest.json` on GitHub and ParsPack S3 mirror (reducing in-memory TTL to 2 minutes), and bumped PWA cache to `mcontrol-pwa-v303`.

## v1.0.7 (Stable)
- **Complete Mobile Web App (`web/simple.html`):**
  - Fixed 4 Web App API bugs (`waTunLogs`, `waDelStorage`, `waSaveMonitor` field preservation, and `waSavePanelName`).
  - Added full-panel parity features across Servers (SSH key auth, Test SSH, Speedtest, BBR tweak, Iran reachability check, Pair Peer, Listening Ports, Live Replace IP), Tunnels (Edit, 3-server Multi-Hop, full engine transports, IP Mode, Performance Preset, SNI, Free Port finder, Rotate Port, Speedtest, Traffic Reset, PMTU), Monitors (Bulk Import & Test Alert), Domains/DNS (Cloudflare & ArvanCloud API config, Add/Delete DNS records, SSL Certificate issuer + ZIP download), Cloud Datacenters (Hetzner, DigitalOcean, Linode management & import), Telegram Bot & Backup Alerts, Terminal Fleet Exec (`all`/`iran`/`foreign`), Storage Box Push-to-Server, Auto-Healer Run Now, and Settings (Viewer/Operator RBAC + Master Maintenance & Audit Logs).
- **Compact Hover-Drawer Top Navbar (`web/index.html`):** Unified top bar height (`38px`) and converted Version/Update, Backup, and Settings pills into compact icon buttons with smooth hover sliding drawers.
- **All-Protocol Tunnel Stability (`internal/api/tunnels.go`, `ops.go`, `server_replace.go`, `smart_tunnel.go`, `msmart.go`):**
  - Extended Rathole's right-sized kernel sysctl tuning (`128KB/8MB` TCP buffers + fast FIN/TW/orphan/`nf_conntrack` cleanup), dynamic `GOMEMLIMIT`, `OOMScoreAdjust=-500`, `TasksMax=infinity`, server-first sequential deploy/restart ordering, and hardened `CLOSE_WAIT` / listener health checks to Backhaul, GOST v3, Paqet, and kernel tunnels.
- **Monitor & Alert Upgrades (`internal/api/monitor.go`):** Compact Telegram Uptime alerts (`🔴`/`🟢 Name — DOWN/UP`) and 5-second fast-recovery polling while a monitor is DOWN.

## v1.0.6.17 (Beta)
- **Web App (`web/simple.html`) Overhaul:**
  - **100% Unified Localization:** Eliminated mixed FA/EN strings across dashboard cards, server/tunnel/monitor actions, modals, placeholders, and toast notifications.
  - **Smart Tunnel Creation:** Added a `✦ Smart Tunnel` mode inside the New Tunnel modal (`/api/tunnels/smart/start`, `/status`, `/stop`) with live scan progress and auto-failover toggle.
  - **MSmart Benchmark in Right Drawer:** Added `Benchmark` (`/api/tunnels/benchmark`, `/status`, `/stop`, `/clear`, `/history`) with live progress, ranked results, and one-tap tunnel deployment from top results.
  - **IRANSansX Typography:** Applied `IRANSansX` / `IRANSans` across the Web App while keeping monospace for IPs, ports, and logs.
  - **Device Theme & Color Tint Sync:** Added `Auto (Device)` theme mode syncing with `prefers-color-scheme` and system `AccentColor` (Material You / OS accent tint) with live updates.
  - **Truly Live Overview Dashboard:** Upgraded Overview polling to a 3-second `LIVE` loop reading real-time `net_rx_speed` / `net_tx_speed`, CPU/RAM/Disk metrics, TCP/UDP connections, and live tunnel pings/traffic.
  - **Official MControl Logo:** Replaced placeholder line icons on login and top bar with the signature MControl waveform "M" & cyan dot emblem.

## v1.0.6.16 (Beta)
- **Fix Global Width Leak & Responsive Tables:** Removed the `body:has(#sub-outbound.active)` override that was unintentionally stretching `.main-inner` and `#settings-shell` across tabs, restored native `960px` Settings shell alignment, removed forced `min-width` on `.ob-tbl`, and added clean ellipsis truncation for long outbound tags and server addresses on desktop and mobile.

## v1.0.6.15 (Beta)
- **Responsive Outbound Width:** Replaced the fixed ultrawide `1720px` Outbound container cap with a balanced responsive width (`min(1100px, 100%)`), lowered table `min-width` to `640px` (`580px` on mobile), and made the `#` and `Tag` columns adapt fluidly across desktop, tablet, and mobile viewports.

## v1.0.6.14 (Beta)
- **Outbound Table Cleanup:** Removed the `Country` and `Traffic` columns from the Outbound connections table (`web/index.html`) for a cleaner, more focused layout.

## v1.0.6.13 (Beta)
- **Outbound Table & Layout:** Renamed the masked exit IP column header from `Egress` to `Address` (and server host column to `Server`) and expanded the Outbound desktop container width up to `1720px` (`96vw`).

## v1.0.6.12 (Beta)
- **VMess Chip & URI Parsing:** Fixed VMess transport (`net`) and security (`tls`/`none`) detection in both `web/index.html` (`parseObUriChips`) and `internal/api/outbound.go` (supports URL-safe/unpadded Base64 JSON and URI-style `vmess://` links, and consistently displays `net` and `none`/`tls` chips like VLESS).

## v1.0.6.11 (Beta)
- **Outbound Table UI:** Expanded `Tag` column width (`min-width: 240px`, responsive `clamp`), larger tag typography, single-line ellipsis with full-name hover tooltip, and single-row protocol chips.
- **Direct Delete Action:** Added a dedicated delete button (`trash` icon with danger hover) directly next to the edit button on each outbound row and widened the `#` column to `152px`.

## v1.0.6.10 (Beta)
- **Deep Codebase Bug-Fix Sweep (`internal/api/monitor.go`, `internal/api/outbound.go`, `web/index.html`):**
  - Fixed `toggleMonitorEnabled()` silently resetting `repeat_alert_min` to `0` when pausing/resuming a monitor.
  - Fixed `handleMonitorCreate()` / `handleMonitorUpdate()` ordering so omitted `type` defaults to `http` BEFORE prepending `http://`, trimmed/normalized edited HTTP monitor targets, clamped `repeat_alert_min` (`0..1000`), and guarded `m.Retries < 1` in heartbeat repeat calculations.
  - Fixed `parseNodeSummary()` in `internal/api/outbound.go` to extract `host:port` from legacy Base64-encoded `ss://` links.
  - Fixed `vmess://` URI decoding & field refresh in `applyQuickSingleOutbound()` and `saveObAddModal()`, removed duplicated `ob-geo` assignment in `syncObCfgFromInputs()`, preserved clean latency cell styling during single-node tests, and wired `#ob-en` toggle to immediately start/stop Outbound cleanly.
- **Brand-New MControl Web App (PWA) Built From Scratch (`web/simple.html`, `main.go`, `web/index.html`, `web/sw.js`):**
  - Re-enabled Web App / PWA (`enableWebAppPWA = true` in `main.go`, `window.MC_WEBAPP_ENABLED = true` in `web/index.html`, manifest & Service Worker restored) while keeping Android APK UI disabled.
  - Designed a fresh, ultra-clean **MDesign** Web App from zero featuring:
    - **3-Tab Bottom Navigation Bar:** `Overview`, `Servers`, and `Tunnels`.
    - **Top-Right 3-Line Menu (`☰`) + Right-Side Slide-Out Vertical Drawer:** Smoothly slides from the right edge (with swipe-to-close) holding all remaining modules cleanly stacked vertically: `Uptime & Monitors`, `Outbound (Xray Core)`, `Domains & DNS`, `Tunnel Auto-Healer`, `Terminal`, `Storage Box`, `Backup & Restore`, `License & Updates`, and `Settings & Security` (+ 1-click switch to Desktop Panel).
    - Full **Dark & Light Mode** + **Bilingual Persian (RTL) & English (LTR)** support.
  - Bumped Beta version to `1.0.6.10` (Android `versionCode = 74`, PWA cache `mcontrol-pwa-v285`).

## v1.0.6.9 (Beta)
- **Removed Native Internal Tunnel Proxy Completely (`internal/api/outbound_tunnel.go`, `tunnels.go`, `ops.go`, `smart_tunnel.go`, `adopt.go`, `api.go`, `outbound.go`, `saas/router.go`, `web/index.html`):**
  - Removed the experimental Native Tunnel Proxy (`:10809`) core, routes, per-tunnel `ProxyPort` provisioning, and UI completely to keep tunnel configs and Master Outbound lean and clean.
- **Clean 2-Tab Outbound Architecture + Active Config Checkboxes + Uninstall Xray (`internal/api/outbound.go`, `internal/api/api.go`, `web/index.html`):**
  - Reorganized the **Outbound** section into two clean native tabs:
    - **Tab 1 — Settings (`تنظیمات`):** Prominent **Active Config Card** (live status, protocol/transport/security chips, address, egress IP, latency, Start/Stop/Test/Logs), **Routing & Usage** checkboxes (GitHub, Telegram, Foreign Nodes, Datacenter, Cloudflare, GeoIP + Load Balance controls), and **Xray Core Management** (version, Install/Update, Reinstall, and new **`POST /api/outbound/uninstall`** Uninstall Xray action).
    - **Tab 2 — Connections (`لیست کانکشن‌ها`):** Polished 8-column connections table with **selection checkboxes** to pick/activate configs cleanly, consistent MControl native buttons (`+ Outbounds`, `☁ Subscriptions`, `⋮ More`, `TCP | HTTP | Real delay`, `▶ Test all`, `↻`), and fixed Subscription sync/delete indexing.
  - Bumped Beta version to `1.0.6.9` (Android `versionCode = 73`, PWA cache `mcontrol-pwa-v284`).

## v1.0.6.8 (Beta)
- **Heartbeat-Based Repeat DOWN Alerts (`internal/api/monitor.go`, `internal/db/monitor.go`, `internal/api/api.go`, `web/index.html`):**
  - Switched per-monitor Repeat DOWN Alerts from minutes to **consecutive failed heartbeats** (default: **Every 3 heartbeats**; options: `Off / 1 / 2 / 3 / 5 / 10 / 15 / 30` heartbeats).
  - Driven directly by persisted SQLite `fail_streak` (`(failStreak - m.Retries) % repBeats == 0`), so repeat reminders stay exact even across panel restarts.
  - Bumped Beta version to `1.0.6.8` (Android `versionCode = 72`, PWA cache `mcontrol-pwa-v283`).

## v1.0.6.7 (Beta)
- **Per-Monitor Repeat DOWN Alert, No Port on HTTP & Zero Ping Sensitivity (`internal/db/monitor.go`, `internal/api/monitor.go`, `web/index.html`):**
  - Moved **`Repeat DOWN Alert`** (`repeat_alert_min`, default `5m`, options `Off / 1m / 2m / 5m / 10m / 15m / 30m / 60m`) directly into **each individual Monitor** (`monitors` SQLite table with automatic `ALTER TABLE` migration + `#mon-edit-modal`) so every monitor controls its own Telegram reminder schedule.
  - Completely removed Port inputs and automatic `:port` attachment for **`HTTP`/`HTTPS`** monitors across both Create/Edit Monitor and Import Monitors (`#mon-import-modal` now shows Port strictly for `TCP`).
  - Removed Ping/Latency sensitivity (`LatencyWarnMs` / `Ping Alert (ms)` / `HIGH LATENCY` warnings & alerts) from both the monitor UI (`#mon-edit-modal`, `#mon-cfg-modal`) and backend (`internal/api/monitor.go`) so monitors and tunnels are evaluated purely on live reachability/connection status, never penalized for high ping.
  - Bumped Beta version to `1.0.6.7` (Android `versionCode = 71`, PWA cache `mcontrol-pwa-v282`).

## v1.0.6.6 (Beta)
- **Repeat DOWN Alerts for Uptime Monitors (`internal/api/monitor.go`, `internal/api/api.go`, `web/index.html`):**
  - Added `repeat_alert_min` (`Repeat DOWN Alert`, default every `5` minutes; configurable `Off / 1m / 2m / 5m / 10m / 15m / 30m / 60m` in Uptime Bot Config) so DOWN monitors keep sending clean flagged Telegram reminders with total downtime duration until they recover.
- **Streamlined Create / Edit Monitor Modal (`web/index.html`):**
  - Removed cluttered fields from `#mon-edit-modal`: removed `Expected (Keyword)`, `Auto-Heal Linked Tunnel`, and `Public Status Display Name`, and hid `Monitoring Port` for `HTTP/HTTPS` monitors (showing it only for `TCP Port`).
  - Bumped Beta version to `1.0.6.6` (Android `versionCode = 70`, PWA cache `mcontrol-pwa-v281`).

## v1.0.6.5 (Beta)
- **Monitor Clone Button, Default `http://` Targets & Minimal Flagged Telegram Alerts (`internal/api/monitor.go`, `web/index.html`):**
  - Added a one-click **Clone** (`cloneMonitor`) button on every Uptime Monitor card to duplicate all settings into a new monitor immediately.
  - Made **`http://`** the default URL scheme for HTTP monitors across both the frontend modal (`#mn-target`, `formatMonitorTargetForType`, `applyPortToCustomTarget`, `saveMonitor`) and backend probing/saving (`internal/api/monitor.go`).
  - Streamlined Uptime Monitor Telegram alerts: automatically prepends the country **flag emoji** (resolved from linked server, linked tunnel, monitor name/country keywords, or target server match) next to the monitor name, and removed `Type`, `Probe`, `Reason` (error), and `Failed Checks` lines for clean, noise-free notifications.
  - Bumped Beta version to `1.0.6.5` (Android `versionCode = 69`, PWA cache `mcontrol-pwa-v280`).

## v1.0.6.4 (Beta)
- **Complete Table-First Redesign of Outbound Menus (`web/index.html`, `internal/api/outbound.go`, `internal/api/outbound_tunnel.go`):**
  - Redesigned both **Native Tunnel Proxy (`:10809`)** and **Xray Core (`:10808`)** menus into a sleek, ultra-accessible table layout with clean top action bars (`+ Outbounds` / `+ Enable Proxy`, `☁ Subscriptions`, `⋮ more` popover, segmented **`TCP` | `HTTP` | `Real delay`** probe switcher, **`▶ Test all`**, and `↻` refresh).
  - Unified table columns: `#` (row index + circular Edit/More actions), `Tag` (name + colored protocol/transport/security mini-badges), `Address` (click-to-copy monospace pill), `Egress` (with one-click header eye toggle to mask/reveal exit IPs), `Country` (flag + ISO code), `Traffic` (`↑ / ↓`), `Latency`, and circular lightning **`⚡ Check`** buttons.
  - Added clean modals for **Add / Edit Outbound URI**, **Subscriptions Management**, and **Logs / Diagnostics** to eliminate visual clutter while keeping all controls one click away.
  - Upgraded both `POST /api/outbound/realdelay` and `POST /api/tunnel-proxy/ping` to support all 3 probe modes (`tcp`, `http`, `real_delay`) and automatically capture live **Egress IP** & **Country Code**.
  - Bumped Beta version to `1.0.6.4` (Android `versionCode = 68`, PWA cache `mcontrol-pwa-v279`).

## v1.0.6.3 (Beta)
- **Full Separation of Native Tunnel Proxy & Xray Core Outbounds (`internal/api/outbound_tunnel.go`, `internal/api/outbound.go`, `internal/api/api.go`, `internal/api/datacenter.go`, `internal/api/monitor.go`, `internal/api/telegram.go`, `internal/api/terminal.go`, `internal/saas/router.go`, `web/index.html`):**
  - **100% Independent Cores, Configs, Ports & APIs:**
    - **Native Tunnel Proxy** now runs on its own dedicated SOCKS5 port **`127.0.0.1:10809`**, stores its own independent config (`tunnel_proxy_outbound_json`), and exposes dedicated routes (`/api/tunnel-proxy/status`, `/save`, `/stop`, `/test`, `/logs`, `/ping`, `/enable-ports`) — never interfering with or stopping Xray Core.
    - **Xray Core** remains 100% isolated on **`127.0.0.1:10808`** (`mcontrol-outbound.service`, `master_outbound_json`, `/api/outbound/*`).
    - All Master consumers (GitHub, Telegram, Foreign SSH/Peer, Cloudflare, Datacenter, GeoIP, Monitors, Terminal) automatically route via whichever core is enabled & active for that feature (preferring Native Tunnel Proxy `:10809` when active, falling back seamlessly to Xray Core `:10808`).
  - **Real End-to-End Proxy Ping (`POST /api/tunnel-proxy/ping`):**
    - Added per-tunnel **`⚡ Ping`** and **`⚡ Ping All`** for Native Tunnel Proxies measuring real HTTP 204 round-trip latency through `Iran:<ProxyPort>` ➔ Foreign SSH ➔ `gstatic.com/generate_204`, caching live ping results (`ms` / `TIMEOUT`), and automatically prioritizing the lowest-ping tunnel in Auto-Failover mode.
  - **Completely Separate Outbound Sub-Menus (`web/index.html`):**
    - Split `#sub-outbound` into two completely independent menus (**`⚡ Tunnel Proxy (Native) :10809`** and **`⚡ Xray Core :10808`**) with live status dots, separate toolbars, separate Start/Stop/Test/Logs buttons, separate routing checkboxes, separate banners, separate log consoles, and dedicated Tunnel Proxy ping/failover controls.
  - Bumped Beta version to `1.0.6.3` (Android `versionCode = 67`, PWA cache `mcontrol-pwa-v278`).

## v1.0.6.2 (Beta)
- **Built-in Per-Tunnel Proxy Port (Auto `+1` Conflict Resolution) (`internal/api/tunnels.go`, `internal/api/ops.go`, `internal/api/smart_tunnel.go`, `internal/api/adopt.go`):**
  - Every newly created or Smart-deployed tunnel automatically provisions a dedicated encrypted **Proxy Port** (`proxy_port`, starting at `10810`) forwarding `Iran:<ProxyPort>` ➔ `Foreign:127.0.0.1:<ForeignSSHPort>` across **all tunnel engines** (`Backhaul`, `Rathole`, `GOST v3`, `Paqet`, `GRE`, `IP6GRE`, `VXLAN`, `WireGuard`).
  - Automatically checks both panel DB tunnels AND live `ss -H -tuln` listening ports on the Iran server; if the port is busy, increments **`+1`** (`10810 → 10811 → 10812...`) and returns the assigned port & shift notice.
  - Added `POST /api/outbound/tunnel-proxy/enable` so existing tunnels created on earlier versions can enable a dedicated proxy port (with automatic `+1` resolution) in one click.
- **Native Go Tunnel-Proxy Master Outbound — Zero Xray, Multi-Tunnel Failover (`internal/api/outbound_tunnel.go`, `internal/api/outbound.go`, `internal/api/api.go`, `web/index.html`):**
  - Added an in-process pure-Go RFC 1928 **SOCKS5** server on `127.0.0.1:10808` that routes Master Panel traffic (GitHub, Telegram, Foreign SSH/Peer, Cloudflare, Datacenter, GeoIP, Monitors) directly through your active tunnels' SSH-encrypted proxy ports — **zero Xray binary, zero subscriptions, automatic Multi-Tunnel Failover**, and Foreign-side DNS resolution.
  - Added a 2-mode Engine Switcher in the **Outbound** tab (**`⚡ Tunnel Proxy (Native)`** | **`Xray Core`**), Tunnel Pool selector, 1-click proxy-port enablement for older tunnels, live Tunnel Proxy active banner, and `Proxy :<port>` pills on tunnel cards.
  - Bumped Beta version to `1.0.6.2` (Android `versionCode = 66`, PWA cache `mcontrol-pwa-v277`).

## v1.0.6.1 (Beta)
- **Fix Xray-core 26.11+ `allowInsecure` Validation Error (`internal/api/outbound.go`):**
  - Removed deprecated `"allowInsecure"` key from `tlsSettings` in `buildStreamSettings()` (which caused Xray `26.11.9+` to fail with `The feature "allowInsecure" has been removed`) and added native support for Xray 26+ `pcs` (`pinnedPeerCertSha256`) and `vcn` (`verifyPeerCertByName`) URI parameters.
- **Add Clean Wipe & Reinstall Xray Core Action (`internal/api/outbound.go`, `internal/api/api.go`, `web/index.html`):**
  - Added `POST /api/outbound/reinstall` (`handleOutboundReinstallCore`) and the **`↺ Reinstall Xray`** button in the Outbound toolbar to stop `mcontrol-outbound.service`, delete old Xray binaries/configs, download a fresh Xray Core cleanly, and auto-restart Outbound if enabled.
- **Clean Up Outbound & Settings Header UI (`web/index.html`):**
  - Removed the `Help` button from the Settings sub-tabs bar (`#tab-settings .sub-tabs`).
  - Removed the redundant `Master Outbound (Xray Core)` header block above Card 1 and moved the compact `↻` Refresh button and status badge cleanly into Card 1's toolbar.
  - Bumped Beta version to `1.0.6.1` (Android `versionCode = 65`, PWA cache `mcontrol-pwa-v276`).

## v1.0.6 (Stable)
- **Web App (PWA / Simple Mode) & Android App Temporarily Disabled (`main.go`, `web/index.html`):**
  - Turned OFF Web App (`enableWebAppPWA = false` in `main.go`, `window.MC_WEBAPP_ENABLED = false` in `web/index.html` — manifest disabled, old Service Workers automatically unregistered & caches cleared, Simple Mode switcher hidden) and Android App download UI (`window.MC_ANDROID_APP_ENABLED = false` — hidden on Login & Settings) while keeping all underlying files (`web/simple.html`, `web/sw.js`, `web/manifest.json`, `app/`) intact for a clean UI redesign from scratch.
- **Suppress Duplicate "Tunnel Found" Detections When Same Source, Destination & Ports Already Exist (`internal/api/adopt.go`, `internal/api/setup.go`):**
  - Added post-enrichment matching (`detectedMatchesExistingTunnel`) in `scanMControlOnServer` so any on-server tunnel whose source server, destination server, and forwarded ports (or identical token/subnet) already exist in the panel database is automatically treated as `AlreadyInPanel = true` and hidden from Tunnel Found and Missing Peers.
  - Upgraded `setupInspectScript` and `countUnadoptedTuns` in `internal/api/setup.go` to extract and compare forwarded ports against existing panel tunnels on each server, preventing duplicate blue "Tunnel Found" server-card badges.
- **v1.0.6 Stable Consolidation Highlights (all verified changes from `v1.0.5.14`–`v1.0.5.33`):**
  - **Gigabit Tunnel Overhaul:** Full 32 MB BBR/`fq`/`tcp_rmem`/`tcp_wmem` tuning across all engines, Backhaul Gigabit smux (`Max Speed` default + fixed `WS`/`WSMUX` framing), GOST v3 parallel **`TLS`** / **`WSS`** + 16 MB/32 MB smux + Virtual IP Architecture (`mcvip<id>` + reboot-persistent `ExecStartPre`) + dynamic `GOMEMLIMIT`, Iran-optimized `#1–#7` engine rankings, and distinct 11-engine color palette.
  - **Smart Tunnel (`✦ SMART`) & Advanced MSmart Auto-Healer:** Glowing `✦ SMART` badge with 1-click Auto-Switch toggle, dedicated **Auto-Healer** toolbar/modal & `[🛡️✓] ON` card badge, and automatic MSmart protocol replacement preserving exact forwarded ports when a restart fails to recover connectivity.
  - **Two-Stage Fast Server Setup & Instant Server Edit/Replace:** Stage 1 (required tunnel engine only) ➔ immediate DNS & tunnel rebuild ➔ Stage 2 (remaining engines & prerequisites in background), Enter-key submit with seamless previous-password reuse, left-only fast stackable multi-server minimize dock, and anti-freeze non-overlapping polling.
  - **Complete 1:1 Master Server Clone Backup & Restore:** Fixed SHA-256 AES-GCM key derivation, SQLite `PRAGMA quick_check` verification, Panel SSL + full Storage Box folder preservation, automatic host firewall & systemd port reconciliation, smart post-restore URL redirect, and 1-click First-Time Setup server clone.
  - **Storage Box, Terminal, SFTP, Adopt & Login Polish:** Full folder upload/download/push in Storage Box, SFTP root `/` with symlink directory resolution, persistent Terminal Custom IP History & Saved Credentials, full Rathole/Backhaul/GOST/Iran-side Tunnel Found detection, visible inline login errors (`z-index: 4200`), and Multi-Tenant UI cleanly gated behind feature flag.
  - Official 3-segment Stable release **`v1.0.6`** (Android `versionCode = 64`, PWA cache `mcontrol-pwa-v275`).

## v1.0.5.33 (Beta)
- **Upgraded Healer Shield-Check Badge (`[🛡️✓] ON` / `[🛡️] OFF`) (`web/index.html`):**
  - Replaced the emoji shield on tunnel cards with an explicit crisp inline SVG **Shield-with-Checkmark** icon plus **`ON`** (green) when enabled and outline shield plus **`OFF`** when disabled.
- **Advanced MSmart Auto-Switch Tunnel Healer (`internal/api/tunnels.go`, `internal/api/smart_tunnel.go`, `web/index.html`):**
  - Upgraded `tryAutoHealTunnel` with post-restart live end-to-end connectivity verification (`verifyTunnelConnectedNow`): if a disconnected tunnel fails to recover after restart (and `msmart_auto_switch` is enabled — ON by default), the Healer immediately runs a fast isolated **MSmart** protocol probe across Iran-optimized alternative engines/transports (`Backhaul MUX`, `Rathole`, `GOST v3`, `GRE`/`IP6GRE`).
  - Automatically replaces the broken tunnel in-place with the fastest working alternative while preserving the **exact same forwarded ports**, tunnel ID, name, servers, and Virtual IPs, cleaning old engine configs/interfaces/iptables, recording the heal event, and sending a detailed Telegram alert.
  - Added the **MSmart Auto-Switch** toggle (`#th-msmart`) inside the Tunnel Auto-Healer modal.
- **Fix Tunnel Found Destination (`PeerHost` / `PeerServerID`) Detection on Iran Servers (`internal/api/adopt.go`, `internal/api/helpers.go`):**
  - Fixed `ss -tnH state established` column mismatch (`$4`/`$5` was always empty because `state established` drops the State column) by using `$(NF-1)` / `$NF` and querying `ss` directly per tunnel control port (preventing thousands of user VPN connections from crowding out control ports).
  - Added `CFG_R='...'` parsing for kernel tunnel `.sh` scripts (`GRE`/`IP6GRE`/`VXLAN`/`WireGuard`/`IPIP`), live `ip tunnel`/`wg show` fallback, and `::ffff:` IPv4-mapped IPv6 stripping in both `splitHostPortLoose` and `hostMatches`.
  - Added cross-server opposite-role matching (`Token` / `TunnelPort` + `Engine`) so even idle or temporarily disconnected Iran tunnels automatically resolve their Foreign peer server.
  - Bumped Beta version to `1.0.5.33` (Android `versionCode = 63`, PWA cache `mcontrol-pwa-v274`).

## v1.0.5.32 (Pre-Stable Final Debug)
- **Final Deep Pre-Stable Audit & 9 Critical/High Bug Fixes:**
  - **Fix Broken `sed` Panel-ID Stamping & Kernel/GOST Unit Rename (`internal/api/adopt.go`):** Fixed literal-newline `sed` syntax error in `renameMCUnitScript()` (using proper `\n`) so adopted tunnels are reliably stamped with `# MControl-Panel-ID:`, and synchronized `mctun<id>`, `mcvip<id>`, and `mc_tun_<id>` inside renamed `.sh`, `-prep.sh`, and `.service` files with old interface/iptables cleanup.
  - **Fix Non-Atomic SQLite Write on Live SaaS Restore (`internal/api/api.go`):** Updated `restoreSaaSTenantZipEntries()` to write `.restore.tmp` + `os.Rename()` atomically and purge stale `-wal`/`-shm` files so open SQLite handles cannot corrupt restored databases before restart.
  - **Fix Port Lockout Risk on Setup & Address Port Change (`internal/api/api.go`):** Invoked `reconcileRestoredMasterHost()` inside both `handleSetupComplete()` and `handleSaveAddress()` to automatically open the new port in `ufw`/`firewalld`/`iptables`/`ip6tables` and sync `-port` in `mcontrol.service`.
  - **Fix Smart Tunnel Auto-Switch Teardown, GOST Order & Panel-ID Stamp (`internal/api/smart_tunnel.go`):** Passed `h.panelInstanceID()`, cleaned old-engine configs/interfaces/iptables before switching engines, and enforced Foreign-first deployment order when auto-switching to `GOST v3`.
  - **Fix Default Transport in `handleCreateTunnel` (`internal/api/tunnels.go`):** Set engine-accurate default transports (`tls` for `gost`, `kcp` for `paqet`, `raw` for kernel engines) when `transport` is omitted.
  - **Fix Hidden Tenants Checkbox Leaking into Partial Backup/Restore (`web/index.html`):** Filtered `.m4-bk-sec:checked` and `.m4-rs-sec:checked` by visible rows in `m4RunModularBackup()` and `m4RunModularRestore()` (Full Backup/Restore remains 100% complete).
  - **Fix SFTP Root `/` Fallback Consistency (`web/index.html`):** Aligned `tmSftpMkdir()` and `tmSftpUploadEntries()` empty-path fallback from `/root` to `/`.
  - **Upgrade Simple Mode Login Feedback & Throttling (`web/simple.html`):** Added inline `#sl-err` alert banner with localized error messages & password re-focus/select, throttled license polling (`4s` → `15s`), and added `GOST v3` to Simple Mode tunnel creation.
  - **Sync Android App Tunnel Creator (`app/.../TunnelsScreen.kt`):** Added `gost` engine & transport selector (`tls`, `wss`, `mtls`, `mwss`, `grpc`, `quic`) for full parity with the backend.
  - Bumped Pre-Stable version to `1.0.5.32` (Android `versionCode = 62`, PWA cache `mcontrol-pwa-v273`).

## v1.0.5.31 (Beta)
- **Hide Multi-Tenant / SaaS UI Behind Feature Flag (Code Preserved Intact) (`web/saas-dnd.js`, `web/index.html`):**
  - Added `window.MC_SHOW_MULTI_TENANT_UI = false` feature flag in `web/saas-dnd.js` to hide the navbar Tenants button (`#nav-saas-bubble`), SuperAdmin Multi-Tenant modal (`#saas-modal`), Default Tenant Theme button, Settings Multi-Tenant checkbox (`#set-tenants`), and Backup/Restore `SaaS Tenants` rows — while keeping the entire backend (`internal/saas/*`), Drag & Drop order persistence, and backup/restore compatibility 100% intact for future re-enabling.
  - Bumped Beta version to `1.0.5.31` (Android `versionCode = 61`, PWA cache `mcontrol-pwa-v272`).

## v1.0.5.30 (Beta)
- **Fix Silent Login Error on Wrong Password (`web/index.html`):**
  - Raised `#mc-task-toasts` `z-index` from `1060` to `4200` so error toasts are no longer hidden behind `#login-screen` and `#setup-screen` (`z-index: 3000`).
  - Added a dedicated high-contrast inline error banner (`#login-err`) inside `#login-form` with bilingual Persian/English messages, subtle shake feedback on wrong password, automatic password re-focus/select, and instant clear-on-type.
  - Bumped Beta version to `1.0.5.30` (Android `versionCode = 60`, PWA cache `mcontrol-pwa-v271`).

## v1.0.5.29 (Final Beta)
- **Complete 1:1 Master Server Clone Backup & Restore Architecture (`internal/db/backup.go`, `internal/api/api.go`, `internal/api/telegram.go`, `internal/saas/router.go`, `web/index.html`):**
  - **100% Complete Server Snapshot:** Full backups (both Web UI and Telegram) now package `mcontrol.db` (`VACUUM INTO`), `.secret.key`, Panel SSL (`tls.crt` + `tls.key`), all **Storage Box** files & nested folders (up to 128 MB), **SaaS Multi-Tenant** databases/keys/SSL/storage (`saas/saas_master.db` + `saas/tenants/u_<id>/*`), and a rich `backup-meta.json` with SHA-256 checksums and exact item counts.
  - **Zero-Brick Integrity Verification & 256 MB Upload Support:** Every restore verifies ZIP structure, optional `SHA-256` checksums, and runs SQLite `PRAGMA quick_check` before touching live files (while preserving `.bak` rollback copies).
  - **Automatic New-Server Port/Firewall/Systemd Reconciliation:** On Full Restore (or `settings`/`ssl` restore), MControl automatically opens the restored `panel_port` in `iptables`/`ip6tables`/`ufw`/`firewall-cmd`, updates `-port <port>` in `/etc/systemd/system/mcontrol.service`, and reloads `systemd` so migrating to a brand-new server never causes firewall lockouts.
  - **Smart Post-Restore Redirect:** Restore responses return `restored_port`, `restored_web_path`, `restored_https`, and `restored_domain` so the browser automatically redirects to the exact restored panel URL (`http/https`, new port, secret web path) with a clear clickable link.
  - **One-Click First-Time Setup Clone (`POST /api/setup/inspect-backup`, `POST /api/setup/restore`):** Added a **Clone From Previous Server Backup (.zip)** box directly on the First-Time Setup screen (`#setup-screen`, strictly locked to `!IsSetupDone()`) so a brand-new server clones the entire old server in one upload before creating dummy credentials.
  - **Rich Inspect Preview & `tenants` Section:** Added the **SaaS Tenants** section to modular Backup/Restore and upgraded Inspect to show exact counts (Servers, Tunnels, Monitors, SSH Profiles, SSL, Storage Box files, Tenants, Port & Web Path).
  - Bumped 4-segment Final Beta version to `1.0.5.29` (Android `versionCode = 59`, PWA cache `mcontrol-pwa-v270`).

## v1.0.5.28 (Beta)
- **Fix Tunnel Found / Auto-Adoption Forwarded Ports Detection for All Engines (`internal/api/adopt.go`, `internal/db/db.go`):**
  - **Fix Rathole Forwarded Ports & Control Port Bug:** Replaced flat TOML key overwrites with section-aware TOML parsing (`[server]` vs `[server.services.*]` / `[client.services.*]`) and fixed `mcRHServiceRe` to match `tcp_<port>`, `udp_<port>`, `p<port>`, and explicit `bind_addr`/`local_addr` ports — eliminating the bug where Rathole's last forwarded port overwrote the tunnel control port and left `Fwd:` empty.
  - **Fix Backhaul Port Parsing (`IPv4`, `v64`, `v46`, Ranges & Multi-Line):** Replaced narrow `mcPortPairRe` with full multi-line `ports = [...]` parsing supporting `"[::]:443=127.0.0.1:443"`, `"0.0.0.0:443=[::1]:443"`, `"443=127.0.0.1:443"`, `"443=443"`, and port ranges.
  - **Cross-Peer Port Enrichment (Fixes `Ports: —` When Adopting from Foreign):** Automatically inspects the peer Iran server when adopting from a Foreign node (e.g., Backhaul `[client]` or Kernel `.2` or GOST relay) so all forwarded ports are recovered both in the scan preview and during adoption.
  - **Add Full GOST v3 & IP6GRE Support in Tunnel Found:** Distinguished GOST v3 YAML (`chains:` / `mc-relay` / `fwd-tcp-*`) from Paqet YAML, extracted GOST transports (`tls`/`wss`/`mtls`/`mwss`/`grpc`/`quic`) and forwarded ports, prevented VXLAN/WireGuard control `--dport` rules from leaking into forwarded ports, synced `-prep.sh` in `renameMCUnitScript`, and hardened `handleDeleteDetectedMControl` with exact boundary iptables regex + `mcvip` cleanup.
  - **Fix Adopted Tunnel Status (`running` ➔ `active`):** Fixed `handleAdoptMControl` saving adopted active tunnels with `"running"` instead of `"active"` (which caused Auto-Healer and Watchdog to skip them) and added an automatic SQLite migration (`UPDATE tunnels SET status='active' WHERE status='running'`) for previously adopted tunnels.
  - Bumped 4-segment Beta version to `1.0.5.28` (Android `versionCode = 58`, PWA cache `mcontrol-pwa-v269`).

## v1.0.5.27 (Beta)
- **Deep Multi-Subsystem Bug Fixes (`internal/api/tunnels.go`, `internal/api/ops.go`, `internal/api/setup.go`, `internal/api/server_replace.go`, `internal/api/monitor.go`, `internal/api/smart_tunnel.go`, `internal/api/msmart.go`, `internal/api/adopt.go`, `internal/api/telegram.go`, `internal/updater/updater.go`, `install.sh`):**
  - **Fix Orphaned `-prep.sh` Scripts on Tunnel Delete/Update/Test:** Updated all tunnel teardown scripts across 7 Go files (`tunnels.go`, `ops.go`, `server_replace.go`, `smart_tunnel.go`, `msmart.go`, `adopt.go`, `telegram.go`) to remove `/etc/mcontrol/tunnels/<unit>-*` alongside `<unit>.*` so GOST v3 `-prep.sh` scripts never linger on remote servers.
  - **Fix Stale In-Memory Cache & Healer State on Deleted/Stopped Tunnels (`internal/api/tunnels.go`):** Cleaned `tunLiveCache`, `tunLiveCacheAt`, `tunFailStreak`, `tunHealerLast`, and `tunHealerPeriodic` in `handleDeleteTunnel`, and reset `tunFailStreak` on manual `stop`/`start`/`restart` in `handleTunnelAction`.
  - **Fix Direct Tunnel (`GOST v3` / `Paqet`) Restart Ordering (`internal/api/tunnels.go`, `internal/api/monitor.go`):** Restarted Foreign listener strictly before Iran forwarder in `handleTunnelAction` (`start`/`restart`) and `autoHealLinkedTunnel` to eliminate transient handshake errors.
  - **Fix `stageDir` Overlap Race & Missing `gost` in Fresh Install Wipe (`internal/api/setup.go`):** Added nanosecond nonce to `/tmp/mc-live-setup-<id>-<ns>` so Stage 1 cleanup can never delete Stage 2 background extraction, and added `gost` to `wipeCmd` during Fresh Install.
  - **Fix Missing `realm` Forwarder Detection in Stage 1 Server Replace (`internal/api/server_replace.go`):** Added `"realm"` to `neededEngines` when a kernel tunnel uses `Forwarder == "realm"`.
  - **Fix Empty Beta Changelog When Only Iran Mirror Is Reachable (`internal/updater/updater.go`):** Updated `CheckAll()` to read Beta changelog from `res.BetaMirror` when `res.Beta` (GitHub) is unavailable on Iran Master servers.
  - **Fix `install.sh` Interactive Menu Hardcoding Beta/Direct:** Added interactive Source (`Foreign GitHub` / `Iran ParsPack Mirror`) and Channel (`Stable` / `Beta`) selection inside Option 1 (Install) and Option 2 (Update) while keeping all CLI flags unchanged.
- **Complete Ground-Up Rewrite of `README.md` & `README.fa.md`:**
  - Rebuilt both English and Persian READMEs from scratch with one-click copyable install commands for **Stable**, **Stable + Engines**, **Beta**, **Beta + Engines**, and **Interactive Menu** from both **GitHub Main** and **Iran ParsPack Mirror**, plus updated architecture, 8-engine comparison, Smart Tunnel / Auto-Healer / Storage Box / Backup docs, and CLI reference.
  - Bumped 4-segment Beta version to `1.0.5.27` (Android `versionCode = 57`, PWA cache `mcontrol-pwa-v268`).

## v1.0.5.26 (Beta)
- **Unified Fast Left-Side Task Popups (`web/index.html`):**
  - Pinned both `#m4-srv-rep-dock` and `#mc-task-toasts` physically to the **left side only** (`left: 18px !important; right: auto !important;`) and suppressed duplicate `#mc-task-toasts` cards (`noToast: true`) while `#m4-srv-rep-dock` tracks a server job — eliminating dual left+right popups.
  - Made task popups significantly faster and snappier: light GPU-friendly blur, `110ms` transitions, faster live polling (`500ms` replace / `450ms` setup), and faster post-completion dismissal (`2.0s`).
- **Two-Stage Setup & Prerequisites Pipeline (`internal/api/setup.go`):**
  - Split server installation cleanly into **Stage 1: Tunnel Engines** (`Backhaul`, `Rathole`, `GOST v3`, `Paqet`, `Xray Core`, `Realm` + kernel modules + immediate tunnel restart) and **Stage 2: Prerequisites & Tools** (`curl`, `unzip`, `jq`, `iperf3`, `speedtest`, `APT` — skipping `apt-get update` when OS packages are already present).
  - Added `engines_only` and `prereqs_only` actions to `POST /api/servers/{id}/setup/live`, plus surgical `ensureSpecificEnginesInstalled` and non-blocking `startBackgroundServerRestSetup` helpers.
- **Ultra-Fast Smart Server Edit / Replace (`internal/api/server_replace.go`):**
  - Detects the exact tunnel engine(s) actively used on the edited/replaced server and downloads **ONLY those required engine(s)** in Stage 1 (via direct single-binary/Master cache or targeted extract) before updating DNS and rebuilding tunnels immediately — cutting edit/replace duration from minutes to seconds.
  - Automatically downloads remaining engines (Stage 1b) and prerequisites (Stage 2) asynchronously in the background after tunnels are back online, and applies Foreign-first deployment order for `gost` tunnels.
  - Bumped 4-segment Beta version to `1.0.5.26` (Android `versionCode = 56`, PWA cache `mcontrol-pwa-v267`).

## v1.0.5.25 (Beta)
- **Fix Backup & Restore Credentials, Complete Data & Certificates (`internal/db/backup.go`, `internal/api/api.go`, `internal/api/telegram.go`, `web/index.html`):**
  - Fixed critical AES-GCM key derivation bug in `decryptWithKey()` (`internal/db/backup.go`): now hashes `.secret.key` with `sha256.Sum256(srcKey)` (matching `db.Open()`), restoring all server passwords, SSH profiles, Cloudflare/Arvan keys, Telegram bot tokens, and Terminal saved hosts cleanly across servers.
  - Fixed `m4BakSyncFull('rs')` silently downgrading Full Backups without optional `tls.crt` into Partial Restore; added explicit `full=1` flag and restored `users` table + section-specific settings (`ui_server_groups_json`, `term_custom_hosts`, `smart_autofailover_json`, `tunnel_healer_cfg`, `tunnel_healer_log`) in Selective Restore.
  - Included both Panel SSL certificates (`tls.crt` + `tls.key`) AND all Storage Box certificates/files (`storage-box/...`) in manual and Telegram backups, with full atomic restore (also fixing Telegram restore to use `ReplaceFiles` and clear stale SQLite `-wal`/`-shm` files).
- **Multi-Server Stackable Minimize Dock & Fix Panel UI Freeze (`web/index.html`):**
  - Replaced single-job `#m4-srv-rep-dock` state with a multi-server `_m4SrvRepJobs` map + stackable bottom-right dock cards so multiple concurrent server replacements/reinstalls can be minimized, tracked, restored, or dismissed independently without getting stuck.
  - Replaced overlapping `setInterval` polling with a single non-overlapping coalesced poller, paused heavy background probes (`backgroundProbeServers`, `syncServersQuiet`, `mcBgCheckServersMeta`) while server jobs are active, throttled license polling (`4s` → `15s`), and added safe `AbortController` timeouts so the browser's 6-connection pool never freezes.
- **Edit Server `Enter` Key & Seamless Previous-Password Reuse (`web/index.html`, `internal/api/server_replace.go`, `internal/api/api.go`):**
  - Added `Enter` key submission across all fields in `#m4-edit-srv-modal` (`Name`, `IP`, `Username`, `Password`, `Saved Profile`) with double-submit protection.
  - Leaving the password field blank and pressing `Enter` seamlessly reuses the server's existing stored SSH password without requiring re-entry.
  - Bumped 4-segment Beta version to `1.0.5.25` (Android `versionCode = 55`, PWA cache `mcontrol-pwa-v266`).

## v1.0.5.24 (Beta)
- **Remove Xray Direct Tunnel Engine Completely (`internal/api/tunnels.go`, `internal/api/ops.go`, `internal/api/smart_tunnel.go`, `internal/api/msmart.go`, `web/index.html`):**
  - Removed the `xray` tunnel engine from backend deployment, Live Tunnel Editor, Smart Tunnel, MSmart Benchmark, `+ New Tunnel` (re-ranked `#1–#7`), Wizard, and tunnel badge styles while keeping `xray` Core intact for Master Outbound.
- **GOST v3 Gigabit Speed Overhaul (`internal/api/tunnels.go`, `internal/api/smart_tunnel.go`, `internal/api/msmart.go`, `web/index.html`):**
  - Eliminated the ~50–90 Mbps GOST v3 bottleneck caused by the 1 MB `mux.maxStreamBuffer` / 4 MB `mux.maxReceiveBuffer` BDP cap and single-connection smux Head-of-Line blocking.
  - Added parallel non-multiplexed **`tls`** (ranked `#1 ★`) and **`wss`** (`#2 ★`) transports to GOST v3 so every stream gets its own independent TLS/WSS BBR connection with zero smux overhead or Head-of-Line blocking.
  - Upgraded `mtls` and `mwss` smux buffers to `mux.maxStreamBuffer: 16 MB`, `mux.maxReceiveBuffer: 32 MB`, `mux.maxFrameSize: 65535`, added `nodelay: true` + `bufferSize: 65536` on forwarder/relay handlers, and raised `GOGC` from `50` to `100` (with 60% RAM `GOMEMLIMIT` OOM protection intact).
  - Bumped 4-segment Beta version to `1.0.5.24` (Android `versionCode = 54`, PWA cache `mcontrol-pwa-v265`).

## v1.0.5.23 (Beta)
- **Fix Backhaul `WS` / `WSMUX` Failures & False `[INFO]` Error Masking (`internal/api/tunnels.go`, `internal/api/msmart.go`, `internal/api/smart_tunnel.go`):**
  - Fixed WebSocket data-pool stalls on `ws` and `wsmux` by disabling `aggressive_pool`, capping `mux_framesize` to `32768` (preventing 64 KB WebSocket frame overflow) and tuning pool/buffer sizes safely in both `tunnels.go` and `msmart.go`, plus extending settle time for `ws`/`wsmux` in `smart_tunnel.go`.
  - Fixed a log-parser bug in `smart_tunnel.go` where bare `"tls"` matched `uTLS=chrome` inside `[INFO] ws control channel established successfully` lines and overwrote real error messages.
- **Fix Xray Direct Speed Tests (`internal/api/tunnels.go`):**
  - Removed `xtls-rprx-vision` flow from `xray:reality` (keeping full VLESS + REALITY + uTLS Chrome TLS 1.3 encryption & anti-probe without Vision's TLS-only filter stalling raw TCP/speedtest streams or clashing with inner REALITY), switched `xray:xhttp` from `"auto"` (`packet-up`) to `"stream-up"`, and removed `tcpFastOpen` from `xrSockOpt` to eliminate handshake stalls.
  - Upgraded `POST /api/tunnels/{id}/speedtest` with dual-stack `127.0.0.1` ➔ `::1` fallback and automatic isolated ephemeral speed testing whenever all live forwarded ports are busy on Foreign (e.g. 3x-ui/Xray active), so clicking **Speedtest** on Xray (and all userspace tunnels) always reports real RTT + Mbps throughput without disturbing live traffic.
- **Remove Realm Direct Tunnel Engine Completely (`internal/api/tunnels.go`, `internal/api/ops.go`, `internal/api/smart_tunnel.go`, `internal/api/msmart.go`, `web/index.html`):**
  - Removed the `realm` tunnel engine from backend orchestration, Live Tunnel Editor, Smart Tunnel, MSmart Benchmark, `+ New Tunnel` (re-ranked `#1–#8`), Wizard, and tunnel badge styles.
  - Bumped 4-segment Beta version to `1.0.5.23` (Android `versionCode = 53`, PWA cache `mcontrol-pwa-v264`).

## v1.0.5.22 (Beta)
- **Smart Tunnel Badge (`✦ SMART`) & Interactive Auto-Switch Control on Tunnel Cards (`internal/api/tunnels.go`, `internal/api/smart_tunnel.go`, `web/index.html`):**
  - Added persistent `smart_tunnel: true` marker to `backhaulExtraOpts` for all tunnels deployed by Smart Tunnel (while also auto-detecting existing Smart Tunnels that already have `smart_autofailover_json` policies).
  - Rendered a distinct glowing **`✦ SMART`** badge next to the engine badge on Smart Tunnel cards (with backup protocol count & auto-switch status in tooltip, plus one-click toggle for Smart Auto-Switch ON/OFF via `POST /api/tunnels/smart/autofailover`).
  - Added Foreign-first deployment ordering for direct engines (`gost`, `xray`, `realm`) when auto-deployed as the Smart Tunnel winner.
  - Bumped 4-segment Beta version to `1.0.5.22` (Android `versionCode = 52`, PWA cache `mcontrol-pwa-v263`).

## v1.0.5.21 (Beta)
- **Fix Storage Box Folder Upload Event-Bubbling Bug & Localization (`web/index.html`):**
  - Moved `<input id="sb-file-inp">` and `<input id="sb-dir-inp">` outside `#sb-dropzone` so clicking **📁 Upload Folder** opens the real OS folder picker instead of bubbling into `#sb-dropzone` and reverting to the `All Files (*.*)` picker.
  - Updated `openStorageBoxModal()` and `syncOverviewStorageBoxUI()` to preserve folder upload hints (100 MB), localize both upload buttons, and render `📁` icons on Overview Storage Box folder chips.
- **Permanent Tunnel Auto-Healer Visibility, Per-Tunnel Shield Badge & Language Sync (`web/index.html`):**
  - Prevented `body.tp-tun-tools` from ever hiding `#btn-tun-healer` when Healer is toggled OFF (replaced `btn-ghost` swap with dedicated `.is-healer-off` styling + `:not(#btn-tun-healer)` CSS guard).
  - Added **🛡️ Tunnel Auto-Healer** to the `Tools ▾` dropdown menu, added a clickable **🛡️ Healer** status pill onto every active tunnel card, synced button labels with `applyLang()`, and preloaded healer state on panel boot.
- **Fix Command Palette (`Ctrl + K`) Tunnel Restart Crash (`web/index.html`):**
  - Fixed undefined `tunAct(...)` call on tunnel Restart buttons in `#cmdk-modal` → `tunnelAction(...)`.
- **Fix SFTP Root `/` Symlink Directories & Error Reporting (`internal/api/pro.go`):**
  - Resolved symlinks pointing to directories (`/bin`, `/lib`, `/lib64`, `/sbin`) as `"dir"` in both `handleServerFiles` (`find -printf '%y	%Y	%s	%f
'`) and `handleLocalFiles` (`os.Stat`), and returned real HTTP errors instead of silent empty lists when remote `list` fails.
- **Fix Terminal History Sidebar Auto-Load (`web/index.html`):**
  - Loaded saved Custom IPs immediately inside `tmSwitchSide('history')` and `initM4TermiusWorkspace()` so the History panel never appears empty before opening `+`.
- **Tune GOST v3 `readTimeout` & Service Worker Activation (`internal/api/tunnels.go`, `web/sw.js`):**
  - Raised GOST v3 `readTimeout` from `60s` to `300s` on TCP forwarders and Foreign relay so healthy idle SSH/proxy sessions aren't dropped early.
  - Enabled immediate `self.skipWaiting()` in `web/sw.js` so browser sessions always pick up new panel builds without stale UI caches.
  - Bumped 4-segment Beta version to `1.0.5.21` (Android `versionCode = 51`, PWA cache `mcontrol-pwa-v262`).

## v1.0.5.20 (Beta)
- **Smart Automatic Tunnel Healer in `Tunnels` Tab (`internal/api/tunnels.go`, `internal/api/api.go`, `web/index.html`):**
  - Added a persistent, configurable **Auto-Healer** engine (`GET/POST /api/tunnels/healer`, `POST /api/tunnels/healer/run`) hooked directly into `handleTunnelLivePings` (`StartTunnelLiveChecker`) and `StartTunnelWatchdog`.
  - Automatically restarts frozen or `DISCONNECTED` tunnels on both nodes (Foreign-first for direct engines `gost`/`xray`/`realm`/`paqet`) after configurable consecutive failures (default `2`) with per-tunnel cooldown (`180s`), optional periodic scheduled restarts (`3h`/`6h`/`12h`/`24h`), per-tunnel opt-out toggles, incident logging, and Telegram alerts.
  - Added an **Auto-Healer** button & management modal directly inside the `#tab-tunnels` toolbar with live status indicator, heal count, instant "Heal Disconnected Now" action, and recent heal history.
- **Storage Box Full Folder Upload, Display, Archive Download & Recursive Push (`internal/api/storagebox.go`, `web/index.html`):**
  - Added safe relative-path storage (`sanitizeStorageBoxPath`), **`📁 Upload Folder`** (`webkitdirectory`), recursive drag-and-drop folder upload, folder display with file count & total size, `.tar.gz` folder download, recursive deletion, and directory-preserving multi-server Push.
- **Terminal SFTP Root Path & Active-Tab Sync (`web/index.html`):**
  - Synced top-bar `SFTP` toggle with the currently active terminal server tab, set SFTP default path to filesystem root **`/`**, and added one-click **`/`** (Root) and **`/root`** (Home) quick-jump buttons in the SFTP toolbar.
- **Terminal Custom IP History & Saved SSH Credentials (`internal/api/terminal.go`, `internal/api/api.go`, `web/index.html`):**
  - Added persistent server-side Custom IP History & Saved Credentials (`GET/POST/DELETE /api/terminal/hosts`) integrated with `handleWSCustomTicket` and Keychain (`ssh_profiles`).
  - Added checked-by-default **Save Username & Password** checkboxes to both Custom IP and Quick-Connect inline forms, automatic credential prefill/1-click reconnect chips in the Terminal Launcher, Custom IP form, and History sidebar.
- **Fix GOST v3 Frequent Crashes & Memory Leaks (`internal/api/tunnels.go`):**
  - Added `log.level: error`, bounded smux/keepalive metadata (`mux.keepaliveInterval: 15s`, `mux.keepaliveTimeout: 45s`, `mux.maxReceiveBuffer`, `mux.maxStreamBuffer`), `readTimeout: 60s` socket reaping, `GOGC=50`, dynamic `GOMEMLIMIT` (60% of server RAM, preventing OOM kills), `OOMScoreAdjust=-500`, and `TasksMax=infinity` on both Iran and Foreign GOST v3 units.
  - Bumped 4-segment Beta version to `1.0.5.20` (Android `versionCode = 50`, PWA cache `mcontrol-pwa-v261`).

## v1.0.5.19 (Beta)
- **Fix MSmart & `+ New Tunnel` Protocol Test for Xray Direct, Realm Direct & GOST v3 (`internal/api/smart_tunnel.go`, `internal/api/msmart.go`):**
  - Fixed a bug in `smart_tunnel.go` where manual Smart Tunnel candidates for `xray` and `realm` accidentally received `tr = "mwss"` instead of `reality` / `tcp`.
  - Enforced **Foreign-first** listener startup for all direct engines (`gost`, `xray`, `realm`) in both `handleMSmartSingleTest` (`+ New Tunnel` Test button) and `runSmartTunnelJob` (Smart Tunnel auto/manual benchmark), eliminating startup race failures.
  - Added readiness port-wait (`ss -tln` check on Iran forwarded port) and systemd `journalctl` diagnostic capture when `gost`/`xray`/`realm` fail end-to-end tests, so exact errors are surfaced instead of generic `No end-to-end response`.
  - Tightened `smartClientTcpPy` probe retry budget (`5` attempts × `1.8s`, max ~19s < `24s` exec timeout) so `WORK_ERR=` is always printed cleanly before timeout.
  - Added `Xray REALITY`, `Xray XHTTP`, `Realm WSS`, `Realm TCP`, and `GOST mWSS` to the default MSmart Benchmark candidate list in `internal/api/msmart.go`.
  - Bumped 4-segment Beta version to `1.0.5.19` (Android `versionCode = 49`, PWA cache `mcontrol-pwa-v260`).

## v1.0.5.18 (Beta)
- **Deep Bug Hunt & Reliability Fixes (`internal/api/tunnels.go`, `internal/api/ops.go`, `internal/api/smart_tunnel.go`, `internal/api/msmart.go`, `internal/api/server_replace.go`):**
  - **Fix Xray Direct `v46` Invalid JSON Address:** Removed illegal brackets around `"::1"` in `dokodemo-door` `"address"` (previously `"[::1]"` caused Xray to fail parsing in `v46` mode).
  - **Fix Reboot Persistence for GOST v3, Xray Direct & Realm Direct:** Moved Foreign `mcvip<id>` dummy Virtual IP interface setup and `iptables`/`ip6tables` port ACCEPT rules into persistent `/etc/mcontrol/tunnels/<unit>-prep.sh` invoked via systemd `ExecStartPre=` (with clean `ExecStopPost=` teardown), so Virtual IPs and firewall rules survive server reboots.
  - **Fix Direct Tunnel Startup Race (`gost` / `xray` / `realm`):** Ordered Foreign listener deployment strictly BEFORE Iran forwarder in `handleCreateTunnel`, `handleTestTunnelProtocol`, `handleTunnelAction`, and `ops.go:handleUpdateTunnel`.
  - **Fix Orphaned `mcvip<id>` & Unanchored Firewall Cleanup:** Added `ip link del mcvip<id>` cleanup across `handleTestTunnelProtocol`, `ops.go` (old-server & rollback), `server_replace.go`, `smart_tunnel.go`, and `msmart.go`, and fixed `handleTestTunnelProtocol` to use exact boundary regex `grep -vE 'mc_tun_<id>([^0-9]|$)'`.
  - **Fix Smart Tunnel TLS/REALITY Settle Time:** Added `mwss`, `mtls`, `reality`, `realitymux`, `xhttp`, `xhttpmux`, `grpc`, and `grpcmux` to `isTLSBased` in `smart_tunnel.go` so auto-benchmarks allow proper TLS/REALITY handshakes instead of premature `0.35s` timeouts.
- **Maximally Distinct 11-Color Engine Palette (`web/index.html`):**
  - Re-engineered the entire tunnel engine color system around the 360° color wheel (Dark & Light modes) so no two engines share similar hues, and applied color-matched left accent borders on every tunnel card in the Tunnels tab.
- **Iran-Optimized Tunnel & Protocol Rankings (`web/index.html`):**
  - Re-ranked all 9 engines and every engine's transports specifically for Iranian networks & DPI reality (TCP/REALITY/XHTTP/MUX/Direct Encrypted at the top; IP6GRE above GRE4; UDP Protocols moved to #9 with Paqet ranked #1 inside UDP).
  - Bumped 4-segment Beta version to `1.0.5.18` (Android `versionCode = 48`, PWA cache `mcontrol-pwa-v259`).

## v1.0.5.17 (Beta)
- **Add Xray Direct Tunnel Engine (`reality`, `xhttp`, `grpc`, `tcp`) + Virtual IP Architecture (`internal/api/tunnels.go`, `internal/api/ops.go`, `internal/api/smart_tunnel.go`, `internal/api/msmart.go`, `web/index.html`):**
  - Zero extra binaries — uses the existing installed `xray` core to build direct Iran ➔ Foreign VLESS tunnels (`dokodemo-door` ➔ `vless` ➔ `freedom`) with deterministic X25519 REALITY keys (`crypto/ecdh`), UUIDv4, ShortID, XTLS Vision, XHTTP+REALITY, gRPC+REALITY, and lightweight raw TCP.
  - Full **Virtual IP Architecture** (`mcvip<id>` dummy interface on Foreign + per-port `Port Split` / pinned VIP maps + native Xray `routing.balancers` `roundRobin`/`random` with `freedom` redirect outbounds) + 32 MB BBR tuning and 10 MB Xray connection buffers.
- **Add Realm Direct Tunnel Engine (`tcp`, `ws`, `tls`, `wss`) + Virtual IP Architecture (`internal/api/tunnels.go`, `internal/api/ops.go`, `internal/api/smart_tunnel.go`, `internal/api/msmart.go`, `web/index.html`):**
  - Zero extra binaries — uses the existing installed Rust `realm` binary for near wire-speed zero-copy (`splice()`) TCP+UDP forwarding and encrypted `ws` / `tls` / `wss` direct tunnels with automatic port-range firewall rules and 32 MB BBR tuning.
  - Full **Virtual IP Architecture** (`mcvip<id>` dummy interface on Foreign + `Port Split`, pinned VIP maps, and native Realm `extra_remotes` + `balance` load balancing).
- **Distinct Protocol Colors & Full MSmart / Smart Tunnel Integration (`web/index.html`, `internal/api/smart_tunnel.go`, `internal/api/msmart.go`):**
  - Added distinct Mint-Teal (`#2dd4bf` / `#0f766e`) styling for **Xray Direct**, Amber-Gold (`#fbbf24` / `#b45309`) styling for **Realm Direct**, and fixed Light-Mode + card-edge accent styling for **GOST v3** (`#a3e635` / `#4d7c0f`).
  - Wired both `xray` and `realm` into `+ New Tunnel` (Ranked #1–#9 + Pro Virtual IP drawer), Tunnel Wizard, Live Tunnel Editor, MSmart Benchmark, Smart Tunnel auto/manual tester, live idle-aware health probing, and `.json` config inspection (`internal/api/setup.go`).
  - Bumped 4-segment Beta version to `1.0.5.17` (Android `versionCode = 47`, PWA cache `mcontrol-pwa-v258`).

## v1.0.5.16 (Beta)
- **Full-Fleet Tunnel Speed Audit & Gigabit Tuning (`internal/api/tunnels.go`):**
  - **Kernel Tunnels (`GRE` / `IP6GRE` / `VXLAN` / `WireGuard` / `IPIP`):** Added full 32 MB BBR (`fq` + `bbr`, `rmem_max`/`wmem_max=32MB`, `tcp_rmem`/`tcp_wmem`, `tcp_mtu_probing=1`, `tcp_slow_start_after_idle=0`, `netdev_max_backlog=65536`) plus `txqueuelen 10000` on tunnel interfaces to eliminate burst drops on fresh VPSes.
  - **Rathole:** Upgraded socket buffers from 16 MB to full 32 MB BBR tuning (`tcp_rmem`/`tcp_wmem` + `netdev_max_backlog=65536`) and fixed real `websocket` transport generation when selected (previously hardcoded to `tcp`).
  - **Paqet:** Added 32 MB BBR/UDP socket buffer tuning (`rmem_max`/`wmem_max=32MB`, `netdev_max_backlog=65536`) and increased KCP parallel connections (`conn: 8`, `mode: "fast2"`).
- **Critical Multi-File Bug Fixes (`internal/api/tunnels.go`, `internal/api/ops.go`, `internal/api/server_replace.go`, `internal/api/adopt.go`, `internal/api/telegram.go`, `web/index.html`):**
  - **Fix Firewall Prefix-Collision Outage (`mc_tun_1` wiping `mc_tun_10`–`19`):** Replaced all plain `grep -v "mc_tun_<id>"` rules across 5 Go files with exact word-boundary regex `grep -vE 'mc_tun_<id>([^0-9]|$)'` and added `ip6tables` + `mcvip<id>` cleanup on tunnel delete/update/replace.
  - **Fix GOST v3 Live Traffic, IPv6 Exit & QUIC Health:** Added `IPAccounting=yes` and `StartLimitIntervalSec=0` to GOST systemd units so live `↓/↑` speed renders accurately; fixed GOST IPv6 (`v6`) exit target from `[::1]` to `127.0.0.1` (using `[::1]` only in `v46` mode like Backhaul/Rathole); fixed false `DISCONNECTED` status on idle GOST QUIC tunnels.
  - **Fix GOST v3 Card Accent Rendering (`web/index.html`):** Applied `.is-eng-gost` onto the actual `.srv-row-wrap` tunnel card container so the Electric-Lime border/stripe displays on GOST tunnels.
  - Bumped 4-segment Beta version to `1.0.5.16` (Android `versionCode = 46`, PWA cache `mcontrol-pwa-v257`).

## v1.0.5.15 (Beta)
- **GOST v3 Virtual IP Architecture (`internal/api/tunnels.go`, `internal/api/setup.go`, `web/index.html`):**
  - Added full Multi-Range Virtual IP support (`10.x` / `172.16-31.x` / `192.168.x`) for **GOST v3** tunnels across `+ New Tunnel` (Pro drawer), Tunnel Wizard, and Live Tunnel Editor (`vip_targets`, `vip_port_map`, `lb_mode`).
  - Foreign GOST nodes automatically mount a dedicated `mcvip<id>` dummy interface with every configured Virtual IP (`/32`) and clean it up on delete/uninstall, while Iran GOST YAML routes ports via per-IP `Port Split`, pinned port maps, or native GOST v3 `forwarder.selector` (`round` / `random`) load balancing.
  - Added GOST v3 transport keepAlive metadata and full 32 MB BBR kernel TCP tuning on both ends.
- **Distinct Electric-Lime Color for GOST v3 Tunnels (`web/index.html`):**
  - Replaced GOST's teal badge with a high-contrast **Electric Lime** (`#a3e635` dark / `#4d7c0f` light) badge and subtle accent highlight on GOST tunnel cards so GOST is unmistakably distinct from GRE (Cyan) and WireGuard (Green).
- **Backhaul Max-Speed Gigabit Overhaul (`internal/api/tunnels.go`, `internal/api/msmart.go`, `internal/api/smart_tunnel.go`, `web/index.html`):**
  - Eliminated the ~250 Mbps Backhaul bottleneck caused by missing kernel TCP/BBR sysctl tuning and tiny 2 MB `mux_streambuffer` / 4 MB `mux_recievebuffer` windows.
  - Applied full 32 MB BBR + `fq` + `tcp_rmem`/`tcp_wmem` + `tcp_mtu_probing` + `tcp_fastopen` tuning inside `makeBH`, raised default & Max Speed buffers (`mux_framesize = 65535`, `mux_streambuffer = 16 MB`, `mux_recievebuffer = 32 MB`, `channel_size = 16384`, `connection_pool = 16`, `mux_con = 16`), upgraded MSmart Backhaul benchmark buffers to match, and made **Max Speed (Gigabit)** the default Backhaul preset.
  - Bumped 4-segment Beta version to `1.0.5.15` (Android `versionCode = 45`, PWA cache `mcontrol-pwa-v256`).

## v1.0.5.14 (Beta)
- **Add Full GOST v3 Support in MSmart, Smart Tunnel & `+ New Tunnel` Protocol Test (`internal/api/smart_tunnel.go`, `internal/api/msmart.go`, `web/index.html`):**
  - Fixed `unsupported engine: gost` in `POST /api/smart-tunnel/test-proto` (`handleTestSingleProto`): whitelisted `gost` with `mwss`, `mtls`, `grpc`, and `quic` transports, starting Foreign relay listener before Iran forwarder for clean zero-race handshakes.
  - Added GOST v3 (`mWSS`, `mTLS`, `gRPC`, `QUIC`) to Smart Tunnel auto-benchmark candidate pool (when `gost` is installed on both nodes), Smart Tunnel manual checkboxes (`.m4-st-mc`), and the MSmart Benchmark modal (`#ms-cands`).
  - Bumped 4-segment Beta version to `1.0.5.14` (Android `versionCode = 44`, PWA cache `mcontrol-pwa-v255`).

## v1.0.5.13 (Beta)
- **Smart Differential Fleet Update (`internal/api/setup.go`, `web/index.html`):**
  - Added surgical `action: "update"` mode to `POST /api/servers/{id}/setup/live` accepting an explicit `engines` list (or auto-resolving only `outdated` + `missing` components), skipping `APT`, kernel module reloads, and full bundle reinstalls.
  - Made tunnel restarts strictly surgical during differential updates: only active tunnels whose engine was actually updated are restarted (e.g., installing `GOST v3` or `jq` never interrupts live `Backhaul` / `Rathole` tunnels).
  - Updated the top-bar Fleet Update button (`btn-m4-upd-bins`) and per-server Update action to update ONLY outdated/missing binaries on outdated servers — and report `All servers are already up to date` when nothing needs updating instead of triggering a full reinstall across all servers.
- **Scoped `A`-Record Domain Replacement with `All / Custom` Picker (`internal/api/server_replace.go`, `internal/api/pro.go`, `web/index.html`):**
  - Restricted automatic server IP domain replacement strictly to primary **`A`** records (never modifying `AAAA`, `CNAME`, or unrelated subdomains) and preserved extra IPs in multi-IP ArvanCloud `A` records (`replaceIPInCSV`).
  - Made the linked-domain replacement checkbox unchecked by default in `#m4-edit-srv-modal`, added an inline **`All / Custom`** selector when checked, and rendered a selectable **`A`-record checklist** in Custom mode (`domain_mode`, `domain_record_ids`) so you choose exactly which `A` records to update.
  - Bumped 4-segment Beta version to `1.0.5.13` (Android `versionCode = 43`, PWA cache `mcontrol-pwa-v254`).

## v1.0.5.12 (Beta)
- **Add GOST v3 Direct Encrypted Tunnel Engine (`mwss`, `mtls`, `grpc`, `quic`) (`.github/workflows/bundle.yml`, `internal/api/setup.go`, `internal/api/tunnels.go`, `internal/api/ops.go`, `web/index.html`):**
  - Added automated upstream syncing of official **`go-gost/gost` v3** (`linux_amd64`) into `bundle.yml`, `bundle-manifest.json`, standalone `gost-linux-amd64` release/ParsPack mirror assets, Master Local Cache (`engines/gost`), and `setup.go` (`gost -V` inspection, single-engine install/uninstall, Fresh Install, and Remove Cores Only).
  - Implemented full two-sided **GOST v3** YAML orchestration in `internal/api/tunnels.go`: Foreign exit runs an authenticated `relay` listener (`mwss`, `mtls`, `grpc`, or `quic`) with automatic tagged `iptables`/`ip6tables` port rules and BBR/16MB socket tuning; Iran entry chains `mc-chain` over the selected encrypted transport (with optional custom SNI) and forwards all configured ports with full `v4`, `v6`, `v64`, and `v46` support.
  - Wired GOST v3 into Live Tunnel Editor (`PUT /api/tunnels/{id}`), 2-phase isolated Ping ➔ Speed protocol testing, auto-heal Foreign listener checks, and idle-aware live health probing (`handleTunnelLivePing`).
  - Added GOST v3 with dedicated teal engine badge (`.eng-gost`) across New Tunnel modals (`#m4-new-tun-modal`, `#tun-modal`), Live Tunnel Editor (`#tun-edit-modal`), Server `ⓘ` version popover, Server Setup Studio, and Master Package Cache.
  - Bumped 4-segment Beta version to `1.0.5.12` (Android `versionCode = 42`, PWA cache `mcontrol-pwa-v253`).

## v1.0.5.11 (Beta)
- **Compact Single-Line Dual Speedtest Rows in Server Card (`web/index.html`):**
  - Removed the `Iran` / `Foreign` text labels and extra server-name subtitle line from inside the `MControl Status` speed rows (keeping full server name & metrics in the hover tooltip) so the card stays compact and matches sibling status boxes.
  - Enlarged the Iran flag (`20×14px`) and Globe icon (`18×18px`) as clean, centered icon badges next to the live single-line metrics.
  - Bumped 4-segment Beta version to `1.0.5.11` (Android `versionCode = 41`, PWA cache `mcontrol-pwa-v252`).

## v1.0.5.10 (Beta)
- **Fix `Network error (Failed to fetch)` on Server Speedtest via Async Job + Resilient Polling (`internal/api/api.go`, `web/index.html`):**
  - Converted Server Speedtest into a non-blocking background job (`POST /api/servers/{id}/speedtest` with `async: true` returns immediately in `<50ms`) paired with short status polling (`GET /api/servers/{id}/speedtest` every `1.5s`), completely eliminating long-lived silent HTTP connections dropped by reverse proxies, VPNs, mobile NAT, or bandwidth saturation during Ookla runs.
  - Added transient poll-retry resilience in `runServerSpeedtest()` so temporary connection blips while the server's line is saturated never abort the display or overwrite results with `Failed to fetch`.
  - Fixed `_srvSpdState` stale-error masking so saved `last_speed` from SQLite is always rendered cleanly once tests complete.
  - Bumped 4-segment Beta version to `1.0.5.10` (Android `versionCode = 40`, PWA cache `mcontrol-pwa-v251`).

## v1.0.5.9 (Beta)
- **Fix Single-Shot Ookla Speedtest Premature Timeout (`timeout 18` -> `35s`) & Real Error Diagnostics (`internal/sshclient/ssh.go`, `internal/api/api.go`):**
  - Raised single-shot Ookla CLI timeout from `18s` (which killed normal 20–26s download+upload runs mid-upload with empty stdout/stderr) to `35s` and `handleServerSpeedtest` exec timeout to `48s`, while keeping strict single-server execution (no multi-server retries).
  - Captured exact exit codes (`124` ➔ `Ookla timed out (35s)`) and JSON/plain-text error messages from both stdout and stderr so failures always report the exact cause instead of generic `Ookla speedtest failed`.
  - Handled GeoIP region mismatches (`WRONG_REGION`) cleanly by falling through once to select the #1 server in the requested region.
  - Bumped 4-segment Beta version to `1.0.5.9` (Android `versionCode = 39`, PWA cache `mcontrol-pwa-v250`).

## v1.0.5.8 (Beta)
- **Strict Single-Shot Server Speedtest (`internal/sshclient/ssh.go`, `internal/api/api.go`):**
  - Eliminated multi-server retry loops in `BuildServerSpeedtestCmd`: each target (`iran` or `foreign`) now picks **exactly ONE** nearest reachable Ookla server and executes `speedtest` **once** (no 2x–4x repeated runs).
  - For same-region tests (Iran node ➔ Iran, Foreign node ➔ Foreign), executes a single native `speedtest -f json` call and returns immediately.
  - For cross-region tests, picks the single lowest-RTT reachable candidate via 1.2s parallel TCP probe and runs `speedtest -s <best_id> -f json` exactly once.
  - Bumped 4-segment Beta version to `1.0.5.8` (Android `versionCode = 38`, PWA cache `mcontrol-pwa-v249`).

## v1.0.5.7 (Beta)
- **Make Dual Server Speedtest 2–3x Faster (`internal/sshclient/ssh.go`, `internal/api/api.go`, `web/index.html`):**
  - Removed redundant 28s CSV retry on failed Ookla server IDs (previously doubled worst-case failure time to 56s per server) and tightened per-server test timeout to `18s` with max `2` candidate retries.
  - Skipped unnecessary Master-side `DiscoverOoklaServers` calls for same-region tests (where Ookla natively auto-picks the nearest server), reduced cross-region discovery timeout to `3s` (stopping as soon as 5 live servers are found), and skipped useless local `speedtest -L` calls on cross-region tests.
  - Sped up parallel TCP RTT candidate ranking (`0.9s` socket timeout, `1.2s` join cap) and added a live elapsed-seconds counter (`Testing Iran... 4s`) in the server card UI.
  - Bumped 4-segment Beta version to `1.0.5.7` (Android `versionCode = 37`, PWA cache `mcontrol-pwa-v248`).

## v1.0.5.6 (Beta)
- **Fix Ookla Speedtest Failing Under Peer Agent (`HOME=/root` Missing in systemd) (`internal/sshclient/ssh.go`, `cmd/mcontrol-agent/main.go`):**
  - Exported `HOME=/root` and `XDG_CONFIG_HOME=/root/.config` (creating `$XDG_CONFIG_HOME/ookla`) at the start of `BuildServerSpeedtestCmd`, `SpeedtestCmd`, and inside `cmd/mcontrol-agent` (`/exec` & `/speedtest`), fixing Ookla CLI immediately on all existing and new Peer Agent nodes without requiring agent reinstall.
  - Added plain-text `speedtest -L` table parser fallback alongside `-L -f json`, verified active Tehran/Global fallback server IDs, removed redundant `--progress=no` on JSON/CSV runs, and surfaced real Ookla `stderr` error details on failure.
  - Bumped 4-segment Beta version to `1.0.5.6` (Android `versionCode = 36`, PWA cache `mcontrol-pwa-v247`).

## v1.0.5.5 (Beta)
- **Fix Dual Server Speedtest (True Nearest Ookla Discovery for Iran & Foreign + Persistent Live UI State) (`internal/sshclient/ssh.go`, `internal/api/api.go`, `web/index.html`):**
  - Added Master-side live Ookla directory discovery (`DiscoverOoklaServers` with 30-min cache + Outbound SOCKS5 & direct fallback) so both Iran and Foreign nodes always receive fresh, active Ookla server candidates.
  - Upgraded `BuildServerSpeedtestCmd` to auto-install official Ookla `speedtest` CLI if missing, run true auto-nearest Ookla (`speedtest -f json` without `-s`) for same-region tests (Iran node ➔ Iran, Foreign node ➔ Foreign), and run a 1.5s parallel TCP RTT probe across live candidates to pick the truly nearest reachable server for cross-region tests (with resilient multi-line JSON + CSV parsing).
  - Fixed `renderServers()` live-polling race (`_srvSpdState` + `_srvSpdBusy`) so in-progress status (`Testing Iran...` / `Queued Foreign...`), spinning button state, and error diagnostics are never wiped back to `Not tested` mid-test.
  - Compacted dual speed rows (`↓65.3 ↑33.0 Mbps · 42ms` + server subtitle) so download, upload, and ping never get truncated with `...`.
  - Bumped 4-segment Beta version to `1.0.5.5` (Android `versionCode = 35`, PWA cache `mcontrol-pwa-v246`).

## v1.0.5.4 (Beta)
- **Inline Dual Server Speedtest (Iran + Foreign) inside Server Card (`internal/sshclient/ssh.go`, `internal/api/api.go`, `web/index.html`):**
  - Added a direct **Speedtest** button inside every server card's **MControl Status** box right alongside the speed display, running two separate Ookla `speedtest` CLI measurements per server: one against an **Iran** server (`target: "iran"`) and one against a **Foreign (Global/EU)** server (`target: "foreign"`), with individual clickable rows to re-test either side on demand.
  - Upgraded `POST /api/servers/{id}/speedtest` to execute through `h.runOnServer` (full Peer Agent + Master Outbound SOCKS5 + SSH support), dynamically resolve live Iran and Foreign Ookla server IDs (with curated fallbacks and Cloudflare curl fallback for Foreign), and persist both `IR:` and `GL:` speed results cleanly in SQLite (`last_speed`).
- **Tools Menu Cleanup (`web/index.html`):**
  - Removed standalone **Link Test (iperf3)** from the Tunnels top Tools menu while keeping the in-tunnel speedtest and 2-phase protocol test intact.
  - Bumped 4-segment Beta version to `1.0.5.4` (Android `versionCode = 34`, PWA cache `mcontrol-pwa-v245`).

## v1.0.5.3 (Beta)
- **Fix Link Test (`Ping + iperf3`) Hanging & DPI Port Blocking (`internal/api/tunnels.go`, `web/index.html`):**
  - Replaced hardcoded port `5201` with a fresh random high port (`20000–59999`) on every Link Test run so DPI rules targeting port `5201` never stall or drop traffic.
  - Detached `iperf3 -s` properly with `setsid ... </dev/null >/dev/null 2>&1 &`, added temporary `iptables`/`ip6tables` port opening with automatic post-test cleanup, and bounded client execution with `timeout 14` + `--connect-timeout 3000` so Link Test never hangs.
  - Added a direction selector (`Download -R` default vs `Upload`) inside `#linktest-modal` and displayed the randomly chosen port in the test header.
  - Bumped 4-segment Beta version to `1.0.5.3` (Android `versionCode = 33`, PWA cache `mcontrol-pwa-v244`).

## v1.0.5.2 (Beta)
- **Fix Servers Tab Lag & 60fps GPU Optimization (`web/index.html`):**
  - Eliminated 100+ nested `backdrop-filter: blur(18px)` layers inside `#tab-servers` by removing redundant `backdrop-filter` from `.srv-vbtn` action buttons (already 94% opaque) and `.srv-row-wrap` cards, and tuning `.srv-country-dock` blur to `8px`.
  - Removed the redundant `.srv-list:has(.srv-row-wrap.open)` selector and added CSS layout/style containment (`contain: layout style`) to `.srv-row-wrap` so hovering or expanding one server card never triggers reflow on sibling cards.
  - Made `.srv-detail-body` expand/collapse snappy (`0.18s` instead of sluggish `0.4s` max-height + padding thrashing).
  - Optimized `renderServers()` to avoid building and replacing `#overview-grid` while on the Servers tab (and vice versa), and added HTML diff-skipping (`_lastSrvHtml` / `_lastOvHtml`) so live polling never wipes/rebuilds unchanged server cards or re-triggers `MutationObserver` unnecessarily.
  - Bumped 4-segment Beta version to `1.0.5.2` (Android `versionCode = 32`, PWA cache `mcontrol-pwa-v243`).

## v1.0.5.1 (Beta)
- **Fix Severe Animation Slowdown & GPU Compositor Lag (`web/index.html`):**
  - Removed all 10 `body:has(#app[style*="display:none"])` selectors that caused full-document style invalidation on every DOM style mutation; replaced with O(1) `body.mc-authed` class toggled once in `enterApp()`.
  - Replaced layout-thrashing `max-height` animation on `#mc-act-center` with pure GPU-composited `transform: translate3d(...) scale(...)` + `opacity` (200ms) and disabled `backdrop-filter` while the drawer is closed.
  - Tuned heavy `backdrop-filter` radii on floating pills/drawers (`blur(12px)`) for smooth 60fps animations on desktop and mobile PWA.
- **Fix Intermittent Protocol Test Errors & Exact Speed Unit Display (`internal/api/tunnels.go`, `web/index.html`):**
  - Eliminated back-to-back test race conditions by assigning a unique rotating `testID` (atomic counter across `9500..9899`) and unique `sinkPidFile` per test run so previous async cleanups can never kill a new test.
  - Improved initial handshake tolerance (`4` attempts × `0.3s`) for `TLSMUX` / `REALITY` and high-RTT links.
  - Disabled `text-transform: uppercase` on `.te-trow .badge` so units render accurately as **`Mbps`** and **`ms`** (not `MBPS`/`MS`), and formatted speed badges with both **`Mbps`** and **`MB/s`** (e.g. `126 Mbps · 15.8 MB/s`).
  - Bumped 4-segment Beta version to `1.0.5.1` (Android `versionCode = 31`, PWA cache `mcontrol-pwa-v242`).

## v1.0.5
- **Official Stable Release** consolidating all improvements from `v1.0.4.1`–`v1.0.4.19`, PWA & visual hardening, complete English documentation, and verified in-tunnel speed testing:
  - **Official Rathole Binary & `libssl3` / `libssl3t64` Hardening (`bundle.yml`, `internal/api/setup.go`, `internal/api/tunnels.go`):** Official `glibc` pre-built Rathole release, BBR + 16MB TCP tuning, and isolated `libssl3`/`libssl3t64` installation so APT core prerequisites never abort on Ubuntu 24.04.
  - **Instant 2-Phase Ping ➔ Speed Protocol Test (`internal/api/tunnels.go`, `web/index.html`):** Fixed bash/Python quoting bug (`%q` inside double-quoted `python3 -c`), switched all embedded probe/sink scripts to single-quoted `python3 -c '...'`, upgraded TCP & Kernel speed measurement to true Foreign ➔ Iran download streaming (`b"D"`), extended high-RTT timeouts (`1.8s` ping / `9s` exec / `25s` warm session), and added same-server validation guard.
  - **Live Tunnel Editor Server Swap & Per-Side IPv4/IPv6 Selectors (`internal/db/db.go`, `internal/api/ops.go`, `web/index.html`):** Role-filtered Iran/Foreign server selectors keeping current servers pre-selected by default, synced IPv4/IPv6 selectors, pre-DB reserved-port validation (`409 Conflict` without dirty DB state), deduplicated conflict checks, and rollback cleanup of newly assigned servers.
  - **Server Reinstalled (`HOST KEY CHANGED`) Auto-Detection & 2-Step Recovery (`internal/api/api.go`, `internal/api/server_replace.go`, `web/index.html`):** Automatic host-key check on offline Peer Agent nodes, clickable Notification Center integration (`mcPushCenterNotif`), 2-step rebuild vs. delete-tunnels flow, nil-safe fail-fast probe check, and full opposite-side tunnel cleanup on "Delete Server & All Data".
  - **PWA, Web-App Visual, Layering & RTL Hardening (`web/index.html`, `web/simple.html`, `web/sw.js`):** Fixed standalone PWA infinite reload loop, registered Service Worker in Simple Mode, switched `web/sw.js` (`mcontrol-pwa-v241`) to controlled `SKIP_WAITING` updates, harmonized z-index layering across all 50+ modals, physically locked right-side floating pills for Persian RTL safety, defined global `openModal(id)`, fixed `#mc-reinstall-modal` markup, removed duplicate `Ctrl+K` listener, and improved Light Mode contrast & mobile `safe-area`/`100dvh` layout.
  - **Complete English Engineering Documentation (`README.md`, `docs/README.md`, `docs/DOCS.md`, `docs/API-REFERENCE.md`, `docs-site/index.html`):** Rewrote and expanded all 31 English chapters and regenerated the live 217-route API inventory from `internal/api/api.go`.
  - Official Stable **`1.0.5`** (Android `versionCode = 30`, PWA cache `mcontrol-pwa-v241`).

## v1.0.4.19 (Beta)
- **Fix Notification Center Pill Geometry, Focus Ring & Drawer Gap (`web/index.html`):**
  - Removed the asymmetric `border-top-left-radius` / `border-top-right-radius` override on `#btn-mc-act-center.mc-notif-fab.is-open` that distorted the pill into a bowl shape, keeping a clean, uniform `999px` pill identical to `Tab Settings` at all times.
  - Removed the harsh double focus outline on `.mc-notif-fab` and `.tab-settings-fab`, replacing it with a subtle accent highlight.
  - Separated `#mc-act-center` cleanly above the button (`bottom: 64px` with uniform `20px` corners, zero overlap) with a smooth upward slide-out animation and crisp uniform header action buttons (`Clear` / `✕`).
  - Bumped 4-segment Beta version to `1.0.4.19` (Android `versionCode = 26`, PWA cache `mcontrol-pwa-v237`).

## v1.0.4.18 (Beta)
- **Live Tunnel Editor — Role-Filtered Servers & Per-Side IPv4/IPv6 Selectors (`web/index.html`):**
  - Restricted **Entry Server (Iran)** strictly to Iran servers and **Exit Server (Foreign)** strictly to Foreign servers, while ALWAYS keeping both current tunnel servers pre-selected by default (even if one was deleted) so switching one side can never accidentally alter the other.
  - Replaced manual Custom IP Override text fields with clean selectable **IPv4 / IPv6** selectors underneath each server showing that server's real IPv4/IPv6 addresses, automatically initialized from the tunnel's current IP mode, preserved when swapping servers, and two-way synced with `#te-ipmode`.
- **Bottom-Left Notification Center Pill & Upward Slide Drawer (`web/index.html`):**
  - Removed the conflicting `#btn-mc-act-center { position: relative !important; }` rule that clipped the Notification Center pill at the top-left of the viewport.
  - Matched `#btn-mc-act-center.mc-notif-fab` pixel-for-pixel to bottom-right `Tab Settings` (`bottom: 16px`, `left: 18px`, same height/padding/typography), ensured live toasts (`#mc-task-toasts`) always stack cleanly above the button (`bottom: 68px`) without ever overlapping it, and added a smooth upward slide/expand drawer animation directly out of the button's top edge.
  - Bumped 4-segment Beta version to `1.0.4.18` (Android `versionCode = 25`, PWA cache `mcontrol-pwa-v236`).

## v1.0.4.17 (Beta)
- **Live Tunnel Editor — Change Servers & Custom IP Overrides (`internal/db/db.go`, `internal/api/ops.go`, `internal/api/tunnels.go`, `web/index.html`):**
  - Added a **"Change Tunnel Servers / IPs"** toggle inside `#tun-edit-modal` allowing you to reassign Entry (Iran) and Exit (Foreign) servers from the list and/or specify optional custom IP overrides without deleting the tunnel or losing ports/tokens.
  - Updated `UpdateTunnelFull`, `PUT /api/tunnels/{id}`, `POST /api/tunnels`, `POST /api/tunnels/{id}/test-protocol`, and `buildTunnelDeployScriptsCore` to support server reassignment, manual IP overrides, live pre-testing on new endpoints, and non-blocking background cleanup of removed old servers.
- **Server Reinstalled 2-Step Recovery Flow — Keep & Rebuild vs. Delete Tunnels (`internal/api/server_replace.go`, `web/index.html`):**
  - Fixed `#mc-reinstall-modal` endpoint URL (`/api/servers/{id}/replace/live`) and wired live progress monitor (`startM4ServerReplaceMonitor`).
  - Upgraded `#mc-reinstall-modal` into a clear 2-step flow: Step 1 notifies that the server was reinstalled and collects SSH credentials; clicking Connect opens Step 2 showing all linked tunnels and explicitly asking whether to **Fix & Rebuild Tunnels on This Server** (`rebuild_tunnels: true`) or **Delete All Linked Tunnels** (`delete_tunnels: true`, cleaning both DB and opposite peer servers).
  - Bumped 4-segment Beta version to `1.0.4.17` (Android `versionCode = 24`, PWA cache `mcontrol-pwa-v235`).

## v1.0.4.16 (Beta)
- **Fix Rebuilt/Reinstalled Server SSH Auth & Key Reset (`internal/api/api.go`, `internal/api/server_replace.go`, `web/index.html`):**
  - Fixed `reconfigureReinstalledServer()` sending `user` instead of `username` (which silently reset non-root usernames to `root`), and added editable **SSH Username** & **SSH Port** inputs right inside the `Server Reinstalled` modal.
  - Fixed `POST /api/servers/{id}/hostkey/reset` (`handleResetHostKey`) to also unpair stale `peer` mode (`auth_mode='ssh'`, `peer_code=''`), clear stale TLS pins, and invalidate binary cache so probing immediately connects over SSH and trusts the new host key.
  - Fixed `PUT /api/servers/{id}` (`handleUpdateServer`) and `POST /api/servers/{id}/replace-live` to automatically clear stale host keys and exit dead `peer` mode whenever the server had `HOST KEY CHANGED` or was offline in `peer` mode — even when the IP and port did not change.
- **Top-Right Utility Bar Cleanup + Always-Accessible Bottom-Left Notification Center (`web/index.html`):**
  - Restored `#util-bar` cleanly to the **top-right** and removed the search magnifying glass (`#btn-mc-cmdk`) and bell icon from inside `#util-bar` (`Ctrl+K` shortcut remains active).
  - Added a dedicated, always-visible floating **Notification Center** pill button (`#btn-mc-act-center.mc-notif-fab`) in the **bottom-left** corner (symmetric to `Tab Settings` on bottom-right) with live unread/running counter badge, opening `#mc-act-center` drawer directly above it.
  - Bumped 4-segment Beta version to `1.0.4.16` (Android `versionCode = 23`, PWA cache `mcontrol-pwa-v234`).

## v1.0.4.15 (Beta)
- **Detect Reinstalled Servers in Peer Agent Mode (`internal/api/api.go`):**
  - When a `peer`-mode server fails `ProbePeer` (e.g. `connection refused` because the OS was reinstalled and `mcontrol-agent` is gone) and has a pinned SSH host key, `probeServer` now performs a fast SSH host-key check.
  - If `HOST KEY CHANGED` is detected, it surfaces that exact error so the amber-orange **`Server Reinstalled`** button, notification, and 1-click Re-Setup / Delete modal trigger automatically even on Peer-paired nodes.
  - Bumped 4-segment Beta version to `1.0.4.15` (Android `versionCode = 22`, PWA cache `mcontrol-pwa-v233`).

## v1.0.4.14 (Beta)
- **Server Reinstalled / Host Key Changed Recovery Flow (`web/index.html`, `internal/api/server_replace.go`):**
  - Added a dedicated, distinct amber/orange **`Server Reinstalled`** button (`.srv-vbtn.v-reinstalled`, styled like `Tunnel Found`) on both collapsed and expanded server cards whenever `HOST KEY CHANGED` is detected.
  - Added a one-shot notification alert when a reinstalled server is detected.
  - Added the **Server Reinstalled Recovery Modal** (`#mc-reinstall-modal`) offering two clear choices:
    1. **Re-Setup Server:** Enter the new SSH password (or keep existing), reset the pinned host key, re-pair Peer Agent, reinstall tunnel cores, and rebuild linked tunnels automatically via the live replace pipeline (`force_reinstall: true`).
    2. **Delete Everything:** Cleanly remove the server and all its linked tunnels/records from MControl.
  - Bumped 4-segment Beta version to `1.0.4.14` (Android `versionCode = 21`, PWA cache `mcontrol-pwa-v232`).

## v1.0.4.13 (Beta)
- **Fail-Fast Server Replace / Edit on Connection Error (`internal/api/server_replace.go`):**
  - When Step 1 (`Update server IP & verify SSH`) fails to reach the server (e.g. `connection refused`, timeout, bad credentials), the step is now marked **`FAILED`**, all remaining steps (`Peer Agent`, `Tunnel Cores`, `DNS`, `Tunnels`) are immediately marked **`SKIPPED`**, and the job stops instead of continuing down through failing steps.
- **Fix Navbar Overlap, Unified Left-Side Notifications & Clean Toolbox (`web/index.html`):**
  - Fixed the CSS logical-property override bug (`inset-inline-start: auto !important` overwriting `left: 16px !important` in LTR) that caused `#util-bar` (`>`) to float over `Uptime` in the middle of the navbar.
  - Unified **all** floating notification surfaces (`#mc-act-center` drawer, `#mc-task-toasts` live progress cards, and `#toast` popups) cleanly on the **left** side so notifications never split across both left and right edges.
  - Removed the duplicate `Storage Box` button from the Overview `Toolbox` card (now a clean 2×2 grid, since `Master Storage Box` has its own dedicated card right below).
  - Bumped 4-segment Beta version to `1.0.4.13` (Android `versionCode = 20`, PWA cache `mcontrol-pwa-v231`).

## v1.0.4.12 (Beta)
- **Instant 2-Phase Protocol Test (`phase: "ping"` ➔ `phase: "speed"`) & Fixed Foreign Sink (`internal/api/tunnels.go`, `web/index.html`):**
  - Replaced single-request NDJSON streaming (which proxies/browsers could buffer until completion) with two independent, fast JSON requests backed by an auto-expiring 18s server-side test session:
    1. **`phase: "ping"`:** Starts the isolated tunnel AND launches the detached Foreign dual-stack sink (`setsid ... </dev/null >/dev/null 2>&1 &`) in the **same** parallel deploy call (zero extra SSH round-trip, guaranteed listening before Iran probes!), returns `ping_ms` + `session_id` immediately so **Line 1 (Ping)** renders instantly in ~2–4s; on failure, cleans up immediately without running Speed.
    2. **`phase: "speed"`:** Only runs if Phase 1 passed, reuses the warm isolated tunnel + Foreign sink to stream 1.8s of real TCP/UDP data and immediately renders **Line 2 (In-Tunnel Speed in Mbps)** — fixing the `N/A` speed bug on Rathole, Backhaul, Backhaul MUX, and Kernel tunnels.
  - Bumped 4-segment Beta version to `1.0.4.12` (Android `versionCode = 19`, PWA cache `mcontrol-pwa-v230`).

## v1.0.4.11 (Beta)
- **Left-Aligned Utility Bar, Activity & Notification Center, and Live Task Toasts (`web/index.html`):**
  - Moved the entire utility bar (`#util-bar`: `Ctrl+K`, Activity & Notification Center bell, PWA install, Themes, Mode, Language, Logout) to the **top-left** across top/floating nav layouts (`dock`, `float-b`, `bottom`, `top`, `top-glass`, `bubble-bar`) with rightward expansion (`flex-direction: row-reverse`) and matched toggle chevron direction.
  - Anchored the Activity & Notification Center drawer (`#mc-act-center`) and floating background task progress toasts (`#mc-task-toasts`) to the **left** edge so they open directly under the bell icon and never overlap the bottom-right `Tab Settings` control.
  - Bumped 4-segment Beta version to `1.0.4.11` (Android `versionCode = 18`, PWA cache `mcontrol-pwa-v229`).

## v1.0.4.10 (Beta)
- **Real-Time 2-Line Streaming Ping & Speed Protocol Test (`internal/api/tunnels.go`, `web/index.html`):**
  - Fixed Foreign test sink termination under Peer Agent/SSH (`nohup` exit bug) by running the dual-stack sink in a live concurrent goroutine — restoring accurate real-time Speed (Mbps) measurement on all engines including `Backhaul MUX` (`v4`, `v6`, `v46`, `v64`) and Kernel tunnels.
  - Added real-time NDJSON streaming (`stream: true`) to `POST /api/tunnels/{id}/test-protocol`:
    - **Line 1 (Ping):** Streams and displays immediately in ~2–3s as soon as connectivity is verified; on failure, aborts immediately and marks Speed as skipped without waiting.
    - **Line 2 (Speed):** Starts automatically only after Ping passes and streams live in-tunnel throughput (`Mbps`).
  - Redesigned the Live Tunnel Editor test result box into two distinct live rows (Ping row + Speed row) and wired live streaming updates into Tunnel Switch pre-test as well.
  - Bumped 4-segment Beta version to `1.0.4.10` (Android `versionCode = 17`, PWA cache `mcontrol-pwa-v228`).

## v1.0.4.9 (Beta)
- **Official Pre-built Rathole Binary & `libssl3` Prerequisite Integration:**
  - Replaced Rust/musl source compilation in `.github/workflows/bundle.yml` with direct download of the official pre-built `rathole-x86_64-unknown-linux-gnu.zip` release (matching MRathole & Rathole-v2 for full glibc throughput and zero Cargo/Rust build errors).
  - Added automatic `libssl.so.3` (`libssl3` / `openssl-libs`) verification & installation to APT/DNF/YUM prerequisites in both `bundle.yml` (`mcontrol-apt-prereqs.sh`) and `internal/api/setup.go` (including auto-check when installing Rathole individually).
  - Enhanced Rathole runtime TCP tuning in `internal/api/tunnels.go` (`rmem_max=16777216`, `wmem_max=16777216`, `tcp_fastopen=3`, `tcp_slow_start_after_idle=0`, `tcp_mtu_probing=1`, `somaxconn=65535`, plus automatic BBR if kernel supports it).
  - Bumped 4-segment Beta version to `1.0.4.9` (Android `versionCode = 16`, PWA cache `mcontrol-pwa-v227`).

## v1.0.4.8 (Beta)
- **Rathole Core & Config Overhaul (Matches MRathole & Rathole-v2 High-Throughput Tuning):**
  - **Static Binary Allocator Fix (`.github/workflows/bundle.yml`):** Eliminated musl's global-lock `mallocng` contention bottleneck under concurrent Tokio streams by injecting `mimalloc` (`#[global_allocator]`) into the 100% static musl Rathole build (with graceful fallback to plain static musl), delivering glibc-class or faster multi-threaded throughput with zero `libssl.so.3` / GLIBC dependencies.
  - **TOML & Keepalive Fix (`internal/api/tunnels.go`, `internal/api/msmart.go`):** Removed aggressive `keepalive_secs = 15` / `keepalive_interval = 5` overrides and redundant per-service `nodelay = true` lines that caused control-channel resets on jittery Iran links; aligned defaults with MRathole BALANCED (`heartbeat_interval = 30`, `heartbeat_timeout = 40`, `retry_interval = 1`, `RestartSec=3`), added preset-aware heartbeat tuning (including `0` for `many_users` high-connection mode), and added UDP service support when `udp` transport is selected.
  - Bumped 4-segment Beta version to `1.0.4.8` (Android `versionCode = 15`, PWA cache `mcontrol-pwa-v226`).

## v1.0.4.7 (Beta)
- **2-Stage Fast-Fail Ping + Speed Test in Tunnel Switch / Live Editor (`internal/api/tunnels.go`, `web/index.html`):**
  - Replaced the slow 20-second blocking sink/probe in `POST /api/tunnels/{id}/test-protocol` with a 2-stage fail-fast pipeline:
    1. **Stage 1 — Fast-Fail Ping:** Verifies live tunnel connectivity and RTT in ~2–3 seconds; aborts immediately on failure without waiting 20s.
    2. **Stage 2 — In-Tunnel Speed Test (Throughput):** Runs automatically only when Stage 1 passes, streaming real data through the isolated tunnel for ~2.2s and reporting live `speed_mbps` alongside `ping_ms` for both Userspace (TCP/TLS/WS/MUX/UDP) and Kernel (GRE/IP6GRE/IPIP/VXLAN/WireGuard) engines.
  - Updated both the **Live Tunnel Editor Test** button and the **Tunnel Switch Pre-Test** modal to display color-coded **Ping** + **Speed (Mbps)** badges side by side.
  - Bumped 4-segment Beta version to `1.0.4.7` (Android `versionCode = 14`, PWA cache `mcontrol-pwa-v225`).

## v1.0.4.6 (Beta)
- **Overview Master Strip Cleanup & Dedicated Storage Box Card (`web/index.html`):**
  - Removed the version badge (`#loc-ver`), `Android APK`, `Storage Box`, and `Help` buttons from the top Master Control Strip so it stays clean and minimal (`Host + Rename` on left, `IPv4 / IPv6 / Disk` on right).
  - Added a dedicated, self-explanatory **Master Storage Box** card (`#ov-storage-box-card`) directly under the Master metric cards with clear bilingual description, live file count & size badge, quick preview of stored files, and one-click Upload / Copy to Servers action.
  - Bumped 4-segment Beta version to `1.0.4.6` (Android `versionCode = 13`, PWA cache `mcontrol-pwa-v224`).

## v1.0.4.5 (Beta)
- **Mobile-First Responsive Overhaul for Docs Portal (`docs-site/index.html`):**
  - Redesigned mobile topbar with icon-only search trigger, zero horizontal overflow on 320px–430px viewports, and GitHub/Print actions tucked cleanly into the mobile sidebar drawer footer.
  - Added collapsible inline **"On this page" (TOC)** accordion on mobile/tablet (`<= 1140px`) plus a floating Back-to-Top button.
  - Auto-wrapped all tables in touch-scrollable `.tbl-wrap` containers, prevented copy-button overlap on code blocks, added body-scroll locking + swipe-friendly mobile drawer with iOS safe-area insets, and enlarged touch targets for Install Builder & API Filter controls.
  - Bumped 4-segment Beta version to `1.0.4.5` (Android `versionCode = 12`, PWA cache `mcontrol-pwa-v223`).

## v1.0.4.4 (Beta)
- **Interactive Docs Tools & Natural Persian Polish (`docs-site/index.html` & `docs/`):**
  - Added an **Interactive Install Command Builder** in `#/install` (toggle Mirror/Direct, Stable/Beta, Full/Bundle-Only, Wipe, custom port, and custom mirror URL with instant live copy).
  - Added a **Live 217-Route API Search & HTTP Method Filter** (`ALL` / `GET` / `POST` / `PUT` / `DELETE`) with instant match counts in `#/api-full`.
  - Upgraded `Ctrl+K` search to index both chapters and `h2` sub-headings, and enabled exact deep-link anchors (`#/chapter#section`) for sharing specific sections.
  - Polished Persian copy across all 31 chapters for natural, fluent, non-translated phrasing and corrected SQLite security documentation (`bcrypt` login password hashes + `AES-GCM` encrypted recoverable secrets).
  - Bumped 4-segment Beta version to `1.0.4.4` (Android `versionCode = 11`, PWA cache `mcontrol-pwa-v222`).

## v1.0.4.3 (Beta)
- **Unified 31-Chapter Enterprise Documentation Portal (`docs-site/index.html` & `docs/`):**
  - Merged all 19 diagram-rich chapters from `v1.0.4.2` (SVG Control/Data Plane, 4-Tier Bundle Delivery, Xray-core 26+ LB diagrams, JSON reference, Production Blueprints, Diagnostic One-Liners, difficulty/reading-time badges, and Print/PDF export) with 12 deep-dive reference chapters (`cli-reference`, `quickstart`, `choose-protocol`, `tunnel-advanced`, `automation-settings`, `access-security`, `license`, `ui-guide`, `runbooks`, `faq`, `glossary`, and `api-full`).
  - Upgraded `docs/API-REFERENCE.md` and `#/api-full` with the complete auto-inventoried **217 API routes**.
  - Synced `docs/DOCS.fa.md` and `docs/DOCS.md` across all 31 chapters and bumped 4-segment Beta version to `1.0.4.3` (Android `versionCode = 10`, PWA cache `mcontrol-pwa-v221`).

## v1.0.4.2 (Beta)
- **Enterprise-Grade Documentation Portal (`docs-site/index.html` & `docs/`):**
  - Added inline MDesign SVG architecture diagrams (Control/Data Plane topology, 4-Tier Bundle Delivery cascade, Mixed IPv4/IPv6 carrier vs forward plane, and Xray-core 26+ Load-Balance routing).
  - Added dedicated **Production Recipes & Real-World Scenarios** (Iran Master + Outbound, Zero-Downtime Filtered IP Migration, High-Throughput GRE/IP6GRE + MikroTik + PMTU, and Air-Gapped Storage Box SSL distribution).
  - Added exact diagnostic shell one-liners (`ss`, `journalctl`, `mtr`, `iperf3`, `tcpdump`, `sysctl`), Xray 26+ JSON config examples, chapter difficulty/reading-time badges, and clean Print/PDF export styling.
  - Bumped 4-segment Beta version to `1.0.4.2` (Android `versionCode = 9`, PWA cache `mcontrol-pwa-v220`).

## v1.0.4.1 (Beta)
- **4-Segment Versioning & Auto-Beta CI/CD Policy:**
  - Adopted `X.Y.Z.W` versioning where any 4th segment `W > 0` (e.g. `1.0.4.1`) is automatically detected as a **Beta** release in `release.yml`, `android-apk.yml`, and `version.IsBeta()`.
- **Exhaustive Pro-Grade Documentation Overhaul:**
  - Rewrote all 18 bilingual (FA RTL / EN LTR) chapters in `docs-site/index.html`, `docs/DOCS.fa.md`, and `docs/DOCS.md` with deep operational detail: exact systemd units, file paths, 4-tier bundle delivery, atomic `.mcnew` replacement, Xray-core 26+ LB JSON behavior, mixed IPv4/IPv6 `IPV6_V6ONLY` internals, Storage Box chunked base64 & `0600` key permissions, RDAP/WHOIS `.ir` caching, Firewall Guard Safe Mode rollback, and step-by-step Cloudflare/ArvanCloud API + ParsPack GitHub Pages guides.
- **UI Safety Net & Per-Section Help:**
  - Defined `.btn-ok`, `.b-warn`, and a zero-specificity `:where(.btn)` fallback, plus dedicated contextual `Help / آموزش` buttons inside every panel section.

## v1.0.4
- **Minimal Vector SVG Iconography (MDesign):**
  - Replaced panel-wide emoji icons across Advanced v2, Classic, Simple, and Owner Hub interfaces with unified, theme-adaptive minimal stroke SVG vectors (keeping native country `flagSVG` intact).
- **Master Outbound (Xray) Overhaul:**
  - Fixed clicking the Outbound tab jumping to Settings → General (resolved undefined `_GEAR_SVG` crash in `renderSettingsSectionsHub` and hardened `openSettingsTab`/`switchSubTab`).
  - Fixed Load-Balancing (`leastPing`, `leastLoad`, `roundRobin`, `random`) for Xray-core 26+: detached unnecessary `observatory` from `roundRobin`/`random`, fixed `probeURL` schema, and auto-applied & persisted mode/strategy/probe/node changes cleanly.
  - Added a dedicated live **Active Outbound** status banner showing running state, mode, active config name/protocol/address/ping (or active LB node pool) and highlighted active rows.
- **Master Storage Box, Domain Expiry & Stability:**
  - Moved Master Storage Box strictly into Master Controls (Control Strip & Master Toolbox) with local Master + multi-server `/root` copy.
  - Included RDAP/WHOIS Domain Expire Date tracking (60d yellow / 30d red alerts), 25s anti-flap tunnel health checker, Trojan TLS auto-enforcement for Xray 26+, and collapsible Engines/Prerequisites update popover.

## v1.0.3.2
- **Static Core & Prerequisite Bundle (GitHub + ParsPack Iran Mirror):**
  - Pinned Rust 1.77.2 static `musl` build for Rathole (zero `libssl.so.3` / GLIBC dependency) plus standalone `rathole-linux-amd64` mirror fallback.
  - Added static `curl`, static `unzip` (musl / pure-Go fallback), and `mcontrol-apt-prereqs.sh` to both GitHub Release (`bundle-latest`) and ParsPack Iran Mirror.
  - Switched binary installation to atomic `.mcnew` + `mv -f` replacement, force-refreshed Master Cache on Fresh Install, and optimized Iran server core/update inspection.
- **UI/UX & Productivity Upgrades:**
  - Added global `Ctrl+K` Command Palette, 1-click Clone Tunnel, draggable Terminal Split divider with simultaneous Split Broadcast input, and SFTP folder `.tar.gz` download.
  - Split server update popover (`#m4-bin-tip`) and Server Setup modal into collapsible **Engines & Cores** (5/5, collapsed by default) and **Prerequisites** (`curl`, `unzip`, `APT`, `jq`, `iperf3`, `Speedtest`), running installs cleanly in the background.
  - Added dedicated **Remove Cores Only (Keep Tunnels)** section (`uninstall_cores`) inside the Uninstall tab.
  - Unified all panel notifications into flicker-free in-place Activity Center progress cards (removed legacy `#toast`) and fixed floating task card click propagation.
- **Tunnels, Monitors & Servers:**
  - Added isolated Protocol Test button in Live Tunnel Editor, SSH/Peer Agent reserved management port guards, SSH fallback on PeerExec timeout, and Delete-from-Server inside the Adopt Existing Tunnels modal.
  - Added Monitor pause/resume power toggle, automatic country flags on monitors, clean status page theme selector, and toggleable outside-left duplicate-IP server badges.

## v1.0.3.1
- **Ultra-Fast Progressive Tunnel Live Status & Ping Engine:**
  - Added per-Handler in-memory live-ping cache (`?cached=1`) for instant (<10ms) initial paint when opening the Tunnels tab.
  - Added per-Iran-server parallel probing (`?server_id=<id>`) so each server's tunnels render immediately as soon as that server responds—eliminating wait-for-slowest-server delays.
  - Optimized remote probe script (`ping -c 1 -W 1`, `0.25s` burst sample, `5s` per-server cap) cutting cold probe latency in half.

## v1.0.3
- **Vertical Upward-Expanding Icon Pills on Tunnel & Uptime Monitor Cards:**
  - Removed legacy pill/column CSS overrides so all 4 Tunnel card actions (`Restart`, `Edit`, `Tools`, `Manage`) and all 3 Uptime Monitor card actions (`Check Now`, `Edit`, `Delete`) render as crisp circular SVG icon pills that expand upward on hover.
- **Native Tunnel Monitoring & 1-Click Bulk Tunnel Import:**
  - Added `🔗 Tunnel Live Health (MControl Tunnel)` monitor type (`tunnel:<id>`) probing live `systemd` state, established socket / kernel peer RTT, and automatic tunnel restart (`Auto-Heal`) on failure.
  - Added **Import All Tunnels** button (`#btn-mon-import-tuns`) in the Uptime Monitor toolbar plus a direct **Connect Tunnel to Uptime Monitor** action in each tunnel's `Tools` menu.
- **22 Visually Distinct Heartbeat Styles:**
  - Added dramatic, unmistakably distinct visual designs (`ECG Pulse`, `Radar Sonar`, `Equalizer Wave`, `Neon Laser`, `Heartbeat`, `LED Matrix`, `Pill`, `Brick`, `Diamond`, `Hexagon`, `Chevron`, `Slash`, `Loop`, `Cross`, `Beacon`, `Ribbon`, `Dots`, `Line`, `Block`, `Square`, `Glow`, `Minimal`) with full CSS specificity across all Uptime themes.

## v1.0.2
- **Live Server Replacement Engine (`POST/GET /api/servers/{id}/replace/live`):**
  - Replace a server's IP directly from Edit Server with optional checkboxes to **rebuild & redeploy all linked tunnels** and **auto-replace A/AAAA records** in Cloudflare & ArvanCloud.
  - Minimizable live progress modal with a bottom-right corner dock that turns green and displays completion status.
- **Real One-by-One Live Binary Installer (`POST/GET /api/servers/{id}/setup/live`):**
  - Independent, fault-tolerant per-engine installation with fast Master Server Cache auto-fallback, ELF + execution validation (`exit 126/127`), accurate Rathole version parsing, live `ⓘ` progress popover, and 1-click single-engine installs (`⬇`).
  - Added **Fresh Install** (auto-pairs Peer Agent and restarts active tunnels) and **Clean Uninstall** (wipes tunnels, stray processes, firewall rules & binaries while keeping the server in the panel).
- **Tunnels & Networking Upgrades:**
  - Collapsible tunnel cards with destination country SVG flags, per-side `IPv4`/`IPv6` badges, electric-blue Backhaul MUX badges, mandatory tunnel names, live DB + `ss -tulnp` port-conflict detection (`POST /api/tunnels/check-ports`), safe duplicate handling (keeps first tunnel active, marks duplicate as `stopped`), and fixed mixed `v64`/`v46` tunnels.
  - Removed legacy `Dual-Stack` and `IPIP` options across backend, Web UIs, and Android.
- **UI/UX, Terminal & Reliability Polish:**
  - Termius-style unified `+` quick-connect bar in Terminal with inline credentials prompt for unsaved IPs.
  - Swapped top-bar User/Owner pill with crisp vector SVG icons and smooth sliding hover drawer; streamlined Advanced v2 navigation to 4 clean modes (`Island dock`, `Floating glass bar`, `Floating top`, `Floating left`) with automatic icon-only compaction when more than 5 tabs are pinned.
  - Unified theme persistence (`custom`/`settings` + `updatedAt`) across updates, removed redundant top page titles and Offline ZIP modal block, added direct Cloudflare & ArvanCloud API token guide links, and fixed SaaS routing under custom web paths (`/ctrl/`).

## v1.0.1
- **Mode 4 (`web/advanced-2.html` — Advanced 2) Complete Overhaul:**
  - Clean default 2×2 Overview dashboard layout (`CPU`, `RAM`, `Network`, `Toolbox`) with centered stats strip and responsive icon-collapsing single-row top navigation.
  - Dedicated Termius-style **Terminal** tab with multi-tab interactive WebSocket PTY, categorized folder Snippets (with built-in 3x-UI Stable/dev-latest, PasarGuard MySQL/Node, Marzban, Docker, Root SSH, Permanent IPv6 & BBR presets), Keychain SSH profiles, History, 6 color themes, embedded SFTP File Manager, ad-hoc Custom IP PTY (`/api/ws-custom-ticket`), and direct Server-to-Server file copy (`/api/files/copy-between`).
  - Redesigned **Add / Edit Server** modals (Manual / Saved Profile pill switcher, Direct / Outbound selector, live IPv4/IPv6/Geo progress, Edit & Advanced Delete actions) and one-click fleet **Update Binaries** progress modal.
  - **Smart Tunnel** mode built on MSmart's engine with Auto/Manual test count (~10s/test), bidirectional IPv4/IPv6 preflight ping, GRE 4 & GRE 6 + random compatible transports, Backhaul version mismatch warning, auto-deployment of the #1 winner, and Watchdog **Auto-Switch Transport** with Telegram alerts.
  - Streamlined **Quick / Pro New Tunnel** modal with independent 2/3/4-state Pair-Ping (`/api/tunnels/pair-ping`), inline non-destructive MSmart single-protocol tester (`/api/tunnels/msmart-test`), separated **Backhaul** vs **Backhaul MUX**, unified **UDP Protocols** group, native **Dual-Stack (IPv4 + IPv6)** mode, and ranked engines/transports.
  - 2-column modular **Backup & Restore** modal (`/api/backup/inspect`, selective export/import of Servers, Tunnels, Monitors, Settings & SSL with cross-key re-encryption) and upgraded `Ctrl+K` Command Palette.
- **Performance, Wire Size & Bug Fixes:**
  - Added cached in-memory **Gzip compression** for embedded static HTML/JS/CSS/SVG assets in `main.go` (~78% smaller browser downloads; `advanced-2.html` transfers at ~340 KB instead of 1.58 MB).
  - Trimmed eager PWA Service Worker precache (`mcontrol-pwa-v136`) to prevent upfront downloading of unused UI modes.
  - Fixed live tunnel RTT measurement (`handleTunnelLivePings` reads smoothed kernel TCP socket RTT via `ss -tiH` and 3-packet avg inner-tunnel ping for GRE/WireGuard) and fixed `.tun-conn-pill` desktop styling.
  - Fixed SFTP file upload directory path bug in Mode 4 (`tmSftpUpload`), Dual-Stack `ip6tables` + Auto-Switch cleanup in `handleDeleteTunnel`, IPv4-only kernel Dual-Stack bind fallback, trailing-slash destination path in S2S file copy, Rathole version parsing (`Build Version`), `stripDeviceLicenseRows` SQL column (`key`), and `ensureCachedFile` concurrency mutex.

## v1.0.0
- **Initial Clean Release (v1.0.0):** Unified MDesign panel featuring 4 selectable UI modes (**Simple Mode**, **Advanced v2**, **Advanced 2 · Material**, and **Advanced Classic** with the `Main` theme category), 6 selectable color palettes, strict FA/EN language separation, real-time tunnel connectivity monitoring, and zero-dependency CLI tools.
- **Bug Fixes & Stability:**
  - Fixed Master server telemetry (`CPU` / `RAM` / `Disk` / `Uptime`) parsing (`r.stats`) in Simple Mode and Advanced v2.
  - Fixed one-click server prerequisite installation sending `action: "all"` instead of invalid `prereqs`.
  - Fixed database restore upload field name (`file`) in Advanced v2.
  - Fixed BBR tweak action (`bbr_on`), Outbound test modal output (`r.output`), Audit Log timestamps (`a.time`), Monitor Incident badges (`inc.kind`), and Multi-Hop validation/defaults.
  - Preserved full existing Telegram, Outbound, and Strict Domain configurations when saving from Advanced v2.
  - Fixed Web Terminal auto-PTY race condition and reopen failure (added `_ptyConnSeq` guard and backdrop disconnect cleanup).
  - Fixed MSmart client-side reranking to incorporate real packet loss (`loss_pct`).
  - Updated PWA Service Worker (`mcontrol-pwa-v112`) to precache `simple.html`, `advanced-v2.html`, and `owner-hub.html`.
  - Completely removed all legacy MTunnel migration code, routes, DB helpers, CLI references, and UI elements.
