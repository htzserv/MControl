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
