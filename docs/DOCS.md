# MControl Technical & User Documentation (v1.0.2)

## 1. System Requirements
- **Master Server:** Ubuntu 20.04+ / Debian 11+ (1 vCPU, 512MB+ RAM).
- **Managed Nodes:** Any Linux VPS with SSH access (`root` or sudo user).

## 2. Server Management & Engine Lifecycle
- **Update Binaries:** Downloads the release bundle once (fast timeout with automatic Master Cache fallback) and installs each engine independently (`Backhaul`, `Xray Core`, `Rathole`, `Paqet`, `Realm`, `jq`, `iperf3`, `Speedtest`). Hovering `ⓘ` displays live stage progress and per-engine status.
- **Fresh Install:** Removes old engine binaries, reinstalls clean copies, auto-pairs the Peer Agent if SSH credentials exist, and restarts all active `mcontrol-tun-*.service` units without touching tunnel configs.
- **Clean Uninstall:** Stops and removes all tunnel services, virtual interfaces, firewall rules, stray engine processes, and binaries while keeping the server registered in the panel.
- **Live Server Replace (`Edit Server`):** Changing a server's IP resets stale Peer/TLS pins, probes the new IPv4/IPv6, optionally updates linked Cloudflare & ArvanCloud `A`/`AAAA` records, and rebuilds attached tunnels with a minimizable bottom-right progress dock.

## 3. Tunnels & Mixed IPv4/IPv6
- **Supported Engines:** Backhaul (TCP/TLS/WS/WSS/KCP/QUIC/MUX), Rathole, Xray, Paqet, Realm.
- **Mixed Modes (`v64` / `v46`):** Control carrier binds over IPv4 (`0.0.0.0 ⇄ iranV4`) to avoid `IPV6_V6ONLY` refusals while listening or forwarding service ports on `[::]` / `[::1]` per selected direction.
- **Port Conflict Check:** `POST /api/tunnels/check-ports` validates ports against both DB records and live `ss -H -tulnp` output on the Iran node.

## 4. Cloudflare & ArvanCloud DNS
- **Cloudflare API Token:** Create at `https://dash.cloudflare.com/profile/api-tokens` with `Zone:Read` + `DNS:Edit`.
- **ArvanCloud API Key:** Create a Machine User key at `https://panel.arvancloud.ir/profile/machine-user`.
- **Instant Record Sync:** Creating or editing a record pushes immediately to the provider API and updates local state.

## 5. Navigation, Themes & PWA
- Allowed navigation layouts in Advanced v2: `Island dock`, `Floating glass bar`, `Floating top`, and `Floating left`.
- Theme & navigation state syncs with timestamps (`updatedAt`) so updates never reset your layout.
- If more than 5 tabs are pinned to the top bar, labels automatically collapse into compact icon-only mode.
