# API and Feature Inventory (Developer Reference)

This page is a route inventory, not a public API stability promise. Routes are registered in `internal/api/api.go`; authenticated routes use the panel authentication middleware unless noted. Request/response schemas should be read from the corresponding handler before writing an external client.

| Area | Route families / capabilities |
|---|---|
| Setup & Auth | `/api/setup/*`, `/api/login`, `/api/logout`, password and 2FA-related settings |
| Local Master | local stats, logs, speedtest, tweaks, cache cleanup, restart and local terminal/files |
| Backup | `/api/backup/db`, `/api/backup/inspect`, `/api/backup/restore` |
| Servers | CRUD, test, probe, ping, geo, replace-live, IPv6 resolution, Iran reachability, pair/unpair, Agent update/key rotation |
| UI preferences | navigation tabs, tab preferences, server groups, theme and UI mode |
| Remote operations | SSH/Agent exec, services, ports, firewall, server setup, tweaks and rebuild recovery |
| Terminal & files | WebSocket terminal tickets, local/remote terminal, local files, server upload/download, SFTP and server-to-server copy |
| Tunnels | CRUD, actions, live pings, metrics, traffic reset, port checks, protocol tests, link tests, speedtests, benchmarks, multi-hop and Smart Tunnel |
| DNS & Expiry | Cloudflare and ArvanCloud configuration, sync, record CRUD, bulk actions, and `/api/cloudflare/expiry` (RDAP/WHOIS) |
| Storage Box | `/api/storage-box/list`, `upload`, `download`, `file`, and `push` (Master local + multi-server `/root` copy) |
| Monitoring | monitor management, checks, incidents, uptime notification settings and public status options |
| Outbound | Xray install, config save, subscription fetch, test, stop, logs and real delay |
| Telegram | bot status, save, test and backup notification |
| Operations | scheduler, fleet execution, audit, services and automation |
| Security | Guard scan/apply/confirm/disable, firewall confirmation and master lock |
| Pro / fleet | topology, reachability matrix, script vault, tags, quotas, edge scan, failover test, SSL sync, panel sync and metrics history |
| Datacenter | provider config, server listing/options, create, action and import |
| Updates/cache | update check/install/status, bundle manifest, binary status, master bundle sync and cache management |

## Integration cautions

- Do not assume routes are stable across releases without checking the matching source version.
- Never expose API tokens, session tickets, Agent keys, passwords or private keys in logs.
- WebSocket terminal ticket routes have different authentication flow from ordinary JSON endpoints; follow the UI implementation.
- Destructive endpoints require explicit confirmation and should not be called by unattended automation without safeguards.
