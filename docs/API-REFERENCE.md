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

## Complete route inventory (auto-generated)

### /api/agents

- `POST /api/agents/canary-rollout`

### /api/audit

- `GET /api/audit`

### /api/backup

- `GET /api/backup/db`
- `POST /api/backup/inspect`
- `POST /api/backup/restore`

### /api/cache

- `POST /api/cache/delete`
- `GET /api/cache/list`
- `POST /api/cache/upload`

### /api/cloudflare

- `POST /api/cloudflare/bulk-delete`
- `POST /api/cloudflare/bulk-proxy`
- `GET /api/cloudflare/expiry`
- `DELETE /api/cloudflare/record`
- `POST /api/cloudflare/record`
- `PUT /api/cloudflare/record`
- `POST /api/cloudflare/save`
- `GET /api/cloudflare/status`
- `POST /api/cloudflare/sync`

### /api/custom

- `GET /api/custom/ws-term`

### /api/datacenters

- `POST /api/datacenters/action`
- `POST /api/datacenters/config`
- `POST /api/datacenters/create`
- `POST /api/datacenters/import`
- `GET /api/datacenters/options`
- `GET /api/datacenters/servers`
- `GET /api/datacenters/status`

### /api/files

- `POST /api/files/copy-between`

### /api/fleet

- `POST /api/fleet/exec`

### /api/license

- `POST /api/license/activate`
- `POST /api/license/clear`
- `POST /api/license/owner/rpc`
- `GET /api/license/status`
- `POST /api/license/sync`

### /api/local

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

### /api/login

- `POST /api/login`

### /api/logout

- `POST /api/logout`

### /api/monitors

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

### /api/ops

- `GET /api/ops/automation`
- `POST /api/ops/automation`

### /api/outbound

- `POST /api/outbound/install`
- `GET /api/outbound/logs`
- `POST /api/outbound/realdelay`
- `POST /api/outbound/save`
- `GET /api/outbound/status`
- `POST /api/outbound/stop`
- `POST /api/outbound/sub/fetch`
- `POST /api/outbound/test`

### /api/password

- `POST /api/password`

### /api/pro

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

### /api/profiles

- `GET /api/profiles/ports`
- `POST /api/profiles/ports`
- `DELETE /api/profiles/ports/{id}`
- `PUT /api/profiles/ports/{id}`
- `GET /api/profiles/ssh`
- `POST /api/profiles/ssh`
- `DELETE /api/profiles/ssh/{id}`
- `PUT /api/profiles/ssh/{id}`

### /api/scheduler

- `DELETE /api/scheduler`
- `GET /api/scheduler`
- `POST /api/scheduler`

### /api/servers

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

### /api/settings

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

### /api/setup

- `GET /api/setup/bundle-manifest`
- `POST /api/setup/complete`
- `GET /api/setup/status`
- `POST /api/setup/sync-master`

### /api/storage-box

- `GET /api/storage-box/download`
- `DELETE /api/storage-box/file`
- `GET /api/storage-box/list`
- `POST /api/storage-box/push`
- `POST /api/storage-box/upload`

### /api/telegram

- `POST /api/telegram/backup`
- `POST /api/telegram/save`
- `GET /api/telegram/status`
- `POST /api/telegram/test`

### /api/tunnels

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

### /api/ui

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

### /api/update

- `GET /api/update/check`
- `POST /api/update/remote`
- `GET /api/update/status`
- `POST /api/update/upload`

### /api/users

- `GET /api/users/viewer`
- `POST /api/users/viewer`

### /api/ws-custom-ticket

- `POST /api/ws-custom-ticket`

### /api/ws-term

- `POST /api/ws-term/close`

### /api/ws-ticket

- `POST /api/ws-ticket`

