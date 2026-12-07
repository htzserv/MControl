# MControl API Reference (v1.0.5.32 Stable)

Complete HTTP and WebSocket route inventory auto-extracted from `internal/api/api.go` (**217 routes** across **32 route groups**). Authenticated endpoints require either the session cookie or `Authorization: Bearer <token>`.

## Key v1.0.5.32 Endpoint Contracts

| Endpoint | Purpose | Key Request / Response Fields |
| :--- | :--- | :--- |
| `POST /api/tunnels/{id}/test-protocol` | Instant 2-phase isolated Ping ➔ Speed protocol test | Phase 1: `{"engine","transport","ip_mode","phase":"ping","iran_server_id","foreign_server_id"}` ➔ `{"ok","ping_ms","session_id"}`. Phase 2: `{"phase":"speed","session_id"}` ➔ `{"ok","speed_mbps","speed_val"}`. |
| `PUT /api/tunnels/{id}` | Live edit, server reassignment & IPv4/IPv6 mode swap | Supports `iran_server_id`, `foreign_server_id`, `transport`, `ip_mode`, `ports`, `tunnel_port`, `token`, `commit_confirmed` (60s auto-rollback with cleanup of swapped servers). Pre-validates reserved management ports and returns `409 Conflict` before mutating SQLite. |
| `POST /api/servers/{id}/replace/live` | Fail-fast Live Server Replace & 2-Step OS Reinstall recovery | Supports `force_reinstall`, `rebuild_tunnels`, `delete_tunnels`, `update_domains`, `username`, `port`, `secret`. Polled via `GET /api/servers/{id}/replace/live`. |
| `POST /api/servers/{id}/hostkey/reset` | Reset pinned SSH host key & unpair stale Peer state | Clears `host_key`, unpairs dead `peer` mode, clears TLS pin & binary cache, then probes SSH immediately. |
| `DELETE /api/servers/{id}?mode=...` | Remove server (`panel_only` / `unpair_only` / `unpair_keep_tunnels` / `uninstall_all`) | `uninstall_all` removes Peer Agent, tunnel units, interfaces, iptables rules, and DB records. |
| `GET/POST /api/storage-box/*` | Master Storage Box file vault & fleet `/root` push | `list`, `upload`, `download`, `file` (DELETE), and `push` (multi-server copy). |

## Integration Cautions

- Never log SSH passwords, private keys, API tokens, Peer codes, or WebSocket tickets.
- Destructive endpoints (`DELETE /api/servers/{id}`, `delete_tunnels: true`, Firewall Guard apply) require explicit user confirmation.
- WebSocket terminal sessions require a short-lived ticket from `POST /api/ws-ticket` or `POST /api/ws-custom-ticket`.

## Complete Route Inventory (217 Routes)

### `/api/agents` (1)

- `POST /api/agents/canary-rollout`

### `/api/audit` (1)

- `GET /api/audit`

### `/api/backup` (3)

- `GET /api/backup/db`
- `POST /api/backup/inspect`
- `POST /api/backup/restore`

### `/api/cache` (3)

- `POST /api/cache/delete`
- `GET /api/cache/list`
- `POST /api/cache/upload`

### `/api/cloudflare` (9)

- `POST /api/cloudflare/bulk-delete`
- `POST /api/cloudflare/bulk-proxy`
- `GET /api/cloudflare/expiry`
- `DELETE /api/cloudflare/record`
- `POST /api/cloudflare/record`
- `PUT /api/cloudflare/record`
- `POST /api/cloudflare/save`
- `GET /api/cloudflare/status`
- `POST /api/cloudflare/sync`

### `/api/custom` (1)

- `GET /api/custom/ws-term`

### `/api/datacenters` (7)

- `POST /api/datacenters/action`
- `POST /api/datacenters/config`
- `POST /api/datacenters/create`
- `POST /api/datacenters/import`
- `GET /api/datacenters/options`
- `GET /api/datacenters/servers`
- `GET /api/datacenters/status`

### `/api/files` (1)

- `POST /api/files/copy-between`

### `/api/fleet` (1)

- `POST /api/fleet/exec`

### `/api/license` (5)

- `POST /api/license/activate`
- `POST /api/license/clear`
- `POST /api/license/owner/rpc`
- `GET /api/license/status`
- `POST /api/license/sync`

### `/api/local` (12)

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

### `/api/login` (1)

- `POST /api/login`

### `/api/logout` (1)

- `POST /api/logout`

### `/api/monitors` (10)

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

### `/api/ops` (2)

- `GET /api/ops/automation`
- `POST /api/ops/automation`

### `/api/outbound` (8)

- `POST /api/outbound/install`
- `GET /api/outbound/logs`
- `POST /api/outbound/realdelay`
- `POST /api/outbound/save`
- `GET /api/outbound/status`
- `POST /api/outbound/stop`
- `POST /api/outbound/sub/fetch`
- `POST /api/outbound/test`

### `/api/password` (1)

- `POST /api/password`

### `/api/pro` (14)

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

### `/api/profiles` (8)

- `GET /api/profiles/ports`
- `POST /api/profiles/ports`
- `DELETE /api/profiles/ports/{id}`
- `PUT /api/profiles/ports/{id}`
- `GET /api/profiles/ssh`
- `POST /api/profiles/ssh`
- `DELETE /api/profiles/ssh/{id}`
- `PUT /api/profiles/ssh/{id}`

### `/api/scheduler` (3)

- `DELETE /api/scheduler`
- `GET /api/scheduler`
- `POST /api/scheduler`

### `/api/servers` (52)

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

### `/api/settings` (10)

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

### `/api/setup` (4)

- `GET /api/setup/bundle-manifest`
- `POST /api/setup/complete`
- `GET /api/setup/status`
- `POST /api/setup/sync-master`

### `/api/storage-box` (5)

- `GET /api/storage-box/download`
- `DELETE /api/storage-box/file`
- `GET /api/storage-box/list`
- `POST /api/storage-box/push`
- `POST /api/storage-box/upload`

### `/api/telegram` (4)

- `POST /api/telegram/backup`
- `POST /api/telegram/save`
- `GET /api/telegram/status`
- `POST /api/telegram/test`

### `/api/tunnels` (31)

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

### `/api/ui` (10)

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

### `/api/update` (4)

- `GET /api/update/check`
- `POST /api/update/remote`
- `GET /api/update/status`
- `POST /api/update/upload`

### `/api/users` (2)

- `GET /api/users/viewer`
- `POST /api/users/viewer`

### `/api/ws-custom-ticket` (1)

- `POST /api/ws-custom-ticket`

### `/api/ws-term` (1)

- `POST /api/ws-term/close`

### `/api/ws-ticket` (1)

- `POST /api/ws-ticket`
