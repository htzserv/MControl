# MControl Documentation

Documentation version: `v1.0.3.2`

## Start here

- [Complete user and technical guide (English)](./DOCS.md)
- [راهنمای جامع فارسی](./DOCS.fa.md)
- [Feature operation checklist](./FEATURE-CHECKLIST.md)
- [API and feature inventory](./API-REFERENCE.md)
- [Changelog](../CHANGELOG.md)
- [Project version](../VERSION)

## Recommended learning path

1. Read architecture and prerequisites.
2. Install the Master and complete first-time setup.
3. Register one test Node and verify SSH.
4. Install its engines and prerequisites.
5. Create a disposable tunnel and verify real application traffic.
6. Configure monitoring, DNS and Telegram after network connectivity is proven.
7. Practice Backup/Restore and Firewall Guard in a staging environment.

## Feature map

| Area | Coverage |
|---|---|
| Overview | Master telemetry, local tools and layout settings |
| Servers | Node registration, SSH, Peer Agent, probes, ping and replace |
| Engines | Core installation, prerequisites, bundles, cache and uninstall |
| Tunnels | Engine, transport, IP mode, port checks and lifecycle |
| Smart Tunnel | MSmart, benchmark, auto-switch and watchdog |
| DNS | Cloudflare, ArvanCloud, records, auto-sync and failover |
| Monitor | HTTP/TCP/Ping/DNS/Tunnel, incidents, auto-heal and status page |
| Terminal | SSH, snippets, profiles, split view, SFTP and server-to-server copy |
| Operations | Outbound, Telegram, scheduler, fleet execution and audit |
| Security | TLS, 2FA, Firewall Guard, host keys and API tokens |
| Maintenance | Backup, restore, updates, cache and troubleshooting |
| Developer | Go backend, Agent, Android and repository layout |

## High-impact operations

Back up first and keep an alternate recovery path before Clean Uninstall, Firewall Guard, Restore, Fleet Exec or Datacenter operations.
