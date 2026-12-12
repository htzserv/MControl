# 1. Overview and Features

## What MControl does

MControl runs on one server called the **Master**. From the Master you can:

- Add and manage other servers (**nodes**) over SSH or through a lightweight agent.
- Create tunnels between an **Iran** node and a **foreign** node using several engines.
- Monitor servers, tunnels, and domains, and receive alerts.
- Manage DNS records in Cloudflare and ArvanCloud, and see which records point to which server.
- Issue SSL certificates for any domain and download them as a zip file.

## Main features

| Area | What you get |
| --- | --- |
| Dashboard | Live CPU, RAM, load, network, and disk for the Master, plus 24h and 7d history recorded every 5 minutes. |
| Servers | SSH onboarding, automatic country and datacenter detection, host-key pinning, Peer Agent pairing, live server replacement. |
| Tunnels | Backhaul, Rathole, Paqet, and kernel tunnels (GRE, IP6GRE, VXLAN, WireGuard), IPv4 and IPv6 modes, two-phase protocol test. |
| Monitoring | HTTP/HTTPS, TCP, ICMP, and DNS checks, auto-heal, Telegram alerts, public status page. |
| DNS | Cloudflare and ArvanCloud record management, bulk actions, automatic IP swap during server replacement, domain expiry tracking. |
| SSL | Certificates for panel domains and for any DNS name, Let's Encrypt via DNS-01 or HTTP-01, one-click zip download. |
| Storage Box | A file vault on the Master for certificates, configs, and scripts, with push-to-server support. |
| Security | TOTP 2FA, roles (SuperAdmin, Operator, Viewer), audit log, encrypted credentials. |

## Requirements

- **Master:** Ubuntu 20.04, 22.04, or 24.04, or Debian 11 or 12. At least 1 vCPU and 512 MB RAM. Ubuntu 22.04 or newer, or Debian 12, is recommended.
- **Nodes:** Linux with SSH access from the Master (or through the Master's outbound proxy).
- **Network:** Port 80 must be free on the Master when you use HTTP-01 certificate validation.

## How the pieces fit

```
Browser ──HTTPS──> Master (MControl panel)
                     │
                     ├── SSH / Peer Agent ──> Iran node
                     ├── SSH / Peer Agent ──> Foreign node
                     ├── Cloudflare / ArvanCloud APIs
                     └── Let's Encrypt (certificates)
```

Next: [Installation and first login](02-installation.md).
