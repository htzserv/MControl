# Servers and Peer Agent

MControl manages two server roles:

- **Iran (Entry):** User-facing node accepting client connections and forwarding traffic across tunnels.
- **Foreign (Exit):** Destination relay node running target services (e.g., `3x-ui`, `Marzban`, proxies, websites).

Roles, country flags, datacenter metadata, and IPv4/IPv6 addresses are auto-detected via GeoIP during provisioning.

---

## Adding a Node (3-Step Setup)

1. **Identity & Connection:** Enter server IP/Host, choose Direct route or **Master Outbound** (ideal for Foreign nodes blocked from Master's network).
2. **Credentials:** Password, unencrypted OpenSSH/PEM Private Key, or a reusable **Saved SSH Profile**.
3. **Engine & Peer Provisioning:** Deploys **MControl Peer Agent v4.1 (Veil)** and installs static tunnel engines.

---

## Peer Agent v4.1 (Veil)

Once paired, MControl communicates with managed servers over a pinned-TLS + stream-cipher Peer Agent channel instead of keeping plain SSH passwords stored for routine telemetry or commands:

- Automatically wipes the temporary SSH password after pairing (recoverable via Saved SSH Profiles or OS password updates).
- Validates SSH host keys and shows an instant **Rebuilt / HOST KEY CHANGED** recovery flow if a VPS OS is reinstalled.

---

## 6 Core Engines & Smart Prerequisite Handling

MControl inspects and updates the **6 core tunnel engines** cleanly (`Backhaul`, `EZTunnel`, `WatTunnel`, `Xray Core`, `Rathole`, `Paqet`) and automatically purges legacy `GOST` / `Realm` binaries from Mirror, GitHub, Master HTTP cache, or direct Peer/SSH chunked push.

System prerequisites (`curl`, `unzip`, `apt`, `jq`, `iperf3`, `Speedtest`):

- Are **not** auto-installed in background server edit/update jobs.
- Are automatically **skipped if already installed** during bundle runs so existing OS tools stay untouched, and installed only when missing or explicitly requested.

---

## Auto-Adopt & Live Server IP Replacement

- **Auto-Adopt:** Scans `mcontrol-tun-*` systemd services on existing nodes and imports running tunnels & missing peers in one click.
- **Instant Live IP Replace:** When a server IP is blocked or migrated:
  1. Updates server IP & re-pairs Peer Agent.
  2. Pushes previously linked **Storage Box** files/folders to the new server.
  3. Updates scoped **Cloudflare / ArvanCloud `A` records**.
  4. Cleans up old endpoints (both old VPS and counterpart servers) and rebuilds all linked tunnels in server-first order.
