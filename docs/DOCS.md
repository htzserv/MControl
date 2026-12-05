# MControl Complete User & Technical Guide — v1.0.3.2

> Written against the `v1.0.3.2` source archive. Menu visibility and available operations can depend on the selected UI mode, license, provider API permissions, operating system, kernel support, and installed engine versions. Treat destructive operations as production changes: back up first and keep an out-of-band recovery path.

## Contents

1. [What MControl Does](#1-what-mcontrol-does)
2. [Architecture and Terminology](#2-architecture-and-terminology)
3. [Prerequisites](#3-prerequisites)
4. [Install the Master Panel](#4-install-the-master-panel)
5. [First-Time Setup](#5-first-time-setup)
6. [Overview Dashboard](#6-overview-dashboard)
7. [Server Management](#7-server-management)
8. [Remote Engines and Prerequisites](#8-remote-engines-and-prerequisites)
9. [Create and Operate Tunnels](#9-create-and-operate-tunnels)
10. [Smart Tunnel and MSmart Benchmark](#10-smart-tunnel-and-msmart-benchmark)
11. [Multi-Hop](#11-multi-hop)
12. [DNS and Failover](#12-dns-and-failover)
13. [Uptime Monitoring and Status Pages](#13-uptime-monitoring-and-status-pages)
14. [Terminal, Snippets and SFTP](#14-terminal-snippets-and-sftp)
15. [Master Outbound (Xray)](#15-master-outbound-xray)
16. [Telegram Notifications](#16-telegram-notifications)
17. [Scheduler and Fleet Operations](#17-scheduler-and-fleet-operations)
18. [Firewall Guard and Network Safety](#18-firewall-guard-and-network-safety)
19. [Datacenter Integrations](#19-datacenter-integrations)
20. [Backup and Restore](#20-backup-and-restore)
21. [Panel, TLS and Appearance Settings](#21-panel-tls-and-appearance-settings)
22. [Android and PWA](#22-android-and-pwa)
23. [Updates and Maintenance](#23-updates-and-maintenance)
24. [Troubleshooting Runbooks](#24-troubleshooting-runbooks)
25. [Production Checklist](#25-production-checklist)
26. [Development and Build](#26-development-and-build)
27. [Advanced Fleet and Pro Tools](#27-advanced-fleet-and-pro-tools)
28. [License, Quotas and Multi-Tenant Mode](#28-license-quotas-and-multi-tenant-mode)
29. [Specialized Tunnel and Network Tools](#29-specialized-tunnel-and-network-tools)
30. [Scope and Important Limitations](#30-scope-and-important-limitations)

## 1. What MControl Does

MControl is a self-hosted control panel for managing Linux servers, deploying and operating supported tunnel engines, checking service availability, managing DNS records, running remote commands, and interacting with selected datacenter providers. The panel runs on a Master host and manages remote Nodes through SSH or a paired Peer Agent.

MControl is not itself a replacement for each tunnel engine. It manages configuration and lifecycle operations for independent engines and kernel networking features. Backhaul, Rathole, Paqet and Realm are separate engines. Xray is used by the Master Outbound feature and is also represented in the remote core-management workflow. Kernel features such as GRE, IP6GRE, IPIP, VXLAN and WireGuard depend on the destination kernel and operating environment.

Core workflows include:

- Registering Iran and Foreign Nodes and checking their connectivity and telemetry
- Managing SSH credentials and pairing Peer Agents
- Installing, updating and removing tunnel engines and prerequisites
- Creating, editing, testing and operating tunnels
- Running bidirectional checks, protocol tests, benchmarks and live tunnel metrics
- Comparing candidates with Smart Tunnel and MSmart
- Managing Cloudflare and ArvanCloud DNS records
- Monitoring HTTP, TCP, Ping, DNS and MControl tunnels
- Interactive terminal sessions, SSH profiles, snippets, SFTP and server-to-server file copies
- Full or selective backup and restore
- Telegram notifications, scheduled tasks and fleet-wide operations

## 2. Architecture and Terminology

| Component | Meaning |
|---|---|
| Master | Host running the MControl panel and SQLite database |
| Managed Server / Node | A remote Linux server managed by the panel |
| SSH | Remote management using a username and password or SSH key |
| Peer Agent | Lightweight agent installed on a Node and paired with the Master |
| Tunnel Engine | Program or kernel facility that creates the tunnel |
| Transport | Data transport used by an engine, such as TCP, TLS, WS, QUIC or UDP |
| Forwarder | Mechanism used to forward traffic through a tunnel, depending on engine and configuration |
| Monitor | Periodic availability or tunnel-health check |
| Outbound | Optional Xray-based egress path hosted on the Master |

A common deployment registers one `Iran` Node and one `Foreign` Node, then selects both when creating a tunnel. These roles organize the panel workflow; they do not guarantee reachability or open firewall ports.

### SSH versus Peer Agent

SSH is used for initial access and remote operations. Pairing a Peer Agent adds an agent-managed path for supported operations. Do not interpret an SSH fallback in selected operations as eliminating the initial SSH requirement for registering and pairing a Node.

## 3. Prerequisites

### Master host

- Root or full sudo access
- `amd64` or `arm64` architecture (the installer maps these architectures)
- A package environment with `apt-get` or `dnf` for automatic base-tool installation; Ubuntu/Debian is the recommended path
- Network access to the selected release source (GitHub or the Iran mirror)
- Disk space for the binary, SQLite data, backups and engine cache

### Managed Nodes

- Linux with administrative privileges for service and network changes
- SSH reachability from the Master, or the ability to complete initial Agent pairing
- Access to the selected download source, or a usable Master cache/mirror path
- For GRE/IP6GRE/IPIP/VXLAN/WireGuard: compatible kernel support, required modules and provider permission

Before deployment, verify each server's public address, SSH route, provider firewall, tunnel ports and recovery console. Take provider-level snapshots before firewall changes, core removal or restore operations. Never publish credentials, API keys or private keys in issues or screenshots.

## 4. Install the Master Panel

### Interactive installation

Run as root on the Master:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh)
```

Choose the download source (Iran mirror or direct GitHub), then Stable or Beta. Full installation choices include the static engines/prerequisites bundle.

### Non-interactive examples

```bash
# Stable from the Iran mirror
bash install.sh --mirror --stable

# Stable from GitHub
bash install.sh --direct --stable

# Stable plus static engine bundle
bash install.sh --mirror --full

# Beta from GitHub
bash install.sh --direct --beta

# Beta plus bundle
bash install.sh --direct --full-beta

# Bundle-only operation
bash install.sh --bundle

# Use a chosen panel port
bash install.sh --mirror --stable 24567
```

If no port is supplied, the installer chooses a random port from `20000` through `54999`. The final URL, port and data directory are printed when installation completes.

> **Destructive option:** `--wipe` removes the previous installation's services, files and database. Use it only for an intentional clean install after verifying a backup.

### Important paths

| Path | Purpose |
|---|---|
| `/opt/mcontrol/mcontrol` | Main panel binary |
| `/var/lib/mcontrol/` | SQLite database, encryption key and persistent data |
| `/var/lib/mcontrol/cache/` | Cached downloads and bundles |
| `/etc/systemd/system/mcontrol.service` | systemd unit |
| `/usr/local/bin/mcontrol` | CLI command, when installed by the installer |

### Service operations

```bash
systemctl status mcontrol --no-pager
systemctl restart mcontrol
systemctl stop mcontrol
systemctl start mcontrol
journalctl -u mcontrol -n 100 --no-pager
journalctl -u mcontrol -f
```

## 5. First-Time Setup

1. Open the URL printed by the installer.
2. Set the administrator username and password. The database layer enforces a minimum password length of eight characters; use a longer unique password.
3. Optionally configure a secret web path. This reduces URL probing but is not a substitute for authentication or firewall restrictions.
4. Confirm the panel port.
5. If you have a domain, enter it as the panel domain/address.
6. Choose HTTP/no certificate, automatic ACME SSL for a domain, or uploaded certificate and private key.
7. Save and sign in using the permanent URL shown by setup.

If 2FA is enabled, sign-in also requires a one-time code. Keep the authenticator and recovery process available. Do not delete the database or encryption key as a password-recovery shortcut.

## 6. Overview Dashboard

Overview displays telemetry for the Master host, including CPU, RAM, network and uptime/toolbox information. These values describe the Master itself, not an aggregate of every remote Node.

1. Open Overview after signing in.
2. Review CPU, RAM, network and uptime values.
3. If data is empty or stale, check the panel service and Master logs first.
4. Use local tools such as speed testing carefully; they can consume CPU and bandwidth.
5. Use Tab Settings to control which dashboard elements are visible.

Tab Settings can adjust layout and visibility. Resetting a tab layout is not the same as resetting the database or server configuration.

## 7. Server Management

### Add a server

1. Open `Servers` and select `Add Server`.
2. Enter a recognizable name, e.g. `IR-Tehran-01`.
3. Select the role: `Iran` or `Foreign`.
4. Enter an IP address or hostname.
5. Enter the SSH port (usually 22 unless changed on the Node).
6. Enter the SSH username.
7. Select Password or SSH Key authentication as offered by the form.
8. Select a saved profile if appropriate.
9. Run Test and wait for the result.
10. Save the Node after a successful test.

### SSH host-key verification

The first connection pins the host key fingerprint. If the server was reinstalled or its SSH host key changed, use Reset Host Key only after verifying the server identity through a trusted provider console. Never clear a host-key warning simply to bypass a possible MITM event.

### Direct and Outbound routes

A Node can use a Direct connection or the Master Outbound (Xray) path. Outbound must be installed, running and tested first. Selecting Outbound while its service is stopped will not create connectivity.

### Server checks

- `Probe`: check management reachability and refresh server information
- `Ping`: measure network delay from the panel's configured origin
- `Geo`: refresh geolocation/datacenter information where data is available
- `Speedtest`: run a speed test on the Node; this may consume substantial traffic
- `Probe All` / `Ping All`: run checks across the fleet
- `Iran Reachability Check`: run the panel's Iran-side reachability diagnostic

Use Server Groups and tags to organize larger fleets by provider, region, role or environment. Grouping is organizational and does not create network policy.

### Pair a Peer Agent

1. Add and test the Node over SSH first.
2. Select Pair.
3. Follow the Agent installation process to completion.
4. Verify Agent status and connectivity.
5. Rotate the Agent key only when prepared to update the paired Node.
6. When unpairing, understand that the Node returns to SSH management mode.

### Replace a server address

Use Edit/Replace when a server's IP changes. Enter the new address and explicitly choose whether to rebuild linked tunnels and replace linked DNS A/AAAA records. Back up first. Review every live progress step, then test tunnels and DNS independently. MControl cannot change an address assigned by the hosting provider.

Before deleting a Node, inspect linked tunnels, monitors, DNS, Outbound routing and services. Removing a Node is different from removing only its installed cores.

## 8. Remote Engines and Prerequisites

The remote setup/update workflow exposes these core families:

- Backhaul
- Xray Core
- Rathole
- Paqet
- Realm
- Kernel networking modules and forwarding, where supported

**Engines & Cores** are tunnel/outbound binaries. **Prerequisites** are helper tools such as `curl`, `unzip`, APT tooling, `jq`, `iperf3` and Speedtest; the exact set depends on the release and target OS.

### Install or update one engine

1. Open the target Node.
2. Open Setup or Update Binaries.
3. Review installed state and version.
4. Select the engine and run Install/Update.
5. Follow the live progress and output.
6. Refresh the status after completion.
7. Run a protocol test or create a disposable test tunnel.

### Understand removal options

| Action | Effect |
|---|---|
| Fresh Install | Replaces/installs selected engines and prerequisites; active tunnels may be restarted by the current workflow |
| Clean Uninstall | Removes tunnel services, definitions/resources, stray processes, related firewall rules and binaries; the Node may remain in the panel |
| Remove Cores Only (Keep Tunnels) | Removes selected cores while attempting to retain tunnel definitions; retained definitions cannot run without their engine |
| Uninstall Engine | Removes one selected engine |

Do not run Clean Uninstall on a production Node without a maintenance window and a recovery plan.

### Bundle and Master cache

The installer can download a static engines bundle and verify its SHA-256 digest. The Master cache reduces repeated downloads and can help distribute files to Nodes in restricted networks. If a download fails, check the selected source, available disk space and cache state. Do not manually replace executables with unverified binaries.

## 9. Create and Operate Tunnels

### Pre-flight checks

- Both Nodes are registered and manageable.
- Required engines or kernel capabilities are available on both sides.
- Provider and OS firewalls permit the required ports/protocols.
- Do not reuse reserved SSH or Peer Agent management ports.
- Kernel tunnel types require compatible kernel modules and provider support.

### Tunnel wizard

1. Open `Tunnels` and select `New Tunnel`.
2. Enter a unique, non-empty name.
3. Select the Iran and Foreign Nodes.
4. Choose an Engine. The UI exposes Backhaul, Backhaul MUX, GRE, IP6GRE, IPIP, WireGuard, Paqet, Rathole and Realm families; exact choices depend on the wizard and installed capabilities.
5. Select a Transport supported by the chosen Engine.
6. Select the IP mode/stack. Supported UI options include IPv4/IPv6 and mixed modes; follow the selected Engine's field hints.
7. Set the tunnel port and forwarded ports.
8. Enter a strong token/secret if the engine requires one.
9. Choose a Forwarder appropriate to the engine and use case.
10. Run Port Check before creating the tunnel.
11. Create the tunnel and read the operation output.
12. Check service state and Live Ping, then test an actual application through the tunnel.

### Engine versus Transport

An Engine is the program or facility creating the tunnel. A Transport is how that Engine carries traffic. Backhaul, for example, is an Engine; TCP, TLS, WS, QUIC, KCP and UDP are transport choices. Backhaul MUX is a separate mode with MUX transports such as `TLSMUX`, `TCPMUX`, `WSMUX`, `WSSMUX`, `XHTTPMUX`, `gRPCMUX`, `OBFSMUX`, `REALITYMUX`, `XHTTPSMUX`, `KCPMUX` and `QUICMUX`. Always use the options shown by the installed wizard because availability can change with core versions.

| Family | General purpose | Important dependency |
|---|---|---|
| Backhaul / Backhaul MUX | Backhaul-based tunnel with multiple transports | Compatible core versions and matching settings on both ends |
| GRE / IP6GRE | Kernel network tunnel | Kernel support and provider allowance for the encapsulation protocol |
| IPIP | IP encapsulation | Kernel support and compatible IP mode |
| WireGuard | Encrypted UDP tunnel | Correct keys, routes and UDP reachability |
| Rathole | TCP tunnel using separate client/server roles | Matching server/client configuration and secret |
| Paqet | UDP/packet-based transport in supported configurations | Network path and required privileges |
| Realm | Forwarding/relay | Correct listener, destination and port direction |

### Port conflict checks

Before create/edit/start, MControl can compare database allocations with live listeners. HTTP `409 Conflict` normally indicates a port collision. Inspect the Node manually:

```bash
ss -H -tulnp
```

Identify the owning process before changing or killing anything. TCP and UDP use separate port spaces, but management ports must remain reserved.

### Tunnel actions

- Start / Stop / Restart: control the tunnel service
- Edit: change settings; some changes require confirmation or rebuild
- Clone: create a new definition based on an existing tunnel; review ports and IDs
- Delete: remove the definition and related service/resources according to the engine workflow
- Rotate Port: change the tunnel port and then verify the peer and firewall configuration
- Reset Traffic: reset recorded traffic counters
- Metrics: view available tunnel metrics
- Protocol Test: run the isolated protocol test in the live editor
- Speedtest / Link Test / Ping: test path quality; account for CPU and bandwidth use

### IPv4, IPv6 and mixed stacks

The current wizard offers IPv4, IPv6 and supported mixed-stack modes. Conceptually:

- IPv4-to-IPv4: both endpoints use IPv4.
- IPv6-to-IPv6: both endpoints use IPv6.
- IPv6 over IPv4: the outer path uses IPv4 to carry IPv6 traffic.
- Other combinations: select only when the chosen engine explicitly exposes that combination.

A global IPv6 address on an interface does not prove Internet reachability. Check the default route, provider firewall, bind address and upstream policy separately.

## 10. Smart Tunnel and MSmart Benchmark

Smart Tunnel compares selected transport candidates and helps identify a suitable path. It is not a guarantee that the selected path will remain optimal under all network conditions.

1. Open Smart Tunnel from the Tunnels page.
2. Select the Iran and Foreign Nodes.
3. Enter the tunnel name and required ports.
4. Choose Auto or Manual test count. Manual mode lets you specify the number of tests per candidate.
5. Review candidates. The current UI includes options such as GRE4, GRE6, Backhaul TLSMUX/TCPMUX/WSMUX/WSSMUX/XHTTPSMUX, Backhaul TLS/TCP/WS, Rathole TCP and WireGuard; actual candidates depend on Node capability and the form.
6. Enable Auto-Switch/Watchdog only if automatic path changes are acceptable in your environment.
7. Start the job and follow progress, bidirectional ping, loss and candidate results.
8. Review the winner and explicitly deploy/confirm it.

Interpret RTT together with packet loss, jitter, stability and throughput. A short benchmark may miss periodic congestion. A failed candidate may indicate missing binaries, blocked ports, kernel restrictions or provider filtering rather than an inherent protocol weakness. Test automatic switching during a maintenance window. Telegram alerts require working bot settings and Master network access.

MSmart Single Protocol Test checks one engine/transport without permanently deploying a full candidate set. Compare its result with a real application test and confirm temporary resources are cleaned up.

## 11. Multi-Hop

Multi-Hop chains multiple Nodes in one path.

1. Register every Node and test its management connection independently.
2. Set the Hop order from source to destination.
3. Define listener and destination ports for each segment.
4. Verify that ports are unique where required and allowed by every firewall.
5. Create the chain and inspect each segment's logs.
6. Test from the first endpoint to the final destination.

If the chain fails, diagnose from the first segment and proceed hop by hop. A healthy first hop does not prove the entire chain or return path is healthy.

## 12. DNS and Failover

MControl supports independent Cloudflare and ArvanCloud connections.

### Cloudflare token

1. Create a dedicated API Token in Cloudflare.
2. Grant the minimum permissions required for the intended operations. The project guide identifies Zone Read and DNS Edit.
3. Restrict the token to the required zones where possible.
4. Enter it in Settings → Cloudflare.
5. Save/Connect, then run Sync.

A scoped API Token is safer than a Global API Key. Use the global key only when necessary and with a clear understanding of its broader access.

### ArvanCloud key

1. Create a Machine User in ArvanCloud.
2. Generate its API key.
3. Enter the `Apikey` value in the ArvanCloud settings.
4. Save/Connect and run Sync.

### Create or edit a record

1. Select the zone/domain.
2. Choose A, AAAA, CNAME or TXT as required.
3. Enter the record name; use `@` for the zone root if supported by the provider.
4. Enter the content or use Quick-Fill from a managed server where available.
5. Set TTL; `1` means Auto in the UI.
6. For Cloudflare, choose Proxied or DNS Only intentionally. Standard Cloudflare proxying does not support every protocol or port.
7. Save and refresh/sync.

Each provider has independent Auto-Sync settings, with intervals from one minute to 24 hours. Bulk actions include proxy changes and deleting selected records. Recheck the zone and selection count before bulk deletion.

### Smart DNS Auto-Failover

Create a rule with Primary and Backup servers after monitoring both endpoints independently. Choose TTL with resolver caching in mind. DNS changes are not instantaneous everywhere and do not migrate active application sessions. Test the rule with the provided failover test and verify real resolution from multiple resolvers.

## 13. Uptime Monitoring and Status Pages

Monitor records periodic heartbeats and incidents.

| Type | Example target | Purpose |
|---|---|---|
| HTTP | `https://example.com/health` | Check an HTTP response and optionally an expected status/content |
| TCP | `host.example.com:443` | Check TCP connection availability |
| Ping | `1.1.1.1` | Check ICMP response where permitted |
| DNS | `example.com` | Check name resolution |
| MControl Tunnel | `tunnel:<id>` | Check tunnel service/connectivity and optionally auto-heal |

### Add a monitor

1. Open Monitor and select Add Monitor.
2. Enter a name and type.
3. Enter the target exactly.
4. Set Expected only when needed.
5. Configure Interval, Timeout and Retries.
6. Choose Probe From: Master, Outbound or a selected server, as available.
7. Optionally link a server or tunnel.
8. For a tunnel monitor, choose Auto-Heal only if automatic restarts are desired.
9. Set a latency warning threshold if useful.
10. Save and run Check Now.

UP means the latest check succeeded; DOWN means it failed; PENDING means no valid result is available yet; WARN represents a warning condition such as latency threshold or another warning event. Short intervals and high retry counts increase monitoring load and detection delay respectively.

Tunnel Auto-Heal can restart a failed tunnel. Test it on a non-critical path first; repeated restarts can make an outage worse. Incident types include Down, Up, Heal, Failover, Quota, SSL and Replace. The current UI includes 22 visual heartbeat styles; these change chart appearance, not the underlying probe. Desktop notifications also depend on browser permission.

Use Import Tunnels to create monitors for MControl tunnels, then verify each target and linked tunnel. Public Status Page settings can expose a title and theme; review monitor names and metadata before publishing publicly.

## 14. Terminal, Snippets and SFTP

The Terminal tab provides interactive SSH sessions to saved Nodes or ad-hoc IPs.

### Saved Node

1. Open Terminal.
2. Select a Node under My Servers.
3. Connect and complete authentication if prompted.
4. Use terminal tabs for multiple sessions.

### Quick Connect

Enter Host/IP, SSH Port, Username and credentials. This can connect without permanently adding the host to the managed server list. Avoid saving credentials on shared computers.

### Split Terminal and Broadcast

Split view shows multiple sessions at once. Split Broadcast sends typed input to selected sessions. Verify every target before enabling it: a destructive command may run on several servers simultaneously.

### Snippets and profiles

Snippets are categorized command templates. Read each command before execution and replace example variables, IPs, paths and service names. A built-in snippet is not guaranteed to match every Linux distribution or software version. SSH profiles store reusable connection details; restrict panel access and avoid placing highly sensitive shared credentials in profiles.

### SFTP and file manager

1. Switch to File Manager/SFTP in the Terminal view.
2. Browse the remote path.
3. For upload, select the local file and verify the destination.
4. For download, select the remote file or directory and destination.
5. Directory downloads can be packaged as `.tar.gz` in the UI.
6. Confirm the full path before overwriting or deleting files.

### Server-to-server copy

Choose source and destination Nodes, confirm SSH access to both, and verify the destination path, ownership and free disk space. Do not transfer sensitive files over an untrusted network without suitable encryption.

## 15. Master Outbound (Xray)

Master Outbound runs an Xray core on the Master and can provide an egress route for selected managed Nodes. This is distinct from using Xray in a tunnel/core workflow.

1. Open Settings → Outbound.
2. Install or update the Xray core.
3. Choose the configuration mode; the current UI identifies Single Config and Load Balance.
4. Enter a config or fetch a subscription.
5. Save the configuration.
6. Start the service.
7. Run Test and inspect Logs.
8. On the Servers page, switch a Node from Direct to Outbound.
9. Compare direct and outbound ping results.

A Node will not gain outbound connectivity if Xray is stopped or the configuration is invalid. Switch the Node back to Direct to revert.

## 16. Telegram Notifications

Telegram settings support panel notifications, backup notifications and selected monitor/watchdog events. The source stores the relevant bot configuration encrypted.

1. Create a Telegram bot and obtain its token.
2. Add it to the target chat or group.
3. Obtain the Chat ID.
4. Enter a Topic ID if using a forum topic.
5. Save the token, Chat ID and Topic ID under Settings → Telegram.
6. Run Test and verify message delivery.

Uptime notification settings are separately configurable and include a bot token, chat/topic identifiers, SSL notifications and warning days, latency notifications, daily summaries and public status-page options. Configure and test this section independently from general panel notifications.

A successful Telegram message does not prove that a backup archive is valid. Verify and store the archive separately.

## 17. Scheduler and Fleet Operations

### Scheduler / Cron

Settings → Ops exposes scheduled operations. Review the action, target servers and schedule before saving. Repeated updates or maintenance commands can create load across many Nodes.

### Fleet Exec

1. Select the intended Nodes carefully.
2. Test the command on one non-production Node first.
3. Review output per Node; one success does not mean the whole fleet succeeded.
4. Avoid fleet-wide destructive commands, firewall changes or network restarts without a rollback plan.

Audit and Viewer API routes are present in the current source. Where surfaced in the installed UI, use audit records to review administrative activity and use Viewer access for read-only users rather than sharing an administrator account.

## 18. Firewall Guard and Network Safety

Guard Firewall scans and applies firewall policy on a Node. A wrong allowlist can lock out SSH or panel access.

1. Confirm you have a provider console or out-of-band recovery path.
2. Run Guard Scan and review current rules.
3. Identify SSH, panel and Agent management ports.
4. Add the required administrator IPs/CIDRs.
5. Choose the ICMP policy: Open to All, Iran IPs Only (`geoip:ir`) or Closed.
6. Keep Safe Mode enabled. The UI describes an approximately 90-second auto-rollback if connectivity is lost.
7. Apply the rules.
8. Immediately test a second SSH session.
9. Only after confirming access, use Keep & Lock Rules/Confirm.
10. If disconnected, allow rollback or recover through the provider console.

Use Lock Master only with a stable, known management IP. If your public IP changes, prepare a recovery route before locking access.

Port and service management can show listeners and services. Killing a process or stopping a service can interrupt production traffic. Identify the PID, owner and dependencies first.

## 19. Datacenter Integrations

The Datacenter tab exposes integrations for providers represented in the current UI, including Hetzner, DigitalOcean, Linode, OVHcloud and YottaSrc. Actual operations depend on provider API availability and permissions.

1. Open Datacenter.
2. Create an API key/token in the provider's official console with minimum required permissions.
3. Enter and save the provider credentials under API Keys.
4. Run Sync Cloud.
5. Review the discovered instances and status.
6. For Create/Action, carefully select region, plan, image, SSH key and other provider options.
7. Verify pricing and resource choices in the provider console before creating resources.
8. Import the new server into MControl and test SSH access.

**Billing warning:** create, rebuild, resize and delete operations can incur charges or destroy data. MControl does not replace the provider's billing console or final confirmation.

## 20. Backup and Restore

The panel supports ZIP/DB export and import. Selective backups can include Servers, Tunnels, Monitors, Settings and SSL.

### Create a backup

1. Open Backup & Restore.
2. Choose Full Backup or select individual sections.
3. If SSL is included, treat the certificate and private key as secrets.
4. Download the ZIP archive.
5. Store it securely and preferably off the Master host.
6. Record the date, MControl version and backup scope.

### Inspect and restore

1. Select the ZIP or DB file.
2. Run Inspect and review the available contents.
3. Back up the current installation before restoring.
4. Choose Full Restore only when replacing all selected data is intended.
5. For selective recovery, choose only the required sections.
6. Run Restore Selected and wait for completion.
7. Restart the panel if required.
8. Verify server count, tunnels, monitors, DNS settings and SSL, then test SSH and tunnel traffic.

Some stored secrets are encrypted using a local key. The current selective backup workflow includes compatibility/re-encryption handling, but preserve associated key material and test restores between substantially different releases in a staging environment first.

## 21. Panel, TLS and Appearance Settings

### General settings

General settings include panel name, port, domain, web path, server probe interval, update source and security options. A `Probe Interval` of `0` disables periodic probing and leaves checks manual.

### Password and 2FA

Use a long unique password. Enable 2FA only after confirming access to the authenticator. Change credentials through the panel's supported flow and review active access afterward.

### TLS

Setup offers HTTP/no TLS, automatic ACME SSL for a domain, or uploaded certificate/private key. For ACME, the domain must resolve to the Master and the required challenge must be reachable. Uploaded certificate and key must match and the certificate chain must be valid.

### SSH and port profiles

SSH profiles store reusable login details. Port profiles store reusable port sets. Use descriptive names and update profiles after changing a server's SSH port or credentials.

### UI mode and Theme Studio

The current source includes Advanced 2 and Simple web interfaces; legacy paths redirect to compatible UI modes. In Advanced 2, `Ctrl+K` opens the Command Palette for quickly locating actions and sections. Review the action and target Node before executing a command.

Theme Studio exposes appearance, Dark/Light/Auto, palettes and background effects. Navigation layouts include Island Dock, Floating Glass Bar, Floating Top and Floating Left. Tab Settings control tab order, visibility and per-page elements. These visual preferences do not change server networking.

## 22. Android and PWA

The project includes a Kotlin/Jetpack Compose Android app and a web PWA.

### Install the PWA

1. Open the panel in a compatible browser.
2. Use Install/Add to Home Screen.
3. Confirm installation.
4. If an old UI remains after an update, fully close and reopen the app; the service worker may still have cached assets.

### Android app

1. Download the APK from the official project release only.
2. Allow installation from the trusted source if Android requests it.
3. Enter the panel URL and credentials.
4. Use a valid HTTPS certificate where HTTPS is enabled.
5. The app uses the panel API for screens including Overview, Servers, Tunnels, Uptime/Settings and the Web Panel.

The Android source includes a Worker and Service for outage checking. Android battery optimization, background execution rules and notification permissions can affect timing. Configure battery restrictions according to your device policy if background alerts are required.

## 23. Updates and Maintenance

Use Update Center to check Stable or Beta from GitHub or the Iran mirror. Beta builds are intended for testing; Stable is the conservative choice for critical production environments.

Before updating:

1. Back up the database and settings.
2. Check service health and free disk space.
3. Read the changelog.
4. Verify the download source and SHA-256. Enable Allow Unverified only when you understand the integrity risk.
5. Run the update and follow progress.
6. Verify the service, login, an SSH probe and a tunnel test.

Cache Manager can list, upload or delete cached files. Do not delete files required by Node installation workflows. Use Sync Master Bundle when changing download sources or refreshing the bundle cache.

Routine maintenance should include restore tests, service-log review, disk checks under `/var/lib/mcontrol`, API-key rotation, Agent/core checks, incident review and firewall audits.

## 24. Troubleshooting Runbooks

### Panel is unreachable

```bash
systemctl status mcontrol --no-pager
journalctl -u mcontrol -n 150 --no-pager
ss -lntp
```

Check the port, web path, firewall, DNS and TLS. Test the direct IP and port before debugging a reverse proxy or domain.

### Login fails

Check username, password, 2FA, device clock and web path. Do not delete the database or encryption key. If necessary, use the supported CLI credential-reset flow in the installed release after backing up the data.

### SSH connection fails

```bash
ssh -vvv -p 22 user@SERVER_IP
```

Check port, username, password/key, provider firewall, routing and host-key fingerprint. Verify a changed host key through the provider console before resetting the pin.

### Peer Agent is offline

Check the Agent service, Agent port, Master-to-Node route, SSH access, pairing/update logs and key state. Retry probing after confirming connectivity. Rotate keys in a coordinated operation.

### Tunnel creation fails

Check that both sides have the required core, compatible versions, free ports, provider and OS firewall rules, matching secrets, matching IP modes/transports and required kernel modules.

### Tunnel service is running but no traffic passes

A running systemd process proves only that the process is active, not that data is flowing. Inspect:

1. `ss -tulnp` for listeners
2. `ip route` and `ip rule` for routes
3. `ip addr` for kernel tunnel interfaces
4. `sysctl net.ipv4.ip_forward` and IPv6 forwarding where needed
5. Firewall and NAT on both endpoints
6. A real TCP/UDP client test
7. Engine logs and RX/TX counters
8. `tcpdump` on the correct interface

For GRE/IP6GRE, confirm the provider allows the encapsulation protocol. For WireGuard/QUIC/KCP, verify UDP and the return path.

### Port conflict / HTTP 409

```bash
ss -H -tulnp
```

Identify the owning process before stopping it. Select another port and rerun Port Check.

### DNS changes do not appear

Verify token/key permissions, zone access, sync status, rate limits and record name. A records carry IPv4; AAAA records carry IPv6. Check resolution through multiple resolvers after changes.

### ACME/SSL issuance fails

Check domain resolution to the Master, challenge reachability, required ports, system time and certificate chain. If using a CDN proxy, review the challenge path against the provider's ACME requirements.

### Smart Tunnel results are poor

Check cores, kernel modules, bidirectional reachability, ports and candidate selection. Increase test count and review loss as well as RTT. Repeat tests outside peak congestion periods.

### SFTP or file copy fails

Check remote paths, read/write permissions, disk space, ownership and SSH connectivity to both servers. Use absolute paths when relative paths are ambiguous.

### Restore fails

Re-download the archive, run Inspect, check disk space and compare source/destination versions. Never perform a full production restore without a current snapshot.

## 25. Production Checklist

- [ ] Unique strong administrator password
- [ ] 2FA enabled and recovery method available
- [ ] Valid HTTPS certificate
- [ ] Panel access restricted to required IPs
- [ ] API tokens scoped to minimum permissions
- [ ] Restorable backups of Master and Nodes
- [ ] Restore tested in staging
- [ ] SSH host keys verified
- [ ] Agent/SSH management ports reserved
- [ ] Firewall Guard Safe Mode enabled
- [ ] Critical services monitored
- [ ] UP/DOWN notifications tested
- [ ] Updates performed in a maintenance window
- [ ] Beta disabled on critical production unless explicitly tested
- [ ] Logs and incidents reviewed regularly

## 26. Development and Build

### Backend

- Language: Go
- `go.mod` target: Go 1.22
- Database: SQLite via `modernc.org/sqlite`
- Cryptography/password hashing: `golang.org/x/crypto`
- Web assets are embedded into the binary with `go:embed`.

```bash
go mod download
go test ./...
go build -o mcontrol .
```

Run locally with a separate data directory:

```bash
./mcontrol -port 2053 -data ./data
```

### Agent

Agent source is in `cmd/mcontrol-agent`:

```bash
go build -o mcontrol-agent ./cmd/mcontrol-agent
```

### Android

The Android app uses Gradle and Kotlin. Its source is under `app/`; the APK workflow is `.github/workflows/android-apk.yml`.

### Repository map

| Path | Contents |
|---|---|
| `main.go` | HTTP startup, embedded web assets and runtime flags |
| `internal/api/` | API handlers and feature logic |
| `internal/db/` | SQLite models, backup and monitor storage |
| `internal/sshclient/` | SSH client and related helpers |
| `internal/updater/` | Download and update logic |
| `internal/saas/` | SaaS/tenant routing components |
| `cmd/mcontrol-agent/` | Peer Agent source |
| `web/` | Web UI, PWA and panel pages |
| `app/` | Android application |
| `.github/workflows/` | CI, release, bundle and APK workflows |
| `install.sh` | Interactive and non-interactive installer |

## 27. Advanced Fleet and Pro Tools

These tools support larger fleets and cross-node diagnostics. Their visibility or use may depend on the installed license tier and account permissions.

### Topology Map

Open Topology Map from the advanced toolbar, wait for server/tunnel data to load, compare the displayed links with the intended network, and refresh after changing Nodes or tunnels. The topology is a management visualization; it is not a packet-forwarding test or proof that every path is healthy.

### Reachability Matrix

The Matrix compares IPv4/IPv6 reachability between selected Nodes. Select the Nodes, run the test and read each pair independently. A failed cell may result from routing, firewall policy, missing public IPv6 or blocked ICMP. Confirm important paths with real TCP/UDP application tests.

### Clean Edge IP Scanner

The scanner can test edge IP candidates from supported sources. The UI offers Master, CDN Provider and Custom IP List as scan origins. Enter custom IPs separated by commas or new lines. Review the scan results; Use Top 3 in Tunnel Wizard can transfer leading candidates into the wizard. Results describe reachability at scan time and do not guarantee performance for every carrier, region or time of day.

### Script Vault

Open Settings → Automation & Ops → Script Vault. Save a clear name and command text for each reusable script. Review the command before execution and test it on a non-production Node. Document required versions, paths and variables. Script Vault is not a sandbox: commands execute with the permissions of the selected execution path and can change the system.

### Server Tags

Assign tags such as `Iran-Main`, `Backup` or `EU` to organize and filter Nodes. Tags are organizational metadata; they do not create firewall rules or access controls.

### Bandwidth Quota and VPS Expiry

The panel can store a traffic limit and VPS expiry date for a Node. Enter units carefully and confirm the intended timezone. Treat these as management/tracking information; do not assume they enforce bandwidth shaping or automatically renew a provider subscription unless that behavior is explicitly enabled in your deployment.

### Canary Agent Rollout

Canary Rollout updates one Peer Agent Node first, checks its health and then proceeds with the remaining Nodes if the canary succeeds. Choose a healthy test Node and a maintenance window. If the canary fails, investigate before continuing the rollout.

### SSL Sync and Panel Sync

These tools synchronize supported SSL or panel-related settings across selected destinations. Review target Nodes, current certificates and ports before running them. Afterwards, test HTTPS and panel access on each destination independently.

## 28. License, Quotas and Multi-Tenant Mode

### License and account tier

The License window displays account tier, token status, quota information and license validity. If the installation uses MLicense:

1. Open the License window.
2. Enter a token issued for this panel.
3. Select Activate & Connect.
4. Review Servers / Tunnels / Monitors quotas.
5. Use Sync to refresh the license state when needed.

Keep the token secret. Removing it can change access to licensed features. License administrators may restrict panel access or tunnel creation; review the displayed lock/quota message and contact the license administrator rather than bypassing it.

### Owner License Control Hub

Where exposed and authorized, Owner Hub provides license-owner administration. It is not available to every installation and must only be used by an authorized owner account.

### Multi-Tenant / SaaS mode

Settings includes `Enable Multi-Tenant (Tenants / SaaS Mode)`. Enabling it affects tenant routing and data/access boundaries; it is not a cosmetic switch. Before enabling it, define tenant data ownership and roles, separate owner/admin identities from tenant users, take a full backup, test tenant isolation in staging and verify web paths/reverse-proxy routing. Detailed tenant provisioning can depend on the license and Owner Hub configuration.

## 29. Specialized Tunnel and Network Tools

### Free Port Finder

Free Port Finder identifies a candidate port on a Node. Recheck immediately before binding because another process may claim the port between the scan and service startup.

### PMTU / Measure and Apply PMTU

PMTU estimates the effective Path MTU for a tunnel route. An unsuitable MTU can cause fragmentation, throughput loss or failures with larger packets.

1. Open the tunnel Tools menu and select Measure & Apply PMTU.
2. Run the probe and review the suggested value.
3. Compare it with interface MTUs and path constraints.
4. Apply during a low-traffic window on sensitive routes.
5. Test large transfers and real application requests afterwards.

`0 = Auto` in the wizard means the selected feature's automatic behavior. Do not apply one suggested value blindly to every tunnel.

### MikroTik RouterOS Script

For supported tunnels, the MikroTik tool generates RouterOS commands based on tunnel settings. Verify RouterOS version, interface type, local/remote addresses, MTU, routes and firewall rules. Export the router configuration first, review the generated script line by line, then apply and verify interface, route and traffic state. Never run generated commands blindly on a production router.

### Port and Service Manager

The Node view can display listening ports and services. Before killing a port owner or stopping a service, identify the PID, unit name and impact on SSH, Agent, networking and production applications.

## 30. Scope and Important Limitations

- Benchmark results do not guarantee performance across all times, networks or carriers.
- Kernel tunnel support depends on the hypervisor, kernel and provider policy.
- DNS failover can be delayed by resolver caching.
- Monitoring and auto-healing consume resources; choose reasonable intervals and retry counts.
- Datacenter operations may create real provider charges.
- Firewall Guard, Clean Uninstall, Restore and Fleet Exec are high-impact operations; use backups and a recovery path.
- This guide is based on the `v1.0.3.2` source archive. Provider, license, OS and engine-version dependent behavior must be verified in the target environment.
