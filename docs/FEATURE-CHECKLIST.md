# Feature Operation Checklist

This is a quick operational checklist. See the [complete guide](./DOCS.md) for prerequisites, explanations and troubleshooting.

| Feature | Essential steps | Final verification |
|---|---|---|
| Install Master | Choose mirror/GitHub, Stable/Beta, port and setup | `systemctl status mcontrol`; sign in |
| Add Node | Host/port/user/auth, Test, Save | Probe and Ping |
| Pair Agent | Verify SSH, Pair, wait for install, inspect status | Probe again; Agent Online |
| Install Core | Select Node, Setup, Engine, Install | Version shown; protocol test |
| Create Tunnel | Select Nodes, engine/transport, IP mode, ports/forwarder | Live Ping and real traffic test |
| Smart Tunnel | Select Nodes/candidates/test count, Start | Review loss/RTT; controlled deploy |
| DNS | API token/key, Connect, Sync, zone and record | Resolve through multiple resolvers |
| Monitor | Type/target, interval/timeout/retries, probe source | Check Now and UP/DOWN alert |
| Terminal | Select Node or Quick Connect | Safe command such as `hostname` |
| SFTP | SSH connection, remote path, upload/download | Verify file, ownership and size |
| Outbound | Install Xray, configure, Start, Test, select Node | Compare direct/outbound ping |
| Telegram | Bot token/chat/topic, Save, Test | Receive a real message |
| Firewall Guard | Scan, review allowlist, Safe Mode, Apply, test second session, Confirm | Management access remains available |
| Backup | Full/selective export and off-host storage | Inspect and staging restore |
| Update | Backup, changelog, source/channel, Update | Login, Probe and Tunnel Test |

## High-impact operations

Prepare a snapshot and recovery path before Clean Uninstall, full restore, firewall changes, fleet execution or provider instance creation/deletion.
