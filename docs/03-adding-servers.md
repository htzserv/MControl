# 3. Adding Servers

Every tunnel runs between two nodes: one with the **Iran** role and one with the **Foreign** role. Add both before you build a tunnel.

## Add a node

1. Open **Servers** and click **+ Add server**.
2. Fill in the connection details:
   - **Address:** IP or hostname.
   - **SSH port:** usually `22`.
   - **Username:** usually `root`.
   - **Authentication:** password, an unencrypted PEM or OpenSSH private key, or a saved SSH profile.
3. Choose the **role**: `Iran` or `Foreign`.
4. Click **Test** to confirm SSH access.
5. Click **Save**.

MControl detects the country, country code, and datacenter automatically and sorts the node into the matching group. This is used for role-safe tunnel pairing and for the country filter.

## Reach a node through the Master

If the Master is in Iran and cannot reach a foreign VPS directly, enable **Use Master Outbound** on that server. SSH, SFTP, and Peer Agent traffic then goes through the Master's local outbound proxy (`127.0.0.1:10808`). The outbound service must be active first. See the Outbound settings in the panel.

## Peer Agent

After a node is saved, pair its **Peer Agent**. The agent is a small service (`mcontrol-agent`) that the Master installs on the node. Once paired, you get:

- Telemetry (CPU, RAM, network) at sub-second intervals.
- Command execution and tunnel management without an SSH session for each action.
- Traffic encrypted with a per-session stream cipher and pinned TLS certificates.

If the agent becomes unreachable, the Master falls back to SSH automatically.

## Host-key pinning

The first successful SSH connection stores the node's SSH host key fingerprint. If the key changes later, MControl stops and shows `HOST KEY CHANGED`. This usually means the node was reinstalled or the IP was reassigned. Do not accept the new key until you have confirmed the change. See [Troubleshooting](08-troubleshooting.md#host-key-changed).

## Check a node

Hover or click the **ⓘ** icon on a server card. The popover shows:

- **Engines & Cores (5/5):** Backhaul, Xray Core, Rathole, Paqet, Realm.
- **Prerequisites (6/6):** `curl`, `unzip`, the package manager, `jq`, `iperf3`, `socat`, and `libssl3`.

Use **Update** or **Fresh Install** from the same popover to install missing engines. A fresh install also refreshes binaries that are corrupt. Active tunnels are restarted gracefully.

## Replace a server

When a server IP is filtered or you are moving to a new VPS:

1. Open **Edit Server** and enter the new address.
2. Start **Live Replace**.
3. The panel runs four steps in order: verify SSH, pair Peer Agent, install engines, and optionally update matching DNS records.

If SSH fails in step 1, the remaining steps are skipped. Fix the connection and run the replacement again. Enable the option to update linked domains in step 4 to change every matching `A` and `AAAA` record to the new address in both Cloudflare and ArvanCloud.

## Remove a node

Use **Uninstall All** from the server card to remove the Peer Agent, all tunnel units on the node, and the related firewall rules, then delete the record from the panel. **Remove Cores Only** removes only the engine binaries and keeps everything else.

Next: [Building tunnels](04-building-tunnels.md).
