# 5. Monitoring

MControl monitors servers, tunnels, and domains without requiring Prometheus or Grafana.

## Dashboard

The **Overview** tab shows the fleet at a glance: total servers, Iran nodes, foreign nodes, and online count. The **MLocal** card shows the Master's CPU, RAM, load, network, and disk in real time.

Under the MLocal card are quick controls:

| Control | What it does |
| --- | --- |
| **Speedtest** | Runs a bandwidth and latency test from the Master |
| **Tweak** | Applies safe kernel settings (BBR, FQ qdisc, conntrack, file-descriptor limits) |
| **Clean RAM** | Clears the page cache, dentries, and inodes without stopping services |
| **MSmart** | Opens the protocol benchmark |
| **Restart Panel** | Restarts the `mcontrol` service |

Metrics are saved to the local database every 5 minutes. Use the **24h** or **7d** view to see history for the Master and for each node.

## Uptime monitors

Open the **Monitors** tab and click **+ Add Monitor**. Choose a check type:

| Type | What it checks |
| --- | --- |
| **HTTP / HTTPS** | Status code and optional keyword in the response |
| **TCP port** | A port accepts connections |
| **ICMP ping** | The host answers ping |
| **DNS resolution** | A name resolves, optionally to an expected address |

The target can be typed manually or picked from your servers and synced domains with the quick pickers.

Each monitor keeps latency history, uptime percentage, and an incident timeline.

## Pause a monitor

Use the pause toggle during planned maintenance. Checks and alerts stop for that monitor, and its history is kept.

## Auto-heal

Auto-heal restarts a linked systemd service or tunnel when consecutive checks fail. Set the failure threshold on the monitor. Avoid auto-heal on services that need manual repair, because repeated restarts can hide the real fault.

## Alerts

Connect a Telegram bot in the Telegram section of **Settings**. You can send downtime and recovery alerts to a separate chat or topic, so monitoring alerts stay apart from backup messages.

## Public status page

Enable the public status page to share a read-only view of selected monitors. The page does not expose the panel or its controls.

## Tunnel monitors

Add a tunnel monitor to get alerts when a tunnel goes `DISCONNECTED`. Combine it with auto-heal for tunnels that tend to stall after a network change.

Next: [Domains and DNS](06-domains-and-dns.md).
