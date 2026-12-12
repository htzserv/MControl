# 8. Troubleshooting

Start with the logs. The panel and the service log are the fastest way to find the cause.

```bash
systemctl status mcontrol
journalctl -u mcontrol -n 200 --no-pager
```

## Panel does not open

- Check the service: `systemctl is-active mcontrol` should print `active`.
- Check the port and web path. Requests to the root path return `404` when a web path is set. Use the full path you configured.
- Run `mcontrol` and choose option 5 to view the current port and web path.
- If HTTPS is enabled but the certificate is wrong, use option 9 to remove it and return to HTTP, then fix the certificate.

## Host key changed

A node's SSH host key no longer matches the stored fingerprint. Typical causes:

- The node was reinstalled.
- The IP address was reassigned to another machine.
- Someone is intercepting the connection.

Check which one applies before you accept the new key. If the node was reinstalled, use the 2-step recovery prompt on the server card. Do not accept the new key for a server you did not expect to change.

## Node unreachable or Peer Agent offline

1. Test SSH from the Master (or through the outbound proxy if enabled).
2. If SSH works but the agent is offline, open the node's ⓘ popover and run **Update** to reinstall the agent.
3. If SSH does not work from an Iran Master, enable **Use Master Outbound** on the node and confirm the outbound service is active.

## Outbound is not active

Check the outbound service and its config:

```bash
systemctl status mcontrol-outbound
```

Confirm that a node is selected as the active outbound node in the Master Outbound settings. The outbound proxy listens on `127.0.0.1:10808`.

## Engine missing (Rathole or libssl)

Rathole needs OpenSSL 3. On Ubuntu 22.04 or Debian 12 it is installed by default. On Ubuntu 24.04 the package is `libssl3t64`.

```bash
ldconfig -p | grep libssl.so.3
```

If nothing is printed, run **Update** or **Fresh Install** from the node's ⓘ popover. MControl installs the correct package in a separate step.

## Tunnel shows CONNECTED but traffic does not pass

`CONNECTED` only means the tunnel link is up. Check each part in order:

1. The destination service is running and listening on the foreign node's forward port.
2. The forward port matches the port configured in the tunnel.
3. For GRE, IP6GRE, or WireGuard tunnels, run the PMTU measurement and apply the result. Wrong MTU causes stalls on large packets.
4. A firewall rule is not blocking the port. Use the Firewall Guard in Safe Mode to test rules, so a mistake can be rolled back.

## Tunnel is DISCONNECTED

The panel marks a tunnel disconnected only after two consecutive failed checks. Check the Peer Agent on both nodes first, then the engine process on the node that failed. Auto-heal can restart the tunnel when a monitor is linked to it.

## Certificate issuance fails

| Message | Likely cause | Fix |
| --- | --- | --- |
| `DNS-01 challenge failed` | Provider API error or the zone is not connected | Check the API token permissions and the zone in **Domains** |
| `HTTP-01 challenge failed` | Port 80 busy, or the A record does not point to the Master | Stop the service using port 80, or switch to DNS-01 |
| `Direct access to Let's Encrypt unavailable/blocked` | Network blocks Let's Encrypt from the Master | Enable **Force Master Outbound proxy** and check the outbound service |
| `a certificate issuance job is already running` | Another job is still in progress | Wait for it to finish, then try again |
| `cloudflare zone not found` | The domain is not in the Cloudflare account used by MControl | Add the zone to the account or check the API credentials |

To see the full log, open the **Get SSL** window again; the job log shows each step.

## DNS record update fails

- Check the API token or key in **Settings**.
- Make sure the record type is supported (`A`, `AAAA`, `CNAME`, or `TXT`).
- If the provider API is blocked from an Iran Master, enable Master Outbound for DNS calls.

## Monitor shows down but the service works

- Confirm the target address and port. A monitor on an internal address may fail from the Master.
- For HTTP monitors, check that the expected status code and keyword are correct.
- For DNS monitors, check that the name resolves from the Master, not only from your computer.
- Pause the monitor during planned work to stop alerts.

## Telegram alerts are missing

- Check the bot token and chat ID in the Telegram settings.
- Send a test message from the settings page.
- Make sure the monitor's alert channel is the one you configured.

## Interface looks outdated after an update

Your browser may cache the old interface. Do a hard refresh (Ctrl+F5 or Cmd+Shift+R). If it still looks old, clear the site data for the panel.

## Where to look next

- Install and command reference: [Installation and first login](02-installation.md)
- Server and node issues: [Adding servers](03-adding-servers.md)
- Tunnel details: [Building tunnels](04-building-tunnels.md)
- Certificate details: [SSL certificates](07-ssl-certificates.md)
