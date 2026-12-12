# 4. Building Tunnels

## Engines

| Engine | Transports or modes | Best for |
| --- | --- | --- |
| **Backhaul / Backhaul MUX** | `tcp`, `tls`, `ws`, `wss`, `xhttp`, `kcp`, `quic`, `reality`, `obfs`, `grpc`, `udp`, `failover`, plus `mux` variants | Many ports, high concurrency, and filtered networks |
| **Rathole** (official glibc build) | TCP or UDP reverse tunnel with Noise or TLS | Low overhead and stable throughput |
| **Paqet** | Raw-packet tunnel | Networks that block normal TCP and UDP handshakes |
| **Kernel** (GRE, IP6GRE, VXLAN, WireGuard) | Kernel interfaces named `mctun*` with iptables load balancing | Lowest CPU use, direct routing, and MikroTik interop |

If you are not sure which to pick, run **MSmart** (see [Protocol benchmark](#protocol-benchmark) below) and let it compare the options between your two nodes.

## Create a tunnel

1. Open **Tunnels** and click **+ New Tunnel**.
2. Pick the **Entry server** (Iran role) and the **Exit server** (Foreign role).
3. Pick the engine and transport.
4. Set the **IP version** mode:
   - `v4` or `v6`: single-stack.
   - `v64`: Iran listens on IPv6 and forwards to a foreign IPv4 service.
   - `v46`: Iran listens on IPv4 and forwards to a foreign IPv6 service.
5. Add the ports to forward.
6. The panel checks the ports you enter. It warns if a port is already in use or reserved (SSH, panel, or Peer Agent).
7. Save the tunnel.

The tunnel is ready when its status shows `CONNECTED` and live round-trip time is shown.

`CONNECTED` only means the tunnel is up. Confirm real traffic by testing the destination service on the forwarded port.

## Protocol test (two phases)

The **Test** button in the Live Tunnel Editor runs a temporary tunnel on random high ports. It does not interrupt live traffic.

- **Phase 1, Ping:** About 2 to 4 seconds. Shows round-trip time in ms. If this fails, the test stops.
- **Phase 2, Speed:** Runs only after a successful ping. Pushes real data through the tunnel and shows throughput in Mbps.

## Edit a tunnel

Open the **Live Tunnel Editor** to change ports, engine settings, or IP version. To move a tunnel to other servers without losing ports or tokens, enable **Change Tunnel Servers / IP Version**.

- **Entry** lists Iran servers only. **Exit** lists foreign servers only.
- Each side has its own IPv4 or IPv6 selector.
- If you enable **Commit-Confirmed (60s)** and do not confirm within 60 seconds, the panel restores the previous tunnel and removes the new server assignment.

## MTU and kernel tunnels

For GRE, IP6GRE, or WireGuard tunnels, run the PMTU measurement for the tunnel after creation and apply the result. Wrong MTU causes stalls on large packets even when the tunnel shows `CONNECTED`.

## Health checks and anti-flap

The panel checks each tunnel every 25 seconds. A tunnel is marked `DISCONNECTED` only after two consecutive failed checks. This prevents flapping on short network drops. Smart Failover can switch to a standby node if the failure continues.

Port guards prevent a tunnel from using SSH, panel, or Peer Agent ports.

## Protocol benchmark

**MSmart** tests the available protocols between a pair of nodes and reports which one gives the best result for your network. Use it when you are choosing an engine for the first time or when a tunnel is slow.

## Ten-step first tunnel

1. Install the Master and log in.
2. Harden the panel (strong password, web path, HTTPS, 2FA).
3. Add the Iran node.
4. Add the foreign node. Use **Use Master Outbound** if direct SSH from an Iran Master is unreliable.
5. Pair Peer Agent on both nodes.
6. Install engines from the ⓘ popover. Expect 5/5 engines and 6/6 prerequisites.
7. Pick a protocol, or run MSmart.
8. Run the port check in the tunnel form, then create the tunnel. Expect `CONNECTED` with a live RTT.
9. Verify real traffic. Run PMTU measurement on GRE, IP6GRE, or WireGuard.
10. Add a tunnel monitor (see [Monitoring](05-monitoring.md)), set up Telegram alerts, schedule backups, and keep a copy of the backup off the Master.

Next: [Monitoring](05-monitoring.md).
