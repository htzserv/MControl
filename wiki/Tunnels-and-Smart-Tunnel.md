# Tunnels and Smart Tunnel

## Supported Tunnel Engines

| Engine | Best Use Cases | Key Capabilities |
| --- | --- | --- |
| **Backhaul** | Filtered / high-load Iran routes | `tcpmux`, `tlsmux`, `tls`, `tcp`, `wsmux`, `wssmux`, `xhttpmux`, `xhttpsmux`, `realitymux`, `grpcmux`, `kcpmux`, `quicmux`, `obfsmux`, `failover`, `udp`; per-preset buffer tuning |
| **EZTunnel** | Multi-lane Parallax & adaptive FEC routes | Official releases (`Parallax+FEC`, `Parallax Stream`, `DTLS`, `FEC-RAW`, `SRTP`), `blake2s` keys, `--check` validation & `EZTUNNEL_CONTROL` UNIX socket telemetry |
| **WatTunnel v4.6.4** | Multi-carrier encrypted relays | 16 carriers (`tcp`, `tls`, `wss`, `udp-dns`, `udp-hop`, `icmp`, `h2`, `grpc`, `ptcp`, `spray`, `icmp+tcp` bonding) + native `/stats` telemetry |
| **Rathole** | Low-CPU encrypted reverse tunnels | Static `musl` build with `rustls` TLS, `Noise`, `WebSocket`, and half-close timeout fixes |
| **Paqet** | Severe TCP DPI interference | Raw socket KCP encapsulation with `NOTRACK` & `RST` drop rules |
| **Kernel Tunnels** | Ultra-low-overhead L3 routing | Unified `GRE` (`IPv4` / `6to4` / `IPv6`), `IPIP`, `VXLAN`, `WireGuard` (`iptables` forwarding, optional `IPsec AEAD` & `/30` Virtual IP LB) |

---

## Smart Tunnel (<60s Auto-Optimizer)

Smart Tunnel automates protocol selection between any Iran ⇄ Foreign pair:

1. Measures bidirectional **IPv4 and IPv6** latency & reachability.
2. Launches isolated ephemeral tunnels and runs **real TCP/UDP payload benchmarks** (latency, jitter, packet loss, Mbps).
3. Cleans any conflicting previous Smart Tunnel on the same server pair/ports, deploys the winning configuration, and optionally enables **Auto-Switch Failover**.

---

## MSmart Benchmarker, Alert-Only Watchdog & `v1.1.1` Stability

- **MSmart Benchmarker:** Side-by-side live comparison with **Balanced**, **Max Speed**, and **Low Ping** scoring presets.
- **Auto-Healer:** Periodically checks active services and forwarded ports, restarts stalled nodes in server-first order (Iran first for reverse tunnels, Foreign first for forward tunnels), detects stale `CLOSE_WAIT` leaks, and can fall back via MSmart while keeping exact user ports.
- **`v1.1.1` Buffer, Runtime & Alert Hardening:** Right-sized `128 KB / 8 MB` TCP sysctl defaults, dynamic `GOMEMLIMIT`, unified teardown (`systemd` stop + kill, `pkill`, interface/tunnel/XFRM/tc/`ip rule`/iptables cleanup), and concurrency locks so Watchdog/Auto-Healer never revive a deleted or replaced tunnel.
- **Circular Live Deploy Progress & SVG Mobile Web App:** Desktop New Tunnel modal features a `0%-100%` circular progress ring with step logs & 3-tile summary; Mobile Web App (`web/simple.html`) offers 100% SVG compact expandable rows, Engine dropdown, EZTunnel/advanced options, and 60s Commit-Confirmed rollback.
