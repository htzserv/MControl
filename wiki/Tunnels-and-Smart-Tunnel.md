# Tunnels and Smart Tunnel

## Supported Tunnel Engines

| Engine | Best Use Cases | Key Capabilities |
| --- | --- | --- |
| **Backhaul** | Filtered / high-load Iran routes | `tcpmux`, `tlsmux`, `tls`, `tcp`, `wsmux`, `wssmux`, `xhttpmux`, `xhttpsmux`, `realitymux`, `grpcmux`, `kcpmux`, `quicmux`, `obfsmux`, `failover`, `udp`; per-preset buffer tuning |
| **Rathole** | Low-CPU encrypted reverse tunnels | Static `musl` build with `rustls` TLS, `Noise`, `WebSocket`, and half-close timeout fixes |
| **GOST v3** | TLS / WSS / gRPC / QUIC forwarding | Forwarded relay chains (`tls`, `wss`, `mtls`, `mwss`, `grpc`, `quic`) + IPv6 support |
| **Paqet** | Severe TCP DPI interference | Raw socket KCP encapsulation with `NOTRACK` & `RST` drop rules |
| **Kernel Tunnels** | Ultra-low-overhead L3 routing | `GRE`, `IP6GRE`, `IPIP`, `VXLAN`, `WireGuard` (`iptables` or `Realm` forwarding, optional `IPsec AEAD` & `/30` Virtual IP LB) |

---

## Smart Tunnel (<60s Auto-Optimizer)

Smart Tunnel automates protocol selection between any Iran ⇄ Foreign pair:

1. Measures bidirectional **IPv4 and IPv6** latency & reachability.
2. Launches isolated ephemeral tunnels and runs **real TCP/UDP payload benchmarks** (latency, jitter, packet loss, Mbps).
3. Cleans any conflicting previous Smart Tunnel on the same server pair/ports, deploys the winning configuration, and optionally enables **Auto-Switch Failover**.

---

## MSmart Benchmarker, Auto-Healer & `v1.1.0.0` Stability

- **MSmart Benchmarker:** Side-by-side live comparison with **Balanced**, **Max Speed**, and **Low Ping** scoring presets.
- **Auto-Healer:** Periodically checks active services and forwarded ports, restarts stalled nodes in server-first order (Iran first for reverse tunnels, Foreign first for forward tunnels), detects stale `CLOSE_WAIT` leaks, and can fall back via MSmart while keeping exact user ports.
- **`v1.1.0.0` Buffer & Teardown Hardening:** Right-sized `128 KB / 8 MB` TCP sysctl defaults, dynamic `GOMEMLIMIT`, unified teardown (`systemd` stop + kill, `pkill`, interface/tunnel/XFRM/tc/`ip rule`/iptables cleanup), and concurrency locks so Watchdog/Auto-Healer never revive a deleted or replaced tunnel.
- **Full Mobile Web App Editing:** Edit engine, transport, IP mode, servers, control/forward ports, token, IP overrides, Virtual IPs, and optional 60s Commit-Confirmed rollback from `web/simple.html` as well as desktop UI.
