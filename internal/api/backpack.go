package api

import (
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/htzserv/MControl/internal/db"
)

// BackPack (https://github.com/AminMGMT/BackPack) headless tunnel engine integration.
//
// MControl runs ONLY BackPack's tunnel data-plane (`backpack -c <toml>` with `sniffer = false`,
// `web_port = 0`, `pprof = false`) — never its standalone web panel, CLI menu, monitor, proxy,
// or Telegram bot.
//
// Supports BOTH categories cleanly:
//   - BackPack Direct  ([l3] PCK/SNI/xDi/GRE, [awg] AmneziaWG, [kernel] FOU-GRE/GUE-IPIP/xGRE/IPIP)
//   - BackPack Reverse ([server]/[client] Stealth, TCPMUX+Stealth+/Scrap/Chameleon/Tide/Ledger/Sudoku/Stripe,
//                       PCK, KCP+FEC, WSS/WSSMUX, WS/WSMUX, TCP/TCPMUX, QUIC, UDP, xDiRvs)

type backpackTransportSpec struct {
	Mode         string // "reverse" | "l3" | "awg" | "kernel"
	Transport    string // reverse transport: tcp, tcpmux, stealth, pck, udp, kcp, quic, ws, wsmux, wss, wssmux, xdi
	Encryption   string // optional reverse encryption: stealth, stealth+, scrap, sudoku, ledger, tide, chameleon
	Splash       bool   // optional record size padding (requires wss/wssmux or encryption)
	Speed        string // "" or "stripe" (tcp/tcpmux only)
	Carrier      string // l3 carrier: pck, sni, xdi, gre
	KernelMethod string // kernel method: fou-gre, gue-ipip, xgre, ipip, sit
	Direct       bool   // true for Direct category (l3, awg, kernel)
	UDPBased     bool   // true when outer carrier uses UDP
	UDPOnly      bool   // true for raw UDP-only reverse transport
	HasIface     bool   // true when tunnel creates a TUN/kernel netdev
	NeedsPort    bool   // true when tunnel binds/dials a TCP/UDP tunnel port
}

func normalizeBackPackTransport(raw string) backpackTransportSpec {
	base, _ := splitTransportIPMode(raw)
	s := strings.ToLower(strings.TrimSpace(base))
	switch s {
	// ── Direct transports ([l3], [awg], [kernel]) ────────────────────────────
	case "l3-pck", "direct-pck", "pck-dir", "pck-direct":
		return backpackTransportSpec{Mode: "l3", Carrier: "pck", Direct: true, NeedsPort: true}
	case "l3-sni", "direct-sni", "sni", "sni-dir":
		return backpackTransportSpec{Mode: "l3", Carrier: "sni", Direct: true, HasIface: true, NeedsPort: true}
	case "l3-xdi", "direct-xdi", "xdi-dir", "icmp-dir":
		return backpackTransportSpec{Mode: "l3", Carrier: "xdi", Direct: true, HasIface: true, NeedsPort: false}
	case "l3-gre", "direct-gre", "gre", "ip6gre":
		return backpackTransportSpec{Mode: "l3", Carrier: "gre", Direct: true, HasIface: true, NeedsPort: false}
	case "awg", "amneziawg", "bp-awg":
		return backpackTransportSpec{Mode: "awg", Direct: true, UDPBased: true, HasIface: true, NeedsPort: true}
	case "kernel-fou-gre", "fou-gre", "fou_gre":
		return backpackTransportSpec{Mode: "kernel", KernelMethod: "fou-gre", Direct: true, UDPBased: true, HasIface: true, NeedsPort: true}
	case "kernel-gue-ipip", "gue-ipip", "gue_ipip":
		return backpackTransportSpec{Mode: "kernel", KernelMethod: "gue-ipip", Direct: true, UDPBased: true, HasIface: true, NeedsPort: true}
	case "kernel-xgre", "xgre":
		return backpackTransportSpec{Mode: "kernel", KernelMethod: "xgre", Direct: true, HasIface: true, NeedsPort: false}
	case "kernel-ipip", "ipip":
		return backpackTransportSpec{Mode: "kernel", KernelMethod: "ipip", Direct: true, HasIface: true, NeedsPort: false}

	// ── Reverse transports ([server] / [client]) ─────────────────────────────
	case "", "raw", "stealth", "tcp-stealth", "stealth-rev":
		return backpackTransportSpec{Mode: "reverse", Transport: "stealth", NeedsPort: true}
	case "tcpmux-stealth+", "stealth+", "stealthplus":
		return backpackTransportSpec{Mode: "reverse", Transport: "tcpmux", Encryption: "stealth+", Splash: true, NeedsPort: true}
	case "tcpmux-scrap", "scrap":
		return backpackTransportSpec{Mode: "reverse", Transport: "tcpmux", Encryption: "scrap", NeedsPort: true}
	case "tcpmux-chameleon", "chameleon":
		return backpackTransportSpec{Mode: "reverse", Transport: "tcpmux", Encryption: "chameleon", NeedsPort: true}
	case "tcpmux-tide", "tide":
		return backpackTransportSpec{Mode: "reverse", Transport: "tcpmux", Encryption: "tide", NeedsPort: true}
	case "tcpmux-ledger", "ledger":
		return backpackTransportSpec{Mode: "reverse", Transport: "tcpmux", Encryption: "ledger", NeedsPort: true}
	case "tcpmux-sudoku", "sudoku":
		return backpackTransportSpec{Mode: "reverse", Transport: "tcpmux", Encryption: "sudoku", NeedsPort: true}
	case "tcpmux-stripe", "stripe":
		return backpackTransportSpec{Mode: "reverse", Transport: "tcpmux", Encryption: "stealth", Speed: "stripe", NeedsPort: true}
	case "pck", "tcp-pck", "pck-rev":
		return backpackTransportSpec{Mode: "reverse", Transport: "pck", NeedsPort: true}
	case "kcp", "kcp-fec", "udp-kcp":
		return backpackTransportSpec{Mode: "reverse", Transport: "kcp", UDPBased: true, NeedsPort: true}
	case "quic", "udp-quic":
		return backpackTransportSpec{Mode: "reverse", Transport: "quic", UDPBased: true, NeedsPort: true}
	case "udp":
		return backpackTransportSpec{Mode: "reverse", Transport: "udp", UDPBased: true, UDPOnly: true, NeedsPort: true}
	case "wssmux":
		return backpackTransportSpec{Mode: "reverse", Transport: "wssmux", Encryption: "stealth", Splash: true, NeedsPort: true}
	case "wss":
		return backpackTransportSpec{Mode: "reverse", Transport: "wss", Encryption: "stealth", Splash: true, NeedsPort: true}
	case "wsmux":
		return backpackTransportSpec{Mode: "reverse", Transport: "wsmux", NeedsPort: true}
	case "ws":
		return backpackTransportSpec{Mode: "reverse", Transport: "ws", NeedsPort: true}
	case "tcpmux":
		return backpackTransportSpec{Mode: "reverse", Transport: "tcpmux", NeedsPort: true}
	case "tcp":
		return backpackTransportSpec{Mode: "reverse", Transport: "tcp", NeedsPort: true}
	case "xdi", "xdirvs", "icmp", "icmp-rev":
		return backpackTransportSpec{Mode: "reverse", Transport: "xdi", NeedsPort: false}
	default:
		return backpackTransportSpec{Mode: "reverse", Transport: "stealth", NeedsPort: true}
	}
}

func backpackIsDirect(t *db.Tunnel) bool {
	if t == nil {
		return false
	}
	return normalizeBackPackTransport(t.Transport).Direct
}

// backpackBaseNeedsForeignFirst reports whether Foreign must be started before Iran
// (true when Iran dials Foreign on a listening socket: l3-pck, l3-sni, l3-xdi, awg).
func backpackBaseNeedsForeignFirst(tr string) bool {
	spec := normalizeBackPackTransport(tr)
	if !spec.Direct {
		return false
	}
	if spec.Mode == "kernel" || (spec.Mode == "l3" && spec.Carrier == "gre") {
		return false // symmetric peer-to-peer kernel links
	}
	return true
}

func backpackHasIranControlPort(tr string) bool {
	spec := normalizeBackPackTransport(tr)
	if !spec.NeedsPort {
		return false
	}
	return !spec.Direct || spec.Mode == "kernel"
}

func backpackIsUDPBased(tr string) bool {
	return normalizeBackPackTransport(tr).UDPBased
}

func backpackIsUDPOnly(tr string) bool {
	return normalizeBackPackTransport(tr).UDPOnly
}

func backpackIfaceName(id int64, tr string) string {
	spec := normalizeBackPackTransport(tr)
	switch spec.Mode {
	case "awg":
		return fmt.Sprintf("bpawg%d", id)
	case "l3":
		if spec.Carrier != "pck" {
			return fmt.Sprintf("bp%d", id)
		}
	case "kernel":
		return fmt.Sprintf("bpk%d", id)
	}
	return ""
}

func backpackTunnelIPs(id int64, mode string) (iranIP, foreignIP string) {
	base2 := 72
	if mode == "awg" {
		base2 = 73
	}
	slot := int(id % 15000)
	oct3 := 1 + (slot/60)%250
	oct4 := (slot % 60) * 4
	return fmt.Sprintf("10.%d.%d.%d", base2, oct3, oct4+1), fmt.Sprintf("10.%d.%d.%d", base2, oct3, oct4+2)
}

func deriveBackPackToken(raw string, tunnelID int64) string {
	sum := sha256.Sum256([]byte("mc-backpack-tok-v1:" + strings.TrimSpace(raw) + ":" + strconv.FormatInt(tunnelID, 10)))
	return hex.EncodeToString(sum[:24]) // 48 hex chars (>= 24 required by [kernel] & never default "backpack")
}

func deriveBackPackGREKey(raw string, tunnelID int64) uint32 {
	sum := sha256.Sum256([]byte("mc-backpack-gre-v1:" + strings.TrimSpace(raw) + ":" + strconv.FormatInt(tunnelID, 10)))
	k := binary.BigEndian.Uint32(sum[:4])
	if k == 0 {
		k = uint32(tunnelID) + 1001
	}
	return k
}

type backpackAWGKeys struct {
	IranPriv, IranPub       string
	ForeignPriv, ForeignPub string
	PSK, HeaderKey          string
	H1, H2, H3, H4          string
	S1, S2, S3, S4          int
	JunkCount, JunkMin      int
	JunkMax, ContentPad     int
}

func deriveBackPackAWGKeys(token string, tunnelID int64) backpackAWGKeys {
	mkX25519 := func(label string) (string, string) {
		seed := sha256.Sum256([]byte("mc-bp-awg:" + label + ":" + token + ":" + strconv.FormatInt(tunnelID, 10)))
		seed[0] &= 248
		seed[31] &= 127
		seed[31] |= 64
		priv, err := ecdh.X25519().NewPrivateKey(seed[:])
		if err != nil {
			return "", ""
		}
		return base64.StdEncoding.EncodeToString(priv.Bytes()), base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
	}
	irPriv, irPub := mkX25519("iran")
	frPriv, frPub := mkX25519("foreign")
	pskSum := sha256.Sum256([]byte("mc-bp-awg:psk:" + token + ":" + strconv.FormatInt(tunnelID, 10)))
	hdrSum := sha256.Sum256([]byte("mc-bp-awg:hdr:" + token + ":" + strconv.FormatInt(tunnelID, 10)))
	hSeed := sha256.Sum256([]byte("mc-bp-awg:ranges:" + token + ":" + strconv.FormatInt(tunnelID, 10)))
	mkRange := func(bucketBase uint32, off int) string {
		lo := bucketBase + (binary.BigEndian.Uint32(hSeed[off:off+4]) % 10000000)
		span := uint32(10000) + (binary.BigEndian.Uint32(hSeed[off+16:off+20]) % 50000)
		return fmt.Sprintf("%d-%d", lo, lo+span)
	}
	return backpackAWGKeys{
		IranPriv:    irPriv,
		IranPub:     irPub,
		ForeignPriv: frPriv,
		ForeignPub:  frPub,
		PSK:         base64.StdEncoding.EncodeToString(pskSum[:]),
		HeaderKey:   base64.StdEncoding.EncodeToString(hdrSum[:]),
		H1:          mkRange(10000000, 0),
		H2:          mkRange(60000000, 4),
		H3:          mkRange(110000000, 8),
		H4:          mkRange(160000000, 12),
		S1:          16,
		S2:          20,
		S3:          24,
		S4:          28,
		JunkCount:   4,
		JunkMin:     40,
		JunkMax:     180,
		ContentPad:  16,
	}
}

func backpackConfigPath(cfgDir, unit string) string {
	return fmt.Sprintf("%s/%s.bp.toml", cfgDir, unit)
}

func backpackMetricsPath(cfgDir, unit string) string {
	return fmt.Sprintf("%s/%s.bp.metrics.json", cfgDir, unit)
}

func backpackControlSock(unit string) string {
	return fmt.Sprintf("/run/backpack/%s.bp.sock", unit)
}

func buildBackPackDeployScripts(t *db.Tunnel, iran, foreign *db.Server, ports []int, unit, cfgDir, baseTrans, ipMode, iranV4, forV4, iranAddr, forAddr, bindWild, dualStackPrep string, iranHasV6, forHasV6 bool) (string, string) {
	var ex backhaulExtraOpts
	if strings.TrimSpace(t.ExtraJSON) != "" {
		_ = json.Unmarshal([]byte(t.ExtraJSON), &ex)
	}
	spec := normalizeBackPackTransport(baseTrans)
	tok := deriveBackPackToken(t.Token, t.ID)
	tag := fmt.Sprintf("mc_tun_%d", t.ID)
	tomlPath := backpackConfigPath(cfgDir, unit)
	tp := t.TunnelPort
	if tp <= 0 || tp > 65535 {
		tp = 3080
	}
	bpPreset := "turbo"
	switch strings.ToLower(strings.TrimSpace(ex.Preset)) {
	case "eco", "balanced":
		bpPreset = "balance"
	case "gaming", "low_latency", "many_users", "streaming", "max_capacity", "max_speed":
		bpPreset = "aggressive"
	}

	var portStrings []string
	for _, p := range ports {
		if p <= 0 || p > 65535 {
			continue
		}
		if spec.Mode == "reverse" {
			switch ipMode {
			case "v64":
				if iranHasV6 {
					portStrings = append(portStrings, fmt.Sprintf(`"[::]:%d=127.0.0.1:%d"`, p, p))
				} else {
					portStrings = append(portStrings, fmt.Sprintf(`"%d"`, p))
				}
			case "v46":
				portStrings = append(portStrings, fmt.Sprintf(`"0.0.0.0:%d=[::1]:%d"`, p, p))
			default:
				portStrings = append(portStrings, fmt.Sprintf(`"%d"`, p))
			}
		} else {
			portStrings = append(portStrings, fmt.Sprintf(`"%d"`, p))
		}
	}
	portsLine := strings.Join(portStrings, ", ")

	cleanFilterRules := fmt.Sprintf(`(
  flock -w 10 200 2>/dev/null || true
  for ipt in iptables ip6tables; do
    command -v "$ipt" >/dev/null 2>&1 || continue
    if "$ipt"-save -t filter 2>/dev/null | grep -qE "%[1]s([^0-9]|$)"; then
      "$ipt"-save -c -t filter 2>/dev/null | grep -vE "%[1]s([^0-9]|$)" | "$ipt"-restore -c -w 5 -T filter 2>/dev/null || true
    fi
  done
) 200>/run/mc-ipt.lock
`, tag)
	openPortRule := func(proto string, port int) string {
		if port <= 0 {
			return ""
		}
		return fmt.Sprintf(`(
  flock -w 10 200 2>/dev/null || true
  for ipt in iptables ip6tables; do
    command -v "$ipt" >/dev/null 2>&1 || continue
    "$ipt" -w 5 -C INPUT -p %[1]s --dport %[2]d -m comment --comment %[3]s -j ACCEPT 2>/dev/null || "$ipt" -w 5 -I INPUT -p %[1]s --dport %[2]d -m comment --comment %[3]s -j ACCEPT 2>/dev/null || true
  done
) 200>/run/mc-ipt.lock
`, proto, port, tag)
	}

	var iranToml, forToml strings.Builder
	var iranPrep, forPrep, iranStop, forStop string
	extraSysctl := ""

	switch spec.Mode {
	case "reverse":
		connPool, muxCon, muxSess, chSize, hbSec, kaSec, retrySec, dialSec := 8, 8, 2, 4096, 30, 60, 3, 10
		rcvBuf, strBuf, muxFrame := 4194304, 131072, 32768
		switch bpPreset {
		case "balance":
			connPool, muxCon, muxSess, chSize, hbSec, kaSec = 4, 4, 1, 2048, 40, 75
			rcvBuf, strBuf, muxFrame = 4194304, 65536, 32768
		case "aggressive":
			connPool, muxCon, muxSess, chSize, hbSec, kaSec = 12, 12, 4, 8192, 20, 45
			rcvBuf, strBuf, muxFrame = 8388608, 262144, 32768
		}
		if spec.Transport == "ws" || spec.Transport == "wsmux" || spec.Transport == "wss" || spec.Transport == "wssmux" {
			if connPool > 8 {
				connPool = 8
			}
			if muxCon > 8 {
				muxCon = 8
			}
		}

		bindAddr := fmt.Sprintf("%s:%d", bindWild, tp)
		remAddr := formatHostPort(iranAddr, tp)

		fmt.Fprintf(&iranToml, "[server]\nbind_addr = %q\ntransport = %q\ntoken = %q\nlog_level = \"info\"\nsniffer = false\nweb_port = 0\npprof = false\nnodelay = true\nchannel_size = %d\nheartbeat = %d\nkeepalive_period = %d\npreset = %q\n",
			bindAddr, spec.Transport, tok, chSize, hbSec, kaSec, bpPreset)
		fmt.Fprintf(&forToml, "[client]\nremote_addr = %q\ntransport = %q\ntoken = %q\nlog_level = \"info\"\nsniffer = false\nweb_port = 0\npprof = false\nnodelay = true\nconnection_pool = %d\nretry_interval = %d\ndial_timeout = %d\nkeepalive_period = %d\npreset = %q\n",
			remAddr, spec.Transport, tok, connPool, retrySec, dialSec, kaSec, bpPreset)

		if spec.Transport == "tcp" || spec.Transport == "tcpmux" || spec.Transport == "ws" || spec.Transport == "wsmux" || spec.Transport == "udp" {
			iranToml.WriteString("peer_auth = \"required\"\n")
			forToml.WriteString("peer_auth = \"required\"\n")
		}
		if spec.Encryption != "" {
			fmt.Fprintf(&iranToml, "encryption = %q\n", spec.Encryption)
			fmt.Fprintf(&forToml, "encryption = %q\n", spec.Encryption)
		}
		if spec.Splash {
			iranToml.WriteString("splash = true\n")
			forToml.WriteString("splash = true\n")
		}
		if spec.Speed == "stripe" {
			iranToml.WriteString("speed = \"stripe\"\n")
			forToml.WriteString("speed = \"stripe\"\nstripe_conns = 8\n")
		}
		if strings.HasSuffix(spec.Transport, "mux") {
			fmt.Fprintf(&iranToml, "mux_con = %d\nmux_session = %d\nmux_version = 2\nmux_framesize = %d\nmux_recievebuffer = %d\nmux_streambuffer = %d\n", muxCon, muxSess, muxFrame, rcvBuf, strBuf)
			fmt.Fprintf(&forToml, "mux_session = %d\nmux_version = 2\nmux_framesize = %d\nmux_recievebuffer = %d\nmux_streambuffer = %d\n", muxSess, muxFrame, rcvBuf, strBuf)
		}
		if spec.Transport == "kcp" || spec.Transport == "pck" || spec.Transport == "xdi" {
			kMTU := 1250
			if ex.MTU >= 900 && ex.MTU <= 1400 {
				kMTU = ex.MTU
			}
			kBlock := fmt.Sprintf("kcp_mtu = %d\nkcp_interval = 10\nkcp_resend = 2\nkcp_nodelay = 1\nkcp_nocongestion = 1\nkcp_acknodelay = true\nkcp_sndwnd = 2048\nkcp_rcvwnd = 2048\nkcp_datashards = 10\nkcp_parityshards = 3\n", kMTU)
			iranToml.WriteString(kBlock)
			forToml.WriteString(kBlock)
		}
		if ex.ProxyProtocol && spec.Transport != "ws" && spec.Transport != "wss" && spec.Transport != "udp" {
			iranToml.WriteString("proxy_protocol = true\n")
		}
		if ex.RateLimitMbps > 0 {
			fmt.Fprintf(&iranToml, "bandwidth_mbps = %d\n", ex.RateLimitMbps)
		}
		if ex.EdgeIP != "" && (spec.Transport == "ws" || spec.Transport == "wss" || spec.Transport == "wsmux" || spec.Transport == "wssmux") {
			fmt.Fprintf(&forToml, "edge_ip = %q\n", strings.TrimSpace(ex.EdgeIP))
		}
		if !spec.UDPOnly {
			iranToml.WriteString("accept_udp = true\nport_protocol = \"both\"\n")
		} else {
			iranToml.WriteString("port_protocol = \"udp\"\n")
		}
		fmt.Fprintf(&iranToml, "ports = [%s]\n", portsLine)

		var ipSb strings.Builder
		ipSb.WriteString(cleanFilterRules)
		if spec.NeedsPort {
			if spec.UDPBased {
				ipSb.WriteString(openPortRule("udp", tp))
				ipSb.WriteString(buildMangleCounterPrep(tag, "udp", tp, true))
			} else {
				ipSb.WriteString(openPortRule("tcp", tp))
				ipSb.WriteString(buildMangleCounterPrep(tag, "tcp", tp, true))
			}
		}
		for _, p := range ports {
			if !spec.UDPOnly {
				ipSb.WriteString(openPortRule("tcp", p))
			}
			ipSb.WriteString(openPortRule("udp", p))
		}
		iranPrep = ipSb.String()
		iranStop = cleanFilterRules

	case "l3":
		irIP, frIP := backpackTunnelIPs(t.ID, "l3")
		iface := backpackIfaceName(t.ID, baseTrans)
		carrier := spec.Carrier
		useV6GRE := carrier == "gre" && (ipMode == "v6" || ipMode == "6to6") && iranHasV6 && forHasV6
		if useV6GRE {
			carrier = "ip6gre"
		}
		if carrier == "pck" {
			// Direct PCK (v2.0+ paqet engine): NO TUN, NO local_ip/peer_ip/iface/mtu/fec!
			peerHost := forV4
			if peerHost == "" {
				peerHost = strings.Trim(strings.TrimSpace(forAddr), "[]")
			}
			fmt.Fprintf(&iranToml, "[l3]\nmode = \"dial\"\ncarrier = \"pck\"\naddr = %q\ntoken = %q\npreset = %q\naccept_udp = true\nport_protocol = \"both\"\nports = [%s]\n",
				formatHostPort(peerHost, tp), tok, bpPreset, portsLine)
			fmt.Fprintf(&forToml, "[l3]\nmode = \"listen\"\ncarrier = \"pck\"\naddr = \"0.0.0.0:%d\"\ntoken = %q\npreset = %q\n",
				tp, tok, bpPreset)
			if ex.RateLimitMbps > 0 {
				fmt.Fprintf(&iranToml, "bandwidth_mbps = %d\n", ex.RateLimitMbps)
			}
			var ipSb strings.Builder
			ipSb.WriteString(cleanFilterRules)
			for _, p := range ports {
				ipSb.WriteString(openPortRule("tcp", p))
				ipSb.WriteString(openPortRule("udp", p))
			}
			iranPrep = ipSb.String()
			iranStop = cleanFilterRules
			forPrep = cleanFilterRules + openPortRule("tcp", tp)
			forStop = cleanFilterRules
		} else if carrier == "gre" || carrier == "ip6gre" {
			extraSysctl = "modprobe ip_gre 2>/dev/null || true\nmodprobe ip6_gre 2>/dev/null || true\nsysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1 || true"
			greKey := deriveBackPackGREKey(t.Token, t.ID)
			irEnd := iranV4
			frEnd := forV4
			if useV6GRE {
				irEnd = strings.TrimSpace(iran.IPv6)
				frEnd = strings.TrimSpace(foreign.IPv6)
			}
			fmt.Fprintf(&iranToml, "[l3]\nmode = \"dial\"\ncarrier = %q\naddr = %q\ngre_key = %d\niface = %q\nlocal_ip = %q\npeer_ip = %q\npreset = %q\naccept_udp = true\nport_protocol = \"both\"\nports = [%s]\n",
				carrier, frEnd, greKey, iface, irIP+"/30", frIP, bpPreset, portsLine)
			fmt.Fprintf(&forToml, "[l3]\nmode = \"listen\"\ncarrier = %q\naddr = %q\ngre_key = %d\niface = %q\nlocal_ip = %q\npeer_ip = %q\npreset = %q\n",
				carrier, irEnd, greKey, iface, frIP+"/30", irIP, bpPreset)
			if ex.MTU >= 900 && ex.MTU <= 1500 {
				fmt.Fprintf(&iranToml, "mtu = %d\n", ex.MTU)
				fmt.Fprintf(&forToml, "mtu = %d\n", ex.MTU)
			}
			if ex.RateLimitMbps > 0 {
				fmt.Fprintf(&iranToml, "bandwidth_mbps = %d\n", ex.RateLimitMbps)
			}
			var ipSb strings.Builder
			ipSb.WriteString(cleanFilterRules)
			for _, p := range ports {
				ipSb.WriteString(openPortRule("tcp", p))
				ipSb.WriteString(openPortRule("udp", p))
			}
			ifStop := fmt.Sprintf("ip link del %[1]s 2>/dev/null || true\nip tunnel del %[1]s 2>/dev/null || true\nip -6 tunnel del %[1]s 2>/dev/null || true\n", iface)
			iranPrep = ipSb.String()
			iranStop = cleanFilterRules + ifStop
			forStop = ifStop
		} else {
			// Encrypted TUN L3 carriers: sni | xdi
			extraSysctl = "modprobe tun 2>/dev/null || true\nsysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true"
			peerDial := formatHostPort(forAddr, tp)
			peerBind := fmt.Sprintf("%s:%d", bindWild, tp)
			mtuVal := 1380
			if ex.MTU >= 900 && ex.MTU <= 1450 {
				mtuVal = ex.MTU
			}
			fmt.Fprintf(&iranToml, "[l3]\nmode = \"dial\"\ncarrier = %q\naddr = %q\ntoken = %q\niface = %q\nlocal_ip = %q\npeer_ip = %q\nmtu = %d\npreset = %q\naccept_udp = true\nport_protocol = \"both\"\nports = [%s]\n",
				carrier, peerDial, tok, iface, irIP+"/30", frIP, mtuVal, bpPreset, portsLine)
			fmt.Fprintf(&forToml, "[l3]\nmode = \"listen\"\ncarrier = %q\naddr = %q\ntoken = %q\niface = %q\nlocal_ip = %q\npeer_ip = %q\nmtu = %d\npreset = %q\n",
				carrier, peerBind, tok, iface, frIP+"/30", irIP, mtuVal, bpPreset)
			if carrier == "sni" {
				sni := strings.TrimSpace(ex.SNI)
				if sni == "" {
					sni = pickCleanAntiDPISNI(fmt.Sprintf("%d:%s", t.ID, t.Token))
				}
				fmt.Fprintf(&iranToml, "sni_domain = %q\n", sni)
				fmt.Fprintf(&forToml, "sni_domain = %q\n", sni)
			}
			if ex.RateLimitMbps > 0 {
				fmt.Fprintf(&iranToml, "bandwidth_mbps = %d\n", ex.RateLimitMbps)
			}
			var ipSb strings.Builder
			ipSb.WriteString(cleanFilterRules)
			for _, p := range ports {
				ipSb.WriteString(openPortRule("tcp", p))
				ipSb.WriteString(openPortRule("udp", p))
			}
			ifStop := fmt.Sprintf("ip link del %s 2>/dev/null || true\n", iface)
			iranPrep = ipSb.String()
			iranStop = cleanFilterRules + ifStop
			if spec.NeedsPort {
				forPrep = cleanFilterRules + openPortRule("tcp", tp)
				forStop = cleanFilterRules + ifStop
			} else {
				forStop = ifStop
			}
		}

	case "awg":
		extraSysctl = "modprobe tun 2>/dev/null || true\nsysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true"
		irIP, frIP := backpackTunnelIPs(t.ID, "awg")
		iface := backpackIfaceName(t.ID, baseTrans)
		keys := deriveBackPackAWGKeys(tok, t.ID)
		awgMTU := 1320
		if ex.MTU >= 1280 && ex.MTU <= 1360 {
			awgMTU = ex.MTU
		}
		// Endpoint must be literal unicast IP:port
		epHost := strings.Trim(strings.TrimSpace(forAddr), "[]")
		if net.ParseIP(epHost) == nil {
			epHost = forV4
		}
		epAddr := formatHostPort(epHost, tp)
		obfBlock := fmt.Sprintf("[awg.obfuscation]\njunk_count = %d\njunk_min = %d\njunk_max = %d\ns1 = %d\ns2 = %d\ns3 = %d\ns4 = %d\nh1 = %q\nh2 = %q\nh3 = %q\nh4 = %q\nheader_protection_key = %q\ncontent_padding = %d\n",
			keys.JunkCount, keys.JunkMin, keys.JunkMax, keys.S1, keys.S2, keys.S3, keys.S4,
			keys.H1, keys.H2, keys.H3, keys.H4, keys.HeaderKey, keys.ContentPad)

		fmt.Fprintf(&iranToml, "[awg]\ninterface = %q\naddress = %q\npeer_address = %q\nlisten_port = 0\nendpoint = %q\nprivate_key = %q\npeer_public_key = %q\npreshared_key = %q\nmtu = %d\nkeepalive = 20\naccept_udp = true\nports = [%s]\n",
			iface, irIP+"/32", frIP+"/32", epAddr, keys.IranPriv, keys.ForeignPub, keys.PSK, awgMTU, portsLine)
		if ex.RateLimitMbps > 0 {
			fmt.Fprintf(&iranToml, "bandwidth_mbps = %d\n", ex.RateLimitMbps)
		}
		iranToml.WriteString("\n" + obfBlock)

		fmt.Fprintf(&forToml, "[awg]\ninterface = %q\naddress = %q\npeer_address = %q\nlisten_port = %d\nprivate_key = %q\npeer_public_key = %q\npreshared_key = %q\nmtu = %d\nkeepalive = 20\n",
			iface, frIP+"/32", irIP+"/32", tp, keys.ForeignPriv, keys.IranPub, keys.PSK, awgMTU)
		forToml.WriteString("\n" + obfBlock)

		var ipSb strings.Builder
		ipSb.WriteString(cleanFilterRules)
		for _, p := range ports {
			ipSb.WriteString(openPortRule("tcp", p))
			ipSb.WriteString(openPortRule("udp", p))
		}
		ifStop := fmt.Sprintf("ip link del %s 2>/dev/null || true\n", iface)
		iranPrep = ipSb.String()
		iranStop = cleanFilterRules + ifStop
		forPrep = cleanFilterRules + openPortRule("udp", tp)
		forStop = cleanFilterRules + ifStop

	case "kernel":
		extraSysctl = "modprobe ip_gre 2>/dev/null || true\nmodprobe ipip 2>/dev/null || true\nmodprobe fou 2>/dev/null || true\nsysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true"
		irIP, frIP := backpackTunnelIPs(t.ID, "kernel")
		iface := backpackIfaceName(t.ID, baseTrans)
		kPort := t.TunnelPort
		if kPort <= 0 || kPort > 65535 {
			kPort = 5555
		}
		fmt.Fprintf(&iranToml, "[kernel]\nmethod = %q\nrole = \"iran\"\nlocal_addr = %q\nremote_addr = %q\nlocal_ip = %q\npeer_ip = %q\ninterface = %q\ntoken = %q\naccept_udp = true\nports = [%s]\n",
			spec.KernelMethod, iranV4, forV4, irIP+"/30", frIP, iface, tok, portsLine)
		fmt.Fprintf(&forToml, "[kernel]\nmethod = %q\nrole = \"kharej\"\nlocal_addr = %q\nremote_addr = %q\nlocal_ip = %q\npeer_ip = %q\ninterface = %q\ntoken = %q\n",
			spec.KernelMethod, forV4, iranV4, frIP+"/30", irIP, iface, tok)
		if spec.KernelMethod == "fou-gre" || spec.KernelMethod == "gue-ipip" {
			fmt.Fprintf(&iranToml, "port = %d\n", kPort)
			fmt.Fprintf(&forToml, "port = %d\n", kPort)
		}
		if ex.MTU >= 900 && ex.MTU <= 1500 {
			fmt.Fprintf(&iranToml, "mtu = %d\n", ex.MTU)
			fmt.Fprintf(&forToml, "mtu = %d\n", ex.MTU)
		}
		if ex.RateLimitMbps > 0 {
			fmt.Fprintf(&iranToml, "bandwidth_mbps = %d\n", ex.RateLimitMbps)
		}
		var ipSb strings.Builder
		ipSb.WriteString(cleanFilterRules)
		if spec.KernelMethod == "fou-gre" || spec.KernelMethod == "gue-ipip" {
			ipSb.WriteString(openPortRule("udp", kPort))
			forPrep = cleanFilterRules + openPortRule("udp", kPort)
		}
		for _, p := range ports {
			ipSb.WriteString(openPortRule("tcp", p))
			ipSb.WriteString(openPortRule("udp", p))
		}
		ifStop := fmt.Sprintf("ip link del %[1]s 2>/dev/null || true\nip tunnel del %[1]s 2>/dev/null || true\n", iface)
		iranPrep = ipSb.String()
		iranStop = cleanFilterRules + ifStop
		forStop = cleanFilterRules + ifStop
	}

	makeBP := func(tomlBody, prepSh, stopSh, sideRole string) string {
		prepPath := fmt.Sprintf("%s/%s-prep.sh", cfgDir, unit)
		stopPath := fmt.Sprintf("%s/%s-stop.sh", cfgDir, unit)
		prepWrite := ""
		prepUnitLine := ""
		if strings.TrimSpace(prepSh) != "" {
			prepWrite = fmt.Sprintf("cat <<'MC_PREPEOF' > %s\n#!/usr/bin/env bash\n%sMC_PREPEOF\nchmod 755 %s\n", prepPath, prepSh, prepPath)
			prepUnitLine = "ExecStartPre=" + prepPath + "\n"
		}
		stopWrite := ""
		stopUnitLine := ""
		if strings.TrimSpace(stopSh) != "" {
			stopWrite = fmt.Sprintf("cat <<'MC_STOPEOF' > %s\n#!/usr/bin/env bash\n%sMC_STOPEOF\nchmod 755 %s\n", stopPath, stopSh, stopPath)
			stopUnitLine = "ExecStopPost=-" + stopPath + "\n"
		}
		sysctl := tunnelKernelSysctlTuning
		if extraSysctl != "" {
			sysctl += "\n" + extraSysctl
		}
		return fmt.Sprintf(`set -e
BIN=$(command -v backpack 2>/dev/null || true)
[ -z "$BIN" ] && [ -x /usr/local/bin/backpack ] && BIN="/usr/local/bin/backpack"
[ -n "$BIN" ] || { echo "BackPack binary (backpack) not installed! Run Setup -> Install Static Bundle (or install BackPack) first." >&2; exit 1; }
%s
%smkdir -p %s
%s%scat <<'MC_BPEOF' > %s
%sMC_BPEOF
chmod 600 %s
"$BIN" check -c %s >/dev/null 2>&1 || { "$BIN" check -c %s >&2 || true; exit 1; }
cat <<EOF > /etc/systemd/system/%s.service
[Unit]
Description=MControl BackPack %s #%d (%s)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=root
OOMScoreAdjust=-500
TasksMax=infinity
IPAccounting=yes
%sExecStart=$BIN -c %s
%sRestart=always
RestartSec=2
TimeoutStopSec=20
KillSignal=SIGTERM
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable %s.service
systemctl restart %s.service
sleep 1.6
if ! systemctl is-active --quiet %s.service; then
  journalctl -u %s.service -n 15 --no-pager -o cat >&2 || true
  exit 1
fi
echo "active"
`, sysctl, dualStackPrep, cfgDir, prepWrite, stopWrite, tomlPath, tomlBody, tomlPath, tomlPath, tomlPath,
			unit, sideRole, t.ID, sanitizeSystemdDesc(t.Name), prepUnitLine, tomlPath, stopUnitLine, unit, unit, unit, unit)
	}

	return makeBP(iranToml.String(), iranPrep, iranStop, "Entry"), makeBP(forToml.String(), forPrep, forStop, "Exit")
}
