package api

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/htzserv/MControl/internal/db"
	"golang.org/x/crypto/blake2s"
)

// EZTunnel (https://github.com/B3hnamR/EZTunnel) headless tunnel engine integration.
//
// MControl runs ONLY EZTunnel's tunnel data-plane (`eztunnel --config <json>`) with a private
// Unix control socket (`EZTUNNEL_CONTROL=/run/mcontrol-ez-<id>.sock`) for live RTT/session
// telemetry — never its standalone web dashboard, agent, TUI manager, or checker.
//
// Supports BOTH categories cleanly:
//   - EZTunnel Direct  (`server_dials: true` on all stream/UDP carriers + raw IPv4 carriers:
//                       RAW-TLS, FEC-RAW, FEC-RAW Gaming, ICMP, RAW-TUN)
//   - EZTunnel Reverse (`server_dials: false` on REALITY, XHTTPS, gRPC, HTTP/2, WSS/WSSMUX,
//                       HTTPS, TCP/TCPMUX/TCP-PLAIN, Parallax Stream/Packet, GAME, FEC-UDP,
//                       SRTP, DTLS, KCP, WS/WSMUX, XHTTP, HTTP)

type eztunnelTransportSpec struct {
	Transport      string // canonical EZTunnel JSON transport name
	Direct         bool   // true for Direct category (server_dials=true or Raw carrier)
	Raw            bool   // true for fec-raw, fec-raw-gaming, tun (IPv4 raw sockets)
	RawProfile     string // tcp, udp, icmp, gre, ipip, dns
	RawTLS         bool   // fec-raw tcp profile with fake TLS ClientHello (raw.tls_hello)
	IsTun          bool   // transport == "tun"
	MuxPreset      bool   // tcpmux / wssmux / wsmux -> ManyUsers settings
	ParallaxPacket bool   // parallax mode == "packet"
	Lookalike      string // "" | "srtp" | "dtls" on fec-udp
	GameMode       bool   // fec-udp + gaming 3-copy UDP path (Reverse)
	UsesTLS        bool   // wss, xhttps, grpc, http2, https, reality
	HasCert        bool   // UsesTLS && Transport != "reality"
	UsesHTTP       bool   // ws, wss, http, https, xhttp, xhttps, grpc, http2
	UDPBased       bool   // kcp, fec-udp, raw udp/dns
}

func normalizeEZTunnelTransport(raw string) eztunnelTransportSpec {
	base, _ := splitTransportIPMode(raw)
	s := strings.ToLower(strings.TrimSpace(base))
	forceDir := false
	if strings.HasSuffix(s, "-dir") && len(s) > 4 {
		forceDir = true
		s = strings.TrimSuffix(s, "-dir")
	} else if strings.HasSuffix(s, "-direct") && len(s) > 7 {
		forceDir = true
		s = strings.TrimSuffix(s, "-direct")
	} else if strings.HasSuffix(s, "-rev") && len(s) > 4 {
		s = strings.TrimSuffix(s, "-rev")
	}

	var spec eztunnelTransportSpec
	switch s {
	case "", "raw", "tcp":
		spec = eztunnelTransportSpec{Transport: "tcp"}
	case "tcpmux":
		spec = eztunnelTransportSpec{Transport: "tcp", MuxPreset: true}
	case "tcp-plain", "tcp_plain", "plain":
		spec = eztunnelTransportSpec{Transport: "tcp-plain"}
	case "reality":
		spec = eztunnelTransportSpec{Transport: "reality", UsesTLS: true}
	case "wss":
		spec = eztunnelTransportSpec{Transport: "wss", UsesTLS: true, HasCert: true, UsesHTTP: true}
	case "wssmux":
		spec = eztunnelTransportSpec{Transport: "wss", MuxPreset: true, UsesTLS: true, HasCert: true, UsesHTTP: true}
	case "ws":
		spec = eztunnelTransportSpec{Transport: "ws", UsesHTTP: true}
	case "wsmux":
		spec = eztunnelTransportSpec{Transport: "ws", MuxPreset: true, UsesHTTP: true}
	case "xhttps":
		spec = eztunnelTransportSpec{Transport: "xhttps", UsesTLS: true, HasCert: true, UsesHTTP: true}
	case "xhttp":
		spec = eztunnelTransportSpec{Transport: "xhttp", UsesHTTP: true}
	case "grpc":
		spec = eztunnelTransportSpec{Transport: "grpc", UsesTLS: true, HasCert: true, UsesHTTP: true}
	case "http2", "h2":
		spec = eztunnelTransportSpec{Transport: "http2", UsesTLS: true, HasCert: true, UsesHTTP: true}
	case "https":
		spec = eztunnelTransportSpec{Transport: "https", UsesTLS: true, HasCert: true, UsesHTTP: true}
	case "http":
		spec = eztunnelTransportSpec{Transport: "http", UsesHTTP: true}
	case "kcp":
		spec = eztunnelTransportSpec{Transport: "kcp", UDPBased: true}
	case "fec-udp", "fec_udp":
		spec = eztunnelTransportSpec{Transport: "fec-udp", UDPBased: true}
	case "srtp":
		spec = eztunnelTransportSpec{Transport: "fec-udp", Lookalike: "srtp", UDPBased: true}
	case "dtls":
		spec = eztunnelTransportSpec{Transport: "fec-udp", Lookalike: "dtls", UDPBased: true}
	case "game", "gaming":
		spec = eztunnelTransportSpec{Transport: "fec-udp", GameMode: true, UDPBased: true}
	case "parallax":
		spec = eztunnelTransportSpec{Transport: "parallax"}
	case "parallax-pkt", "parallax-packet", "parallax_pkt":
		spec = eztunnelTransportSpec{Transport: "parallax", ParallaxPacket: true}
	case "raw-tls", "raw_tls":
		spec = eztunnelTransportSpec{Transport: "fec-raw", Direct: true, Raw: true, RawProfile: "tcp", RawTLS: true}
	case "fec-raw", "fec_raw":
		spec = eztunnelTransportSpec{Transport: "fec-raw", Direct: true, Raw: true, RawProfile: "tcp"}
	case "fec-raw-gaming", "fec_raw_gaming":
		spec = eztunnelTransportSpec{Transport: "fec-raw-gaming", Direct: true, Raw: true, RawProfile: "tcp"}
	case "icmp":
		spec = eztunnelTransportSpec{Transport: "fec-raw", Direct: true, Raw: true, RawProfile: "icmp"}
	case "raw-tun", "raw_tun", "tun":
		spec = eztunnelTransportSpec{Transport: "tun", Direct: true, Raw: true, RawProfile: "tcp", IsTun: true}
	default:
		spec = eztunnelTransportSpec{Transport: "tcp"}
	}

	if !spec.Raw && forceDir {
		spec.Direct = true
		spec.GameMode = false // Game mode control connects Foreign->Iran; keep on Reverse
	}
	return spec
}

func eztunnelIsDirect(t *db.Tunnel) bool {
	if t == nil {
		return false
	}
	return normalizeEZTunnelTransport(t.Transport).Direct
}

func eztunnelBaseNeedsForeignFirst(tr string) bool {
	spec := normalizeEZTunnelTransport(tr)
	return spec.Direct && !spec.Raw
}

func eztunnelHasIranControlPort(tr string) bool {
	spec := normalizeEZTunnelTransport(tr)
	return !spec.Direct && !spec.Raw
}

func eztunnelIsUDPBased(tr string) bool {
	return normalizeEZTunnelTransport(tr).UDPBased
}

func eztunnelIfaceName(id int64, tr string) string {
	if normalizeEZTunnelTransport(tr).IsTun {
		return fmt.Sprintf("ez%d", id)
	}
	return ""
}

func eztunnelTunIPs(id int64) (iranIP, foreignIP string) {
	slot := int(id % 15000)
	oct3 := 1 + (slot/60)%250
	oct4 := (slot % 60) * 4
	return fmt.Sprintf("10.74.%d.%d", oct3, oct4+1), fmt.Sprintf("10.74.%d.%d", oct3, oct4+2)
}

// deriveEZTunnelKey generates a valid, deterministic EZTunnel tunnel_key
// (24 Crockford Base32 symbols + 1 BLAKE2s-256 check symbol in 5x5 format)
// matching EZTunnel's `src/tunnel_key.rs` verification byte-for-byte.
func deriveEZTunnelKey(rawToken string, tunnelID int64) string {
	const alphabet = "0123456789abcdefghjkmnpqrstvwxyz"
	seed := sha256.Sum256([]byte("mc-eztunnel-key-v1:" + strings.TrimSpace(rawToken) + ":" + strconv.FormatInt(tunnelID, 10)))
	var data [24]byte
	for i := 0; i < 24; i++ {
		data[i] = alphabet[seed[i]&31]
	}
	h, _ := blake2s.New256(nil)
	_, _ = h.Write([]byte("eztunnel tunnel key check\x00"))
	_, _ = h.Write(data[:])
	chk := alphabet[h.Sum(nil)[0]&31]

	var all [25]byte
	copy(all[:24], data[:])
	all[24] = chk
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		string(all[0:5]), string(all[5:10]), string(all[10:15]), string(all[15:20]), string(all[20:25]))
}

func eztunnelConfigPath(cfgDir, unit string) string {
	return fmt.Sprintf("%s/%s.ez.json", cfgDir, unit)
}

func eztunnelControlSock(id int64) string {
	return fmt.Sprintf("/run/mcontrol-ez-%d.sock", id)
}

func eztunnelKnockPort(port int) int {
	if port+10000 <= 65535 {
		return port + 10000
	}
	return port - 1000
}

func eztunnelGamePort(port int) int {
	if port >= 65535 {
		return port - 1
	}
	return port + 1
}

// buildEZRawFirewallScripts reproduces EZTunnel's `src/manager/rawfw.rs` iptables rules
// so the Linux kernel neither tracks nor sends RSTs / ICMP echo-replies for raw packets.
func buildEZRawFirewallScripts(tag, peerV4 string, l4Port int, profile string, rawTLS, dials bool) (prepSh, stopSh string) {
	if net.ParseIP(peerV4) == nil || strings.Contains(peerV4, ":") {
		return "", ""
	}
	if profile != "tcp" && profile != "icmp" {
		return "", ""
	}
	var addSb, delSb strings.Builder
	if profile == "icmp" {
		fmt.Fprintf(&addSb, "iptables -w 2 -t mangle -C OUTPUT -p icmp -d %s -m comment --comment %s --icmp-type echo-reply -j DROP 2>/dev/null || iptables -w 2 -t mangle -I OUTPUT -p icmp -d %s -m comment --comment %s --icmp-type echo-reply -j DROP 2>/dev/null || true\n",
			peerV4, tag, peerV4, tag)
		fmt.Fprintf(&delSb, "while iptables -w 2 -t mangle -C OUTPUT -p icmp -d %s -m comment --comment %s --icmp-type echo-reply -j DROP 2>/dev/null; do iptables -w 2 -t mangle -D OUTPUT -p icmp -d %s -m comment --comment %s --icmp-type echo-reply -j DROP 2>/dev/null || break; done\n",
			peerV4, tag, peerV4, tag)
		return addSb.String(), delSb.String()
	}

	ports := []int{l4Port}
	if !rawTLS {
		srcPort := l4Port + 1
		if l4Port >= 65535 {
			srcPort = 65534
		}
		if srcPort != l4Port {
			ports = append(ports, srcPort)
		}
	}
	arriving, leaving := "--dport", "--sport"
	if dials && rawTLS {
		arriving, leaving = "--sport", "--dport"
	}
	for _, p := range ports {
		fmt.Fprintf(&addSb, "iptables -w 2 -t raw -C PREROUTING -p tcp -s %s -m comment --comment %s %s %d -j CT --notrack 2>/dev/null || iptables -w 2 -t raw -I PREROUTING -p tcp -s %s -m comment --comment %s %s %d -j CT --notrack 2>/dev/null || true\n",
			peerV4, tag, arriving, p, peerV4, tag, arriving, p)
		fmt.Fprintf(&addSb, "iptables -w 2 -t mangle -C OUTPUT -p tcp -d %s -m comment --comment %s %s %d --tcp-flags RST RST -j DROP 2>/dev/null || iptables -w 2 -t mangle -I OUTPUT -p tcp -d %s -m comment --comment %s %s %d --tcp-flags RST RST -j DROP 2>/dev/null || true\n",
			peerV4, tag, leaving, p, peerV4, tag, leaving, p)
		fmt.Fprintf(&delSb, "while iptables -w 2 -t raw -C PREROUTING -p tcp -s %s -m comment --comment %s %s %d -j CT --notrack 2>/dev/null; do iptables -w 2 -t raw -D PREROUTING -p tcp -s %s -m comment --comment %s %s %d -j CT --notrack 2>/dev/null || break; done\n",
			peerV4, tag, arriving, p, peerV4, tag, arriving, p)
		fmt.Fprintf(&delSb, "while iptables -w 2 -t mangle -C OUTPUT -p tcp -d %s -m comment --comment %s %s %d --tcp-flags RST RST -j DROP 2>/dev/null; do iptables -w 2 -t mangle -D OUTPUT -p tcp -d %s -m comment --comment %s %s %d --tcp-flags RST RST -j DROP 2>/dev/null || break; done\n",
			peerV4, tag, leaving, p, peerV4, tag, leaving, p)
	}
	return addSb.String(), delSb.String()
}

func buildEZTunnelDeployScripts(t *db.Tunnel, iran, foreign *db.Server, ports []int, unit, cfgDir, baseTrans, ipMode, iranV4, forV4, iranAddr, forAddr, bindWild, dualStackPrep string, iranHasV6, forHasV6 bool) (string, string) {
	var ex backhaulExtraOpts
	if strings.TrimSpace(t.ExtraJSON) != "" {
		_ = json.Unmarshal([]byte(t.ExtraJSON), &ex)
	}
	spec := normalizeEZTunnelTransport(baseTrans)
	key := deriveEZTunnelKey(t.Token, t.ID)
	tag := fmt.Sprintf("mc_tun_%d", t.ID)
	jsonPath := eztunnelConfigPath(cfgDir, unit)
	ctrlSock := eztunnelControlSock(t.ID)
	tp := t.TunnelPort
	if tp <= 0 || tp > 65535 {
		tp = 3080
	}
	usedPorts := map[int]bool{tp: true}
	for _, p := range ports {
		if p > 0 && p <= 65535 {
			usedPorts[p] = true
		}
	}
	pickNonColliding := func(start int) int {
		p := start
		for i := 0; i < 200; i++ {
			if p >= 1024 && p <= 65535 && !usedPorts[p] {
				usedPorts[p] = true
				return p
			}
			p++
			if p > 65000 {
				p = 47000
			}
		}
		return start
	}
	tunFwdPort := pickNonColliding(47000 + int(t.ID%1000))
	gamePort := pickNonColliding(eztunnelGamePort(tp))

	listenWild := strings.Trim(strings.TrimSpace(bindWild), "[]")
	if listenWild == "" {
		listenWild = "0.0.0.0"
	}

	// Clean SNI / cover site for TLS / REALITY / RAW-TLS
	sni := strings.TrimSpace(ex.SNI)
	if sni == "" && (spec.UsesTLS || spec.RawTLS) {
		sni = pickCleanAntiDPISNI(fmt.Sprintf("%d:%s", t.ID, t.Token))
	}

	httpPath := strings.TrimSpace(ex.XHTTPPath)
	if httpPath == "" {
		httpPath = "/tunnel"
	}
	if !strings.HasPrefix(httpPath, "/") {
		httpPath = "/" + httpPath
	}

	// Build port maps on Iran (mode="server")
	pubBind := "0.0.0.0"
	if (ipMode == "v6" || ipMode == "v64") && iranHasV6 {
		pubBind = "::"
	}
	tgtHost := "127.0.0.1"
	if ipMode == "v46" && forHasV6 {
		tgtHost = "::1"
	}

	var maps []map[string]any
	for _, p := range ports {
		if p <= 0 || p > 65535 {
			continue
		}
		tcpMap := map[string]any{
			"type":   "tcp",
			"bind":   formatHostPort(pubBind, p),
			"target": formatHostPort(tgtHost, p),
		}
		if ex.ProxyProtocol {
			tcpMap["proxy_protocol"] = 2
		}
		maps = append(maps, tcpMap)
		maps = append(maps, map[string]any{
			"type":   "udp",
			"bind":   formatHostPort(pubBind, p),
			"target": formatHostPort(tgtHost, p),
		})
	}

	// Build listener (Iran) and path (Foreign) entries
	iranDials := spec.Direct && !spec.Raw
	forDials := !spec.Direct && !spec.Raw

	mkEntry := func(isIran, dials bool) map[string]any {
		ent := map[string]any{
			"transport": spec.Transport,
		}
		if spec.Raw {
			if isIran {
				ent["addr"] = fmt.Sprintf("0.0.0.0:%d", tp)
			} else {
				ent["addr"] = fmt.Sprintf("%s:%d", iranV4, tp)
			}
		} else if dials {
			peer := iranAddr
			if isIran {
				peer = forAddr
			}
			ent["addr"] = formatHostPort(peer, tp)
		} else {
			ent["addr"] = formatHostPort(listenWild, tp)
		}

		if spec.UsesHTTP && httpPath != "/tunnel" {
			ent["http_path"] = httpPath
		}
		if spec.UsesTLS {
			if spec.HasCert {
				ent["tls_auto"] = true
				if dials && sni != "" {
					ent["server_name"] = sni
				}
			}
			if dials {
				ent["tls_profile"] = "chrome"
				if ex.TLSFragment != nil && *ex.TLSFragment {
					ent["tls_fragment"] = map[string]any{"enabled": true}
				}
			}
		}
		if spec.Transport == "reality" {
			ent["reality"] = map[string]any{"site": sni}
		}
		if spec.Transport == "xhttp" || spec.Transport == "xhttps" {
			xm := strings.TrimSpace(ex.XHTTPMode)
			if xm != "stream-up" && xm != "packet-up" && xm != "auto" {
				xm = "stream-up"
			}
			xObj := map[string]any{"mode": xm}
			if dials && strings.TrimSpace(ex.XHTTPHost) != "" {
				xObj["host"] = strings.TrimSpace(ex.XHTTPHost)
			}
			ent["xhttp"] = xObj
		}
		if spec.Transport == "kcp" {
			kObj := map[string]any{"mtu_discovery": true}
			if ex.MTU >= 512 && ex.MTU <= 1500 {
				kObj["mtu"] = ex.MTU
			}
			ent["kcp"] = kObj
		}
		if spec.Transport == "fec-udp" {
			fObj := map[string]any{
				"mtu_discovery": true,
				"parity_max":    4,
				"smart_resend":  1,
				"max_window":    4096,
			}
			if !spec.GameMode {
				fObj["parity_span"] = 4
			}
			if spec.Lookalike != "" {
				fObj["lookalike"] = spec.Lookalike
			}
			if ex.MTU >= 512 && ex.MTU <= 1500 {
				fObj["mtu"] = ex.MTU
			}
			ent["fec"] = fObj
		}
		if spec.Transport == "parallax" && spec.ParallaxPacket {
			ent["parallax"] = map[string]any{"mode": "packet"}
		}
		if spec.Raw {
			peerV4 := forV4
			if !isIran {
				peerV4 = iranV4
			}
			rObj := map[string]any{
				"profile": spec.RawProfile,
				"peer_ip": peerV4,
				"l4_port": tp,
			}
			if spec.RawTLS && sni != "" {
				rObj["tls_hello"] = sni
			}
			ent["raw"] = rObj
			if ex.Preset == "gaming" && spec.Transport == "fec-raw" {
				ent["fec"] = map[string]any{"profile": "gaming"}
			}
		}
		if dials && !spec.Raw && !spec.IsTun {
			if spec.MuxPreset || ex.Preset == "many_users" {
				ent["connection_pool"] = 9
			} else if ex.Preset == "streaming" || ex.Preset == "max_capacity" || ex.Preset == "max_speed" {
				if spec.UDPBased || spec.Transport == "parallax" {
					ent["connection_pool"] = 4
				} else {
					ent["connection_pool"] = 8
				}
			} else if ex.Preset == "gaming" || ex.Preset == "low_latency" {
				if spec.UDPBased || spec.Transport == "parallax" {
					ent["connection_pool"] = 3
				} else {
					ent["connection_pool"] = 4
				}
			}
		}
		if isIran {
			ent["maps"] = maps
		}
		return ent
	}

	mkRoot := func(isIran bool) map[string]any {
		mode := "client"
		if isIran {
			mode = "server"
		}
		root := map[string]any{
			"mode":           mode,
			"tunnel_key":     key,
			"wire_version":   3,
			"tcp_congestion": "bbr",
		}
		if spec.Direct && !spec.Raw {
			root["server_dials"] = true
		}
		// Apply preset tuning (matching EZTunnel docs/configuration.md valid bounds)
		switch {
		case spec.MuxPreset || ex.Preset == "many_users":
			root["max_streams"] = 8192
			if isIran {
				root["max_streams_per_ip"] = 8192
			}
			root["max_connections"] = 64
			root["queues"] = map[string]any{"session_frames": 512}
		case ex.Preset == "gaming" || ex.Preset == "low_latency" || spec.GameMode:
			root["stream_window"] = 64
			root["heartbeat_sec"] = 5
			root["dead_timeout_sec"] = 20
		case ex.Preset == "streaming" || ex.Preset == "max_capacity" || ex.Preset == "max_speed":
			root["stream_window"] = 1024
			root["max_streams"] = 8192
			if isIran {
				root["max_streams_per_ip"] = 8192
			}
			root["max_connections"] = 64
			root["queues"] = map[string]any{"session_frames": 512}
		}
		if spec.IsTun {
			irTunIP, frTunIP := eztunnelTunIPs(t.ID)
			iface := eztunnelIfaceName(t.ID, baseTrans)
			locIP, peerIP := irTunIP, frTunIP
			if !isIran {
				locIP, peerIP = frTunIP, irTunIP
			}
			tunMTU := 1340
			if ex.MTU >= 576 && ex.MTU <= 1400 {
				tunMTU = ex.MTU
			}
			root["tun"] = map[string]any{
				"name":            iface,
				"address":         locIP,
				"peer_address":    peerIP,
				"mtu":             tunMTU,
				"forwarding_port": tunFwdPort,
			}
		}
		if spec.GameMode && !spec.Direct && !spec.Raw {
			gPort := gamePort
			if isIran {
				wc := "0.0.0.0"
				if strings.Contains(iranAddr, ":") {
					wc = "[::]"
				}
				root["gaming"] = map[string]any{
					"control_address": formatHostPort(wc, gPort),
					"udp_bind":        formatHostPort(wc, gPort),
					"copies":          3,
				}
			} else {
				wc := "0.0.0.0"
				if strings.Contains(iranAddr, ":") {
					wc = "[::]"
				}
				root["gaming"] = map[string]any{
					"control_address": formatHostPort(iranAddr, gPort),
					"udp_bind":        formatHostPort(wc, gPort),
					"copies":          3,
				}
			}
		}
		if isIran {
			root["listeners"] = []map[string]any{mkEntry(true, iranDials)}
		} else {
			root["allowed_targets"] = []string{"127.0.0.1:*", "[::1]:*"}
			root["paths"] = []map[string]any{mkEntry(false, forDials)}
		}
		return root
	}

	iranBytes, _ := json.MarshalIndent(mkRoot(true), "", "  ")
	forBytes, _ := json.MarshalIndent(mkRoot(false), "", "  ")
	iranJSON := string(iranBytes) + "\n"
	forJSON := string(forBytes) + "\n"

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

	var irPrepSb, frPrepSb, irStopSb, frStopSb strings.Builder
	irPrepSb.WriteString(cleanFilterRules)
	irStopSb.WriteString(cleanFilterRules)
	frPrepSb.WriteString(cleanFilterRules)
	frStopSb.WriteString(cleanFilterRules)

	if spec.Raw {
		irRawAdd, irRawDel := buildEZRawFirewallScripts(tag, forV4, tp, spec.RawProfile, spec.RawTLS, false)
		frRawAdd, frRawDel := buildEZRawFirewallScripts(tag, iranV4, tp, spec.RawProfile, spec.RawTLS, true)
		irPrepSb.WriteString(irRawAdd)
		irStopSb.WriteString(irRawDel)
		frPrepSb.WriteString(frRawAdd)
		frStopSb.WriteString(frRawDel)
	} else {
		proto := "tcp"
		if spec.UDPBased {
			proto = "udp"
		}
		if spec.Direct {
			frPrepSb.WriteString(openPortRule(proto, tp))
			if spec.Transport == "fec-udp" && spec.Lookalike == "" {
				frPrepSb.WriteString(openPortRule("udp", eztunnelKnockPort(tp)))
			}
		} else {
			irPrepSb.WriteString(openPortRule(proto, tp))
			if spec.Transport == "fec-udp" && spec.Lookalike == "" {
				irPrepSb.WriteString(openPortRule("udp", eztunnelKnockPort(tp)))
			}
			if spec.GameMode {
				gp := gamePort
				irPrepSb.WriteString(openPortRule("tcp", gp))
				irPrepSb.WriteString(openPortRule("udp", gp))
				frPrepSb.WriteString(openPortRule("udp", gp))
			}
			irPrepSb.WriteString(buildMangleCounterPrep(tag, proto, tp, true))
		}
	}
	for _, p := range ports {
		irPrepSb.WriteString(openPortRule("tcp", p))
		irPrepSb.WriteString(openPortRule("udp", p))
	}
	irStopSb.WriteString(fmt.Sprintf("rm -f %s 2>/dev/null || true\n", ctrlSock))
	frStopSb.WriteString(fmt.Sprintf("rm -f %s 2>/dev/null || true\n", ctrlSock))
	if spec.IsTun {
		iface := eztunnelIfaceName(t.ID, baseTrans)
		irStopSb.WriteString(fmt.Sprintf("ip link del %s 2>/dev/null || true\n", iface))
		frStopSb.WriteString(fmt.Sprintf("ip link del %s 2>/dev/null || true\n", iface))
	}

	extraSysctl := ""
	if spec.IsTun {
		extraSysctl = "\nmodprobe tun 2>/dev/null || true\nsysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true"
	}

	makeEZ := func(cfgJSON, prepSh, stopSh, sideRole string) string {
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
		return fmt.Sprintf(`set -e
BIN=$(command -v eztunnel 2>/dev/null || true)
[ -z "$BIN" ] && [ -x /usr/local/bin/eztunnel ] && BIN="/usr/local/bin/eztunnel"
[ -n "$BIN" ] || { echo "EZTunnel binary (eztunnel) not installed! Run Setup -> Install Static Bundle (or install EZTunnel) first." >&2; exit 1; }
%s%s
%smkdir -p %s
%s%scat <<'MC_EZEOF' > %s
%sMC_EZEOF
chmod 600 %s
"$BIN" --config %s --check >/dev/null 2>&1 || { "$BIN" --config %s --check >&2 || true; exit 1; }
cat <<EOF > /etc/systemd/system/%s.service
[Unit]
Description=MControl EZTunnel %s #%d (%s)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=root
OOMScoreAdjust=-500
TasksMax=infinity
IPAccounting=yes
Environment=EZTUNNEL_CONTROL=%s
%sExecStart=$BIN --config %s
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
`, tunnelKernelSysctlTuning, extraSysctl, dualStackPrep, cfgDir, prepWrite, stopWrite, jsonPath, cfgJSON, jsonPath, jsonPath, jsonPath,
			unit, sideRole, t.ID, sanitizeSystemdDesc(t.Name), ctrlSock, prepUnitLine, jsonPath, stopUnitLine, unit, unit, unit, unit)
	}

	return makeEZ(iranJSON, irPrepSb.String(), irStopSb.String(), "Entry"), makeEZ(forJSON, frPrepSb.String(), frStopSb.String(), "Exit")
}
