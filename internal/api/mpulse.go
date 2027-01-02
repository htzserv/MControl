package api

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/htzserv/MControl/internal/db"
	"golang.org/x/crypto/blake2s"
)

// MPulse (https://github.com/htzserv/MPulse) integration.
//
// MPulse is MControl's native, exclusive tunnel engine: flat gaming ping, burst-loss recovery
// (Reed-Solomon FEC + Shadow Copy), TLS 1.3 stealth carrier, and a Linux kernel L3 / Mesh data plane
// with 8 deterministic /30 virtual IPs (replacing the legacy GRE / IP6GRE / IPIP / VXLAN modes).
//
// Production MPulse binaries are compiled with an exclusive guard key (MPULSE_GUARD_KEY) and refuse
// to start without a launch signature computed by MControl. The same secret must be injected into
// MControl at build time:
//
//	-X github.com/htzserv/MControl/internal/api.MPulseGuardSeed=<MPULSE_GUARD_KEY>

// MPulseGuardSeed is injected via -ldflags at release time (GitHub secret MPULSE_GUARD_KEY).
var MPulseGuardSeed = ""

var (
	mpulsePanelMu sync.RWMutex
	mpulsePanelID string
)

// rememberMPulsePanelID caches the panel instance ID so deploy paths that do not carry it still sign configs.
func rememberMPulsePanelID(pid string) {
	pid = strings.TrimSpace(pid)
	if pid == "" {
		return
	}
	mpulsePanelMu.Lock()
	mpulsePanelID = pid
	mpulsePanelMu.Unlock()
}

func cachedMPulsePanelID() string {
	mpulsePanelMu.RLock()
	defer mpulsePanelMu.RUnlock()
	return mpulsePanelID
}

// mpulseTransportSpec describes a normalized MPulse transport.
type mpulseTransportSpec struct {
	Transport string // canonical MPulse transport ID
	Kernel    bool   // pulse-l3 (MGRE / M6to4) / pulse-mesh (MXLAN)
	Force6to4 bool   // true when transport alias explicitly requests 6to4 (SIT + IP6GRE)
	UDPBased  bool   // UDP control channel (udp / udpmux / udpsmux / pulse-kcp / pulse-kcpmux / pulse-udp / udp-game / pulse-mesh)
	UDPOnly   bool   // raw UDP datagrams only (no TCP listener on entry: "udp")
	Direct    bool   // true for Iran->Foreign direct dial (pulse-mtls / MTLS)
}

// normalizeTunnelEngineAlias collapses UI sub-category aliases (mpulse_direct, mpulse_rev,
// backpack_direct, backpack_rev, eztunnel_direct, eztunnel_rev, wattun_direct, wattun_rev,
// backhaul_rev, rathole_rev, plus legacy mpulse_gaming, mpulse_mux, backhaul_mux) into the
// canonical DB engine name and returns an optional default preset.
func normalizeTunnelEngineAlias(raw string) (engine string, defaultPreset string) {
	eng := strings.ToLower(strings.TrimSpace(raw))
	switch eng {
	case "backhaul_mux", "backhaul_rev", "backhaul_direct":
		return "backhaul", ""
	case "rathole_rev", "rathole_direct":
		return "rathole", ""
	case "wattun_direct", "wattun_rev":
		return "wattun", ""
	case "backpack_direct", "backpack_rev":
		return "backpack", ""
	case "eztunnel_direct", "eztunnel_rev":
		return "eztunnel", ""
	case "mpulse_gaming":
		return "mpulse", "gaming"
	case "mpulse_direct", "mpulse_rev", "mpulse_mux":
		return "mpulse", ""
	default:
		return eng, ""
	}
}

func normalizeMPulseTransport(raw string) mpulseTransportSpec {
	base, _ := splitTransportIPMode(raw)
	s := strings.ToLower(strings.TrimSpace(base))
	forceDir := false
	forceRev := false
	if strings.HasSuffix(s, "-dir") && len(s) > 4 {
		forceDir = true
		s = strings.TrimSuffix(s, "-dir")
	} else if strings.HasSuffix(s, "-rev") && len(s) > 4 {
		switch s {
		case "mtls-rev", "tls-rev", "udp-rev", "reality-rev", "xhttps-rev", "xhttp-rev", "kcp-rev", "raw-rev":
			// Built-in canonical reverse aliases handled directly below.
		default:
			forceRev = true
			s = strings.TrimSuffix(s, "-rev")
		}
	}
	spec := mpulseTransportSpec{}
	switch s {
	case "", "raw", "hybrid", "mhybrid", "game", "gaming", "udp+tcp":
		spec.Transport = "hybrid"
	case "udp":
		spec.Transport = "udp"
		spec.UDPBased = true
		spec.UDPOnly = true
	case "udpmux", "udp-mux", "udp_mux":
		spec.Transport = "udpmux"
		spec.UDPBased = true
	case "udpsmux", "udp-smux", "udp_smux":
		spec.Transport = "udpsmux"
		spec.UDPBased = true
	case "udp-game", "udp_game", "udpgame", "udp-fec", "fec":
		spec.Transport = "udp-game"
		spec.UDPBased = true
	case "pulse-mtls", "pulse_mtls", "mtls", "direct-tls", "pulse-direct-tls":
		spec.Transport = "pulse-mtls"
		spec.Direct = true
	case "pulse-reality", "pulse_reality", "mreality", "reality", "reality-rev":
		spec.Transport = "pulse-reality"
	case "pulse-realitymux", "pulse_realitymux", "mreality-mux", "mrealitymux", "realitymux", "reality-mux":
		spec.Transport = "pulse-realitymux"
	case "pulse-xhttps", "pulse_xhttps", "mxhttps", "xhttps", "xhttps-rev":
		spec.Transport = "pulse-xhttps"
	case "pulse-xhttpsmux", "pulse_xhttpsmux", "mxhttps-mux", "mxhttpsmux", "xhttpsmux", "xhttps-mux":
		spec.Transport = "pulse-xhttpsmux"
	case "pulse-xhttp", "pulse_xhttp", "mxhttp", "xhttp", "xhttp-rev":
		spec.Transport = "pulse-xhttp"
	case "pulse-xhttpmux", "pulse_xhttpmux", "mxhttp-mux", "mxhttpmux", "xhttpmux", "xhttp-mux":
		spec.Transport = "pulse-xhttpmux"
	case "pulse-tls", "pulse_tls", "mtls-rev", "pulse-cloak", "pulse_cloak", "cloak", "tls-rev":
		spec.Transport = "pulse-tls"
	case "pulse-tlsmux", "pulse_tlsmux", "mtls-mux", "mtlsmux":
		spec.Transport = "pulse-tlsmux"
	case "pulse-kcp", "pulse_kcp", "mkcp", "kcp", "kcp-rev":
		spec.Transport = "pulse-kcp"
		spec.UDPBased = true
	case "pulse-kcpmux", "pulse_kcpmux", "mkcp-mux", "mkcpmux", "kcpmux", "kcp-mux":
		spec.Transport = "pulse-kcpmux"
		spec.UDPBased = true
	case "pulse-udp", "pulse_udp", "mudp", "udp-rev":
		spec.Transport = "pulse-udp"
		spec.UDPBased = true
	case "pulse-splice", "pulse_splice", "msplice", "splice", "zero-copy", "raw-rev":
		spec.Transport = "pulse-splice"
	case "tcp-direct", "tcp_direct", "tcp", "direct":
		spec.Transport = "tcp-direct"
	case "pulse-tcpmux", "pulse_tcpmux", "tcp-mux", "tcp_mux", "mtcp-mux", "mtcpmux", "tcpmux", "mux":
		spec.Transport = "pulse-tcpmux"
		spec.Direct = true
	case "tls-mux", "tls_mux", "tlsmux", "tls", "stealth":
		spec.Transport = "tls-mux"
	case "pulse-l3", "pulse_l3", "mgre", "l3", "gre", "ip6gre":
		spec.Transport = "pulse-l3"
		spec.Kernel = true
	case "pulse-6to4", "pulse_6to4", "m6to4", "6to4", "sit":
		spec.Transport = "pulse-l3"
		spec.Kernel = true
		spec.Force6to4 = true
	case "pulse-mesh", "pulse_mesh", "mxlan", "mvxlan", "mesh", "vxlan":
		spec.Transport = "pulse-mesh"
		spec.Kernel = true
		spec.UDPBased = true
	case "pulse-ipip", "pulse_ipip", "mipip", "ipip", "ip6tnl":
		spec.Transport = "pulse-ipip"
		spec.Kernel = true
	case "pulse-grpc", "pulse_grpc", "mgrpc", "grpc":
		spec.Transport = "pulse-grpc"
		spec.Direct = true
	case "pulse-ws", "pulse_ws", "mws", "ws", "wss", "wssmux", "wss-mux", "mwss-mux", "mwssmux":
		spec.Transport = "pulse-ws"
		spec.Direct = true
	case "pulse-stealth", "pulse_stealth", "mstealth", "obfs-tcp", "stealth-tcp":
		spec.Transport = "pulse-stealth"
		spec.Direct = true
	case "pulse-dns", "pulse_dns", "mdns", "dns", "udp-dns":
		spec.Transport = "pulse-dns"
		spec.Direct = true
		spec.UDPBased = true
	case "pulse-icmp", "pulse_icmp", "micmp", "icmp", "ping":
		spec.Transport = "pulse-icmp"
		spec.Direct = true
	default:
		spec.Transport = "hybrid"
	}
	if !spec.Kernel {
		if forceDir {
			spec.Direct = true
		} else if forceRev {
			spec.Direct = false
		}
	}
	return spec
}

func mpulseIsKernelTransport(raw string) bool {
	return normalizeMPulseTransport(raw).Kernel
}

func mpulseIsUDPOnly(raw string) bool {
	return normalizeMPulseTransport(raw).UDPOnly
}

func mpulseHasIranControlPort(raw string) bool {
	spec := normalizeMPulseTransport(raw)
	return spec.Transport != "pulse-l3" && spec.Transport != "pulse-ipip" && spec.Transport != "pulse-icmp" && !spec.Direct
}

func mpulseIsDirect(t *db.Tunnel) bool {
	if t == nil {
		return false
	}
	return normalizeMPulseTransport(t.Transport).Direct
}

func mpulseBaseNeedsForeignFirst(tr string) bool {
	return normalizeMPulseTransport(tr).Direct
}

// mpulseProfileFor maps MControl presets to MPulse performance profiles.
func mpulseProfileFor(preset string, spec mpulseTransportSpec) string {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "gaming", "game", "low_latency", "competitive":
		return "gaming"
	case "stealth", "antidpi", "anti-dpi", "dpi":
		return "stealth"
	case "balanced", "many_users", "streaming", "max_capacity", "max_speed", "eco", "high_speed":
		return "balanced"
	}
	switch spec.Transport {
	case "tls-mux", "pulse-mtls", "pulse-tlsmux", "pulse-reality", "pulse-realitymux", "pulse-xhttps", "pulse-xhttpsmux", "pulse-tls", "pulse-grpc", "pulse-ws", "pulse-stealth", "pulse-dns", "pulse-icmp":
		return "stealth"
	case "tcp-direct", "tcp-mux", "pulse-tcpmux", "pulse-splice", "pulse-xhttp", "pulse-xhttpmux":
		return "balanced"
	}
	return "gaming"
}

// deriveMPulseToken returns a deterministic 64-hex shared secret so Iran (entry) and Foreign (exit)
// always derive exactly the same wire key from the tunnel token.
func deriveMPulseToken(token string, tunnelID int64) string {
	sum := sha256.Sum256([]byte("mc-mpulse-key-v1:" + strings.TrimSpace(token) + ":" + strconv.FormatInt(tunnelID, 10)))
	return hex.EncodeToString(sum[:])
}

// mpulseStatsPort returns the loopback telemetry port (127.0.0.1:<port>/stats) of a tunnel.
// Uses loopback ports 17000..17999 for local telemetry.
func mpulseStatsPort(id int64) int {
	return 17000 + int(id%1000)
}

// mpulseFirstExitVIP reproduces MPulse's deterministic DeriveVirtualIPs(token, 1)[0].ExitIP
// so Smart Tunnel, MSmart Benchmark, and Auto-Healer probe Pulse-L3 / Pulse-Mesh directly
// across the kernel tunnel interface instead of failing on 127.0.0.1.
func mpulseFirstExitVIP(rawToken string, tunnelID int64) string {
	tok := deriveMPulseToken(rawToken, tunnelID)
	seed := blake2s.Sum256([]byte("mpulse-vip8-v1|" + strings.TrimSpace(tok)))
	var in [36]byte
	copy(in[0:32], seed[:])
	binary.BigEndian.PutUint32(in[32:36], 0)
	h := blake2s.Sum256(in[:])
	o1 := byte(10)
	o2 := 64 + (h[0] % 160)
	o3 := 1 + (h[1] % 253)
	o4 := (h[2] & 0xFC)
	return fmt.Sprintf("%d.%d.%d.%d", o1, o2, o3, o4+2)
}

// mpulseIfaceName reproduces MPulse's DeriveIfaceName for ephemeral cleanup & diagnostics.
func mpulseIfaceName(rawToken string, tunnelID int64, transport string) string {
	tok := deriveMPulseToken(rawToken, tunnelID)
	norm := normalizeMPulseTransport(transport).Transport
	h := blake2s.Sum256([]byte("mpulse-if-v1|" + norm + "|" + strings.TrimSpace(tok)))
	prefix := "mpl3_"
	switch norm {
	case "pulse-mesh":
		prefix = "mpmsh_"
	case "pulse-ipip":
		prefix = "mpip_"
	}
	return prefix + hex.EncodeToString(h[:3])
}

// mpulseSITIfaceName reproduces MPulse's DeriveSITIfaceName for 6to4 cleanup & diagnostics.
func mpulseSITIfaceName(rawToken string, tunnelID int64) string {
	tok := deriveMPulseToken(rawToken, tunnelID)
	h := blake2s.Sum256([]byte("mpulse-sit-if-v1|" + strings.TrimSpace(tok)))
	return "mps6_" + hex.EncodeToString(h[:3])
}

// mpulseDeriveIPsecPort matches MPulse v1.7.1's deterministic ESP-in-UDP port derivation
// (kernel_ipsec_linux.go:ipsecPort), avoiding collisions with vxlan_port on pulse-mesh.
func mpulseDeriveIPsecPort(token, transport string, vxlanPort int) int {
	h := blake2s.Sum256([]byte("mpulse-v2|" + strings.TrimSpace(MPulseGuardSeed) + "|ipsec-port|" + transport + "|" + strings.TrimSpace(token)))
	p := 20000 + int(binary.BigEndian.Uint16(h[:2]))%20000
	if transport == "pulse-mesh" && p == vxlanPort {
		p = 20000 + (p-20000+1)%20000
	}
	return p
}

// mpulseIPsecCleanupScript builds an idempotent ExecStopPost cleanup snippet for MPulse v1.7.1
// kernel IPsec ESP policies and states so OOM or SIGKILL crashes never leave blocking XFRM rules.
func mpulseIPsecCleanupScript(token, transport, side, localIP, remoteIP string, vxlanPort int) string {
	if net.ParseIP(localIP) == nil || net.ParseIP(remoteIP) == nil {
		return ""
	}
	outLabel, inLabel := "entry-to-exit", "exit-to-entry"
	if side == "exit" {
		outLabel, inLabel = inLabel, outLabel
	}
	type dirSpec struct {
		src, dst, dir, label string
	}
	dirs := []dirSpec{
		{localIP, remoteIP, "out", outLabel},
		{remoteIP, localIP, "in", inLabel},
	}
	var sb strings.Builder
	for _, d := range dirs {
		s := blake2s.Sum256([]byte("mpulse-esp|spi|" + d.label + "|" + transport + "|" + token))
		spi := binary.BigEndian.Uint32(s[:4])%0x7fffffff + 0x10000
		spiHex := "0x" + strconv.FormatUint(uint64(spi), 16)
		bits := "/32"
		if strings.Contains(d.src, ":") {
			bits = "/128"
		}
		sel := fmt.Sprintf("src %s%s dst %s%s proto gre", d.src, bits, d.dst, bits)
		if transport == "pulse-mesh" {
			sel = fmt.Sprintf("src %s%s dst %s%s proto udp dport %d", d.src, bits, d.dst, bits, vxlanPort)
		} else if transport == "pulse-ipip" {
			proto := "4"
			if strings.Contains(d.src, ":") {
				proto = "41"
			}
			sel = fmt.Sprintf("src %s%s dst %s%s proto %s", d.src, bits, d.dst, bits, proto)
		}
		fmt.Fprintf(&sb, "ip xfrm policy delete %s dir %s 2>/dev/null || true\n", sel, d.dir)
		fmt.Fprintf(&sb, "ip xfrm state delete src %s dst %s proto esp spi %s 2>/dev/null || true\n", d.src, d.dst, spiHex)
	}
	return sb.String()
}

func mpulseConfigPath(cfgDir, unit string) string {
	return fmt.Sprintf("%s/%s.mpulse.json", cfgDir, unit)
}

// computeMPulseLaunchSig reproduces mpulse.ComputeLaunchSig (BLAKE2s-256 MControl launch proof).
func computeMPulseLaunchSig(seed, panelID, token, side, transport string) string {
	h, _ := blake2s.New256(nil)
	_, _ = h.Write([]byte("mpulse-mc-guard-v1|"))
	_, _ = h.Write([]byte(strings.TrimSpace(seed)))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(strings.TrimSpace(panelID)))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(strings.TrimSpace(token)))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(side))))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(transport))
	return hex.EncodeToString(h.Sum(nil))
}

func mpulseIPForFamily(srv *db.Server, v6 bool, fallbackV4 string) string {
	if v6 && srv != nil && strings.Contains(srv.IPv6, ":") && srv.IPv6 != "N/A" {
		return strings.TrimSpace(srv.IPv6)
	}
	return strings.TrimSpace(fallbackV4)
}

func buildMPulseDeployScripts(t *db.Tunnel, iran, foreign *db.Server, ports []int, unit, cfgDir, baseTrans, ipMode, iranV4, forV4, iranAddr, forAddr, bindWild, dualStackPrep string, iranHasV6, forHasV6 bool, panelID string) (string, string) {
	var ex backhaulExtraOpts
	if strings.TrimSpace(t.ExtraJSON) != "" {
		_ = json.Unmarshal([]byte(t.ExtraJSON), &ex)
	}
	spec := normalizeMPulseTransport(baseTrans)
	profile := mpulseProfileFor(ex.Preset, spec)
	token := deriveMPulseToken(t.Token, t.ID)
	tag := fmt.Sprintf("mc_tun_%d", t.ID)
	jsonPath := mpulseConfigPath(cfgDir, unit)
	statsPort := mpulseStatsPort(t.ID)

	pid := strings.TrimSpace(panelID)
	if pid == "" {
		pid = cachedMPulsePanelID()
	}
	if pid == "" {
		pid = "mcontrol-panel"
	}
	seed := strings.TrimSpace(MPulseGuardSeed)

	// Deduplicated, validated forwarded ports.
	var portList []int
	seenP := map[int]bool{}
	for _, p := range ports {
		if p > 0 && p <= 65535 && !seenP[p] {
			seenP[p] = true
			portList = append(portList, p)
		}
	}

	baseCfg := func(side string) map[string]any {
		cfg := map[string]any{
			"side":       side,
			"transport":  spec.Transport,
			"profile":    profile,
			"token":      token,
			"stats_port": statsPort,
			"dscp":       -1, // disable forced DSCP EF (0xB8) marking so ISP QoS policers never drop/reset flows
		}
		if ex.MTU >= 900 && ex.MTU <= 1500 {
			cfg["mtu"] = ex.MTU
		}
		if seed != "" && pid != "" {
			cfg["mc_panel"] = pid
			cfg["mc_sig"] = computeMPulseLaunchSig(seed, pid, token, side, spec.Transport)
		}
		return cfg
	}

	entryCfg := baseCfg("entry")
	exitCfg := baseCfg("exit")

	// MPulse v1.7.1 requires an explicit exit allow-list in BOTH kernel and userspace modes
	// (older v1.6.x binaries ignore unknown JSON fields, keeping full backward compatibility).
	if len(portList) > 0 {
		exitCfg["allow_ports"] = portList
	} else {
		exitCfg["allow_all_ports"] = true
	}

	// Pure kernel GRE / 6to4 / VXLAN by default (no forced IPsec ESP-in-UDP that breaks 1:1 NAT & UDP-filtered links).
	// IPsec ESP is opt-in only when ex.KernelEncrypt is explicitly true.
	kernelEnc := ex.KernelEncrypt != nil && *ex.KernelEncrypt
	is6to4Kernel := false
	useV6Kernel := false
	vxlanPort := 4789
	ipsecPort := 0
	irKernelIP := ""
	frKernelIP := ""

	if spec.Kernel {
		// Kernel data plane (GRE / 6to4 SIT+IP6GRE / VXLAN) with 8 auto virtual IPs.
		is6to4Kernel = spec.Transport == "pulse-l3" && (spec.Force6to4 || ipMode == "6to4")
		useV6Kernel = !is6to4Kernel && (ipMode == "v6" || ipMode == "6to6") && iranHasV6 && forHasV6
		modeStr := "v4"
		if is6to4Kernel {
			modeStr = "6to4"
		} else if useV6Kernel {
			modeStr = "v6"
		}
		irKernelIP = mpulseIPForFamily(iran, useV6Kernel, iranV4)
		frKernelIP = mpulseIPForFamily(foreign, useV6Kernel, forV4)
		entryCfg["ip_mode"] = modeStr
		exitCfg["ip_mode"] = modeStr
		entryCfg["remote_addr"] = frKernelIP
		exitCfg["remote_addr"] = irKernelIP
		if net.ParseIP(irKernelIP) != nil {
			entryCfg["local_addr"] = irKernelIP
		}
		if net.ParseIP(frKernelIP) != nil {
			exitCfg["local_addr"] = frKernelIP
		}
		entryCfg["ports"] = portList
		entryCfg["forward_udp"] = true
		if spec.Transport == "pulse-mesh" {
			if t.TunnelPort > 0 && t.TunnelPort <= 65535 {
				vxlanPort = t.TunnelPort
			}
			entryCfg["vxlan_port"] = vxlanPort
			exitCfg["vxlan_port"] = vxlanPort
		}
		if !kernelEnc {
			entryCfg["kernel_encrypt"] = false
			exitCfg["kernel_encrypt"] = false
		} else {
			entryCfg["kernel_encrypt"] = true
			exitCfg["kernel_encrypt"] = true
			if !useV6Kernel {
				ipsecPort = mpulseDeriveIPsecPort(token, spec.Transport, vxlanPort)
				entryCfg["ipsec_port"] = ipsecPort
				exitCfg["ipsec_port"] = ipsecPort
			}
		}
	} else {
		listenWild := strings.Trim(strings.TrimSpace(bindWild), "[]")
		if listenWild == "" {
			listenWild = "0.0.0.0"
		}
		if spec.UDPOnly {
			// MPulse v1.7.1 "udp" transport forwards UDP datagrams only; omit "ports" so TCPPorts stays empty.
			entryCfg["udp_ports"] = portList
			entryCfg["forward_udp"] = true
		} else {
			entryCfg["ports"] = portList
			entryCfg["forward_udp"] = true
		}
		// Empty bind_host binds dual-stack wildcard ":port" with IPV6_V6ONLY=0 so both IPv4 and IPv6 users connect cleanly.
		entryCfg["bind_host"] = ""
		exitCfg["target_host"] = "127.0.0.1"
		if spec.Direct {
			// Direct Mode (MTLS / MGRPC / MWS / MStealth / MDNS / MICMP): Iran (Entry=client) dials Foreign (Exit=server)
			entryCfg["role"] = "client"
			exitCfg["role"] = "server"
			if spec.Transport == "pulse-icmp" {
				frHost := strings.Trim(strings.TrimSpace(forAddr), "[]")
				entryCfg["remote_addr"] = frHost
				if strings.Contains(frHost, ":") || ipMode == "v6" {
					exitCfg["listen_addr"] = "::"
				} else {
					exitCfg["listen_addr"] = "0.0.0.0"
				}
			} else {
				entryCfg["remote_addr"] = formatHostPort(forAddr, t.TunnelPort)
				exitCfg["listen_addr"] = formatHostPort(listenWild, t.TunnelPort)
			}
		} else {
			// Reverse Mode: Foreign (Exit=client) dials Iran (Entry=server)
			entryCfg["role"] = "server"
			exitCfg["role"] = "client"
			if spec.Transport == "pulse-icmp" {
				irHost := strings.Trim(strings.TrimSpace(iranAddr), "[]")
				exitCfg["remote_addr"] = irHost
				if strings.Contains(irHost, ":") || ipMode == "v6" {
					entryCfg["listen_addr"] = "::"
				} else {
					entryCfg["listen_addr"] = "0.0.0.0"
				}
			} else {
				entryCfg["listen_addr"] = formatHostPort(listenWild, t.TunnelPort)
				exitCfg["remote_addr"] = formatHostPort(iranAddr, t.TunnelPort)
			}
		}
		if ipMode == "v46" && forHasV6 {
			exitCfg["target_host"] = "::1"
		}
		needsSNI := spec.Transport == "pulse-mtls" || spec.Transport == "pulse-reality" || spec.Transport == "pulse-realitymux" || spec.Transport == "pulse-xhttps" || spec.Transport == "pulse-xhttpsmux" || spec.Transport == "pulse-xhttp" || spec.Transport == "pulse-xhttpmux" || spec.Transport == "pulse-tls" || spec.Transport == "pulse-tlsmux" || spec.Transport == "tls-mux" || spec.Transport == "pulse-grpc" || spec.Transport == "pulse-ws"
		if needsSNI || spec.Transport == "tcp-mux" || spec.Transport == "hybrid" {
			sni := strings.TrimSpace(ex.SNI)
			if sni == "" && needsSNI {
				sni = pickCleanAntiDPISNI(fmt.Sprintf("%d:%s", t.ID, t.Token))
			}
			if sni != "" {
				entryCfg["sni"] = sni
				exitCfg["sni"] = sni
			}
		}
		if spec.Transport == "pulse-xhttps" || spec.Transport == "pulse-xhttpsmux" || spec.Transport == "pulse-xhttp" || spec.Transport == "pulse-xhttpmux" {
			xp := strings.TrimSpace(ex.XHTTPPath)
			if xp == "" {
				xp = "/api/v1/stream"
			}
			entryCfg["xhttp_path"] = xp
			exitCfg["xhttp_path"] = xp
		}
		if needsSNI {
			if fb := strings.TrimSpace(ex.FallbackAddr); fb != "" {
				if _, _, err := net.SplitHostPort(fb); err == nil {
					if spec.Direct {
						exitCfg["fallback_addr"] = fb
					} else {
						entryCfg["fallback_addr"] = fb
					}
				}
			} else if (spec.Transport == "pulse-mtls" || spec.Transport == "pulse-reality" || spec.Transport == "pulse-realitymux" || spec.Transport == "pulse-xhttps" || spec.Transport == "pulse-xhttpsmux" || spec.Transport == "pulse-tls" || spec.Transport == "pulse-tlsmux" || spec.Transport == "tls-mux") && entryCfg["sni"] != nil {
				if sniStr, ok := entryCfg["sni"].(string); ok && sniStr != "" {
					if spec.Direct {
						exitCfg["fallback_addr"] = net.JoinHostPort(sniStr, "443")
					} else {
						entryCfg["fallback_addr"] = net.JoinHostPort(sniStr, "443")
					}
				}
			}
		}
		// MPulse v2.0.0 options — always pick strongest Chrome uTLS browser fingerprint by default
		fp := strings.TrimSpace(ex.UTLSFingerprint)
		if fp == "" || strings.EqualFold(fp, "auto") {
			fp = "chrome"
		}
		entryCfg["tls_fingerprint"] = fp
		exitCfg["tls_fingerprint"] = fp
		// Never force tls_fragment unless explicitly enabled (prevents handshake stalls & middlebox drops)
		tlsFrag := ex.TLSFragment != nil && *ex.TLSFragment
		entryCfg["tls_fragment"] = tlsFrag
		exitCfg["tls_fragment"] = tlsFrag
		if ex.ProxyProtocol {
			entryCfg["proxy_protocol"] = true
			exitCfg["proxy_protocol"] = true
		}
		if ex.RateLimitMbps > 0 {
			entryCfg["pacing_rate_mbps"] = ex.RateLimitMbps
			exitCfg["pacing_rate_mbps"] = ex.RateLimitMbps
		}
		if spec.Transport == "pulse-ws" {
			wp := strings.TrimSpace(ex.WSPath)
			if wp == "" {
				wp = "/ws"
			}
			entryCfg["ws_path"] = wp
			exitCfg["ws_path"] = wp
			if ex.WSPlainHTTP {
				entryCfg["ws_plain_http"] = true
				exitCfg["ws_plain_http"] = true
			}
		}
		if spec.Transport == "pulse-grpc" {
			gs := strings.TrimSpace(ex.GRPCServiceName)
			if gs == "" {
				gs = "PulseStream"
			}
			entryCfg["grpc_service"] = gs
			exitCfg["grpc_service"] = gs
		}
		if spec.Transport == "pulse-dns" {
			dd := strings.TrimSpace(ex.DNSDomain)
			if dd == "" {
				dd = "cdn-edge.net"
			}
			entryCfg["dns_domain"] = dd
			exitCfg["dns_domain"] = dd
		}
	}

	entryJSONBytes, _ := json.MarshalIndent(entryCfg, "", "  ")
	exitJSONBytes, _ := json.MarshalIndent(exitCfg, "", "  ")
	entryJSON := string(entryJSONBytes) + "\n"
	exitJSON := string(exitJSONBytes) + "\n"

	cleanFilterRules := fmt.Sprintf(`(
  flock -w 10 200 2>/dev/null || true
  for ipt in iptables ip6tables; do
    command -v "$ipt" >/dev/null 2>&1 || continue
    if "$ipt"-save -t filter 2>/dev/null | grep -qE "%[1]s([^0-9]|$)"; then
      "$ipt"-save -c -t filter 2>/dev/null | grep -vE "%[1]s([^0-9]|$)" | "$ipt"-restore -c -w 5 -T filter 2>/dev/null || "$ipt"-save -c -t filter 2>/dev/null | grep -vE "%[1]s([^0-9]|$)" | "$ipt"-restore -c -w 5 2>/dev/null || true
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

	entryPrep := ""
	entryStop := ""
	exitPrep := ""
	exitStop := ""
	if !spec.Kernel {
		var epSb strings.Builder
		epSb.WriteString(cleanFilterRules)
		icmpOpen := fmt.Sprintf(`(
  flock -w 10 200 2>/dev/null || true
  iptables -w 5 -C INPUT -p icmp -m comment --comment %[1]s -j ACCEPT 2>/dev/null || iptables -w 5 -I INPUT -p icmp -m comment --comment %[1]s -j ACCEPT 2>/dev/null || true
  ip6tables -w 5 -C INPUT -p ipv6-icmp -m comment --comment %[1]s -j ACCEPT 2>/dev/null || ip6tables -w 5 -I INPUT -p ipv6-icmp -m comment --comment %[1]s -j ACCEPT 2>/dev/null || true
) 200>/run/mc-ipt.lock
`, tag)
		if !spec.Direct {
			if spec.Transport == "pulse-icmp" {
				epSb.WriteString(icmpOpen)
			} else {
				if !spec.UDPOnly {
					epSb.WriteString(openPortRule("tcp", t.TunnelPort))
				}
				epSb.WriteString(openPortRule("udp", t.TunnelPort))
			}
		} else if spec.Transport == "pulse-icmp" {
			exitPrep = cleanFilterRules + icmpOpen
			exitStop = cleanFilterRules
		} else {
			if !spec.UDPOnly {
				exitPrep = cleanFilterRules + openPortRule("tcp", t.TunnelPort) + openPortRule("udp", t.TunnelPort)
			} else {
				exitPrep = cleanFilterRules + openPortRule("udp", t.TunnelPort)
			}
			exitStop = cleanFilterRules
		}
		for _, p := range portList {
			if !spec.UDPOnly {
				epSb.WriteString(openPortRule("tcp", p))
			}
			epSb.WriteString(openPortRule("udp", p))
		}
		entryPrep = epSb.String()
		entryStop = cleanFilterRules
	} else {
		var kOpen strings.Builder
		if spec.Transport == "pulse-mesh" {
			kOpen.WriteString(openPortRule("udp", vxlanPort))
		} else if spec.Transport == "pulse-ipip" {
			fmt.Fprintf(&kOpen, `(
  flock -w 10 200 2>/dev/null || true
  iptables -w 5 -C INPUT -p 4 -m comment --comment %[1]s -j ACCEPT 2>/dev/null || iptables -w 5 -I INPUT -p 4 -m comment --comment %[1]s -j ACCEPT 2>/dev/null || true
  ip6tables -w 5 -C INPUT -p 4 -m comment --comment %[1]s -j ACCEPT 2>/dev/null || ip6tables -w 5 -I INPUT -p 4 -m comment --comment %[1]s -j ACCEPT 2>/dev/null || true
  ip6tables -w 5 -C INPUT -p 41 -m comment --comment %[1]s -j ACCEPT 2>/dev/null || ip6tables -w 5 -I INPUT -p 41 -m comment --comment %[1]s -j ACCEPT 2>/dev/null || true
) 200>/run/mc-ipt.lock
`, tag)
		} else if is6to4Kernel {
			fmt.Fprintf(&kOpen, `(
  flock -w 10 200 2>/dev/null || true
  iptables -w 5 -C INPUT -p 41 -m comment --comment %[1]s -j ACCEPT 2>/dev/null || iptables -w 5 -I INPUT -p 41 -m comment --comment %[1]s -j ACCEPT 2>/dev/null || true
  ip6tables -w 5 -C INPUT -p 47 -m comment --comment %[1]s -j ACCEPT 2>/dev/null || ip6tables -w 5 -I INPUT -p 47 -m comment --comment %[1]s -j ACCEPT 2>/dev/null || true
) 200>/run/mc-ipt.lock
`, tag)
		} else {
			fmt.Fprintf(&kOpen, `(
  flock -w 10 200 2>/dev/null || true
  iptables -w 5 -C INPUT -p gre -m comment --comment %[1]s -j ACCEPT 2>/dev/null || iptables -w 5 -I INPUT -p gre -m comment --comment %[1]s -j ACCEPT 2>/dev/null || true
  ip6tables -w 5 -C INPUT -p 47 -m comment --comment %[1]s -j ACCEPT 2>/dev/null || ip6tables -w 5 -I INPUT -p 47 -m comment --comment %[1]s -j ACCEPT 2>/dev/null || true
) 200>/run/mc-ipt.lock
`, tag)
		}
		if kernelEnc {
			if !useV6Kernel && ipsecPort > 0 {
				kOpen.WriteString(openPortRule("udp", ipsecPort))
			} else if useV6Kernel {
				fmt.Fprintf(&kOpen, `(
  flock -w 10 200 2>/dev/null || true
  ip6tables -w 5 -C INPUT -p 50 -m comment --comment %[1]s -j ACCEPT 2>/dev/null || ip6tables -w 5 -I INPUT -p 50 -m comment --comment %[1]s -j ACCEPT 2>/dev/null || true
) 200>/run/mc-ipt.lock
`, tag)
			}
		}
		mpIf := mpulseIfaceName(t.Token, t.ID, spec.Transport)
		ifaceStop := fmt.Sprintf("ip link del %[1]s 2>/dev/null || true\nip tunnel del %[1]s 2>/dev/null || true\nip -6 tunnel del %[1]s 2>/dev/null || true\n", mpIf)
		if is6to4Kernel {
			sitIf := mpulseSITIfaceName(t.Token, t.ID)
			ifaceStop += fmt.Sprintf("ip link del %[1]s 2>/dev/null || true\nip tunnel del %[1]s 2>/dev/null || true\n", sitIf)
		}
		// Always scrub any stale XFRM state/policy from older v2.0.2 kernel_encrypt=true runs.
		entryXfrmStop := mpulseIPsecCleanupScript(token, spec.Transport, "entry", irKernelIP, frKernelIP, vxlanPort)
		exitXfrmStop := mpulseIPsecCleanupScript(token, spec.Transport, "exit", frKernelIP, irKernelIP, vxlanPort)
		entryPrep = cleanFilterRules + entryXfrmStop + ifaceStop + kOpen.String()
		entryStop = cleanFilterRules + entryXfrmStop + ifaceStop
		exitPrep = cleanFilterRules + exitXfrmStop + ifaceStop + kOpen.String()
		exitStop = cleanFilterRules + exitXfrmStop + ifaceStop
	}

	makeMP := func(cfgJSON, prepSh, stopSh, sideRole string) string {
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
		bbrPrep := "modprobe tcp_bbr 2>/dev/null || true\nsysctl -w net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr net.core.rmem_max=16777216 net.core.wmem_max=16777216 >/dev/null 2>&1 || true"
		sysctl := tunnelKernelSysctlTuning + "\n" + bbrPrep
		natMTUPatch := ""
		if spec.Kernel {
			sysctl = "modprobe sit 2>/dev/null || true\nmodprobe ipip 2>/dev/null || true\nmodprobe ip_gre 2>/dev/null || true\nmodprobe ip6_tunnel 2>/dev/null || true\nmodprobe ip6_gre 2>/dev/null || true\nmodprobe vxlan 2>/dev/null || true\nmodprobe xfrm_user 2>/dev/null || true\nmodprobe esp4 2>/dev/null || true\nmodprobe esp6 2>/dev/null || true\n" + bbrPrep + "\nsysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.tcp_mtu_probing=1 >/dev/null 2>&1 || true"
			isV6Flag := "0"
			if useV6Kernel {
				isV6Flag = "1"
			}
			is6to4Flag := "0"
			if is6to4Kernel {
				is6to4Flag = "1"
			}
			kEncFlag := "0"
			if kernelEnc {
				kEncFlag = "1"
			}
			expMTU := 0
			if ex.MTU >= 900 && ex.MTU <= 1500 {
				expMTU = ex.MTU
			}
			// Runtime NAT local_addr & physical NIC MTU self-heal for kernel modes (GRE / 6to4 / VXLAN).
			// Safe because mc_sig does not cover local_addr, remote_addr, or mtu.
			natMTUPatch = fmt.Sprintf(`if command -v python3 >/dev/null 2>&1; then
  python3 - %s %s %s %d %s %s <<'MC_NAT_PY'
import json, re, subprocess, sys
path, tr, is_v6, exp_mtu, k_enc, is_6to4 = sys.argv[1], sys.argv[2], sys.argv[3] == "1", int(sys.argv[4]), sys.argv[5] == "1", sys.argv[6] == "1"
try:
    with open(path, "r") as f:
        cfg = json.load(f)
except Exception:
    sys.exit(0)
changed = False
remote = str(cfg.get("remote_addr") or "").strip()
local = str(cfg.get("local_addr") or "").strip()
def sh(args):
    return subprocess.run(args, capture_output=True, text=True).stdout
if remote:
    ip_flag = "-6" if is_v6 else "-4"
    rt = sh(["ip", ip_flag, "route", "get", remote])
    m_src = re.search(r"\bsrc\s+([^\s]+)", rt)
    m_dev = re.search(r"\bdev\s+([^\s]+)", rt)
    det_src = m_src.group(1) if m_src else ""
    det_dev = m_dev.group(1) if m_dev else ""
    if not is_v6:
        addrs = sh(["ip", "-4", "-o", "addr", "show"])
        local_ok = False
        if local:
            for ln in addrs.splitlines():
                parts = ln.split()
                if len(parts) >= 4 and parts[1] != "lo" and not parts[1].startswith(("mpl3_", "mpmsh_", "mps6_", "gre", "sit", "tun", "vxlan", "wg", "bp", "ez", "docker", "veth", "br-")):
                    if parts[3].split("/")[0] == local:
                        local_ok = True
                        break
        if not local_ok:
            if not det_src:
                m_s2 = re.search(r"\bsrc\s+([^\s]+)", sh(["ip", "-4", "route", "get", "1.1.1.1"]))
                det_src = m_s2.group(1) if m_s2 else ""
            if det_src and det_src != local:
                cfg["local_addr"] = det_src
                changed = True
    else:
        addrs6 = sh(["ip", "-6", "-o", "addr", "show", "to", local]) if local else ""
        if local and not addrs6.strip() and det_src and det_src != local:
            cfg["local_addr"] = det_src
            changed = True
    if exp_mtu <= 0 and det_dev:
        lnk = sh(["ip", "link", "show", "dev", det_dev])
        m_mtu = re.search(r"\bmtu\s+(\d+)", lnk)
        if m_mtu:
            nic_mtu = int(m_mtu.group(1))
            if tr == "pulse-mesh":
                overhead, cap = (82 if is_v6 else 62), (1360 if is_v6 else 1380)
            elif is_6to4:
                overhead, cap = 82, 1360
            elif is_v6:
                overhead, cap = 62, 1380
            else:
                overhead, cap = 42, 1400
            if k_enc:
                overhead += 80
                cap -= 80
            safe_mtu = max(900, min(cap, nic_mtu - overhead))
            cur_mtu = int(cfg.get("mtu") or 0)
            if cur_mtu <= 0 or cur_mtu > safe_mtu:
                cfg["mtu"] = safe_mtu
                changed = True
if changed:
    with open(path, "r+") as f:
        f.seek(0)
        json.dump(cfg, f, indent=2)
        f.write("\n")
        f.truncate()
MC_NAT_PY
fi
`, jsonPath, spec.Transport, isV6Flag, expMTU, kEncFlag, is6to4Flag)
		}
		return fmt.Sprintf(`set -e
BIN=$(command -v mpulse 2>/dev/null || true)
[ -z "$BIN" ] && [ -x /usr/local/bin/mpulse ] && BIN="/usr/local/bin/mpulse"
[ -n "$BIN" ] || { echo "MPulse binary (mpulse) not installed! Run Setup -> Install Static Bundle (or install MPulse) first." >&2; exit 1; }
%s
%smkdir -p %s
%s%scat <<'MC_MPEOF' > %s
%sMC_MPEOF
chmod 600 %s
%s"$BIN" -c %s -check >/dev/null 2>&1 || { "$BIN" -c %s -check >&2 || true; exit 1; }
cat <<EOF > /etc/systemd/system/%s.service
[Unit]
Description=MControl MPulse %s #%d (%s)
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
`, sysctl, dualStackPrep, cfgDir, prepWrite, stopWrite, jsonPath, cfgJSON, jsonPath, natMTUPatch, jsonPath, jsonPath,
			unit, sideRole, t.ID, sanitizeSystemdDesc(t.Name), prepUnitLine, jsonPath, stopUnitLine, unit, unit, unit, unit)
	}

	return makeMP(entryJSON, entryPrep, entryStop, "Entry"), makeMP(exitJSON, exitPrep, exitStop, "Exit")
}
