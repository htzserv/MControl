package api

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/htzserv/MControl/internal/db"
	"github.com/htzserv/MControl/internal/sshclient"
	"golang.org/x/crypto/blake2s"
)

// EZTunnel (https://github.com/B3hnamR/EZTunnel) integration helpers.
// MControl installs and runs official unmodified EZTunnel releases directly from B3hnamR/EZTunnel
// with strict JSON configuration validation (`eztunnel --config ... --check`) and live telemetry
// via EZTunnel's native EZTUNNEL_CONTROL UNIX socket.

const ezKeyAlphabet = "0123456789abcdefghjkmnpqrstvwxyz"

func ezKeyCheckSymbol(data24 string) byte {
	h, err := blake2s.New256(nil)
	if err != nil {
		return ezKeyAlphabet[0]
	}
	_, _ = h.Write([]byte("eztunnel tunnel key check\x00"))
	_, _ = h.Write([]byte(data24))
	sum := h.Sum(nil)
	return ezKeyAlphabet[sum[0]&31]
}

func formatEZKey25(s25 string) string {
	if len(s25) != 25 {
		return s25
	}
	return s25[0:5] + "-" + s25[5:10] + "-" + s25[10:15] + "-" + s25[15:20] + "-" + s25[20:25]
}

// parseValidEZTunnelKey checks whether raw is already a valid EZTunnel 25-symbol key
// (24 Crockford-like data symbols + 1 BLAKE2s-256 check symbol).
func parseValidEZTunnelKey(raw string) (string, bool) {
	var b strings.Builder
	b.Grow(25)
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '-' || c == ' ' || c == '\t' {
			continue
		}
		if c >= 'A' && c <= 'Z' {
			c = c - 'A' + 'a'
		}
		switch c {
		case 'o':
			c = '0'
		case 'i', 'l':
			c = '1'
		}
		if strings.IndexByte(ezKeyAlphabet, c) < 0 {
			return "", false
		}
		b.WriteByte(c)
	}
	s := b.String()
	if len(s) != 25 {
		return "", false
	}
	if s[24] != ezKeyCheckSymbol(s[:24]) {
		return "", false
	}
	return formatEZKey25(s), true
}

// deriveEZTunnelKey returns a spec-compliant EZTunnel tunnel_key (xxxxx-xxxxx-xxxxx-xxxxx-xxxxx).
// If token is already a valid EZTunnel key, it is preserved verbatim; otherwise a deterministic
// key with valid BLAKE2s-256 check symbol is derived so both servers always share the exact same secret.
func deriveEZTunnelKey(token string, tunnelID int64) string {
	if valid, ok := parseValidEZTunnelKey(strings.TrimSpace(token)); ok {
		return valid
	}
	seed := sha256.Sum256([]byte("mc-eztunnel-key-v1:" + strings.TrimSpace(token) + ":" + strconv.FormatInt(tunnelID, 10)))
	var data [24]byte
	for i := 0; i < 24; i++ {
		data[i] = ezKeyAlphabet[seed[i]&31]
	}
	dataStr := string(data[:])
	chk := ezKeyCheckSymbol(dataStr)
	return formatEZKey25(dataStr + string(chk))
}

type ezTransportSpec struct {
	Carrier      string // actual EZTunnel JSON transport: parallax, tcp, wss, xhttps, http2, grpc, https, reality, fec-raw, fec-udp, kcp, tcp6
	ParallaxMode string // "stream" or "packet" (when Carrier == "parallax")
	RawProfile   string // "tcp", "icmp", "gre", "ipip", "bip", "dns" (when Carrier == "fec-raw")
	Lookalike    string // "", "srtp", "dtls" (when Carrier == "fec-udp" or "kcp")
	ManyUsers    bool   // true for tcpmux/wssmux/wsmux aliases
	Direct       bool   // true when server_dials=true (Iran dials Foreign)
}

func normalizeEZTunnelTransport(raw string) ezTransportSpec {
	base, _ := splitTransportIPMode(raw)
	tr := strings.ToLower(strings.TrimSpace(base))
	if tr == "" || tr == "raw" {
		tr = "parallax-packet"
	}
	spec := ezTransportSpec{}
	if strings.HasSuffix(tr, "-direct") {
		spec.Direct = true
		tr = strings.TrimSuffix(tr, "-direct")
	}
	switch tr {
	case "parallax", "parallax-stream":
		spec.Carrier = "parallax"
		spec.ParallaxMode = "stream"
	case "parallax-packet", "parallax-fec", "parallaxmux":
		spec.Carrier = "parallax"
		spec.ParallaxMode = "packet"
	case "tcp":
		spec.Carrier = "tcp"
	case "tcpmux":
		spec.Carrier = "tcp"
		spec.ManyUsers = true
	case "tcp6":
		spec.Carrier = "tcp6"
	case "wss":
		spec.Carrier = "wss"
	case "wssmux":
		spec.Carrier = "wss"
		spec.ManyUsers = true
	case "ws":
		spec.Carrier = "ws"
	case "wsmux":
		spec.Carrier = "ws"
		spec.ManyUsers = true
	case "xhttps", "xhttpsmux":
		spec.Carrier = "xhttps"
	case "xhttp", "xhttpmux":
		spec.Carrier = "xhttp"
	case "http2", "h2", "h2mux":
		spec.Carrier = "http2"
	case "grpc", "grpcmux":
		spec.Carrier = "grpc"
	case "https":
		spec.Carrier = "https"
	case "http":
		spec.Carrier = "http"
	case "reality", "realitymux":
		spec.Carrier = "reality"
	case "icmp":
		spec.Carrier = "fec-raw"
		spec.RawProfile = "icmp"
		spec.Direct = false
	case "fec-raw", "fec-raw-tcp", "raw-tcp":
		spec.Carrier = "fec-raw"
		spec.RawProfile = "tcp"
		spec.Direct = false
	case "fec-raw-gre":
		spec.Carrier = "fec-raw"
		spec.RawProfile = "gre"
		spec.Direct = false
	case "fec-raw-ipip":
		spec.Carrier = "fec-raw"
		spec.RawProfile = "ipip"
		spec.Direct = false
	case "fec-raw-bip", "proto58":
		spec.Carrier = "fec-raw"
		spec.RawProfile = "bip"
		spec.Direct = false
	case "fec-raw-dns":
		spec.Carrier = "fec-raw"
		spec.RawProfile = "dns"
		spec.Direct = false
	case "fec-udp":
		spec.Carrier = "fec-udp"
	case "srtp":
		spec.Carrier = "fec-udp"
		spec.Lookalike = "srtp"
	case "dtls":
		spec.Carrier = "fec-udp"
		spec.Lookalike = "dtls"
	case "kcp", "kcpmux":
		spec.Carrier = "kcp"
	default:
		spec.Carrier = "parallax"
		spec.ParallaxMode = "packet"
	}
	return spec
}

func eztunnelIsRaw(raw string) bool {
	return normalizeEZTunnelTransport(raw).Carrier == "fec-raw"
}

func eztunnelIsUDPBased(raw string) bool {
	c := normalizeEZTunnelTransport(raw).Carrier
	return c == "fec-udp" || c == "kcp"
}

func eztunnelIsDirect(t *db.Tunnel) bool {
	if t == nil {
		return false
	}
	spec := normalizeEZTunnelTransport(t.Transport)
	if spec.Carrier == "fec-raw" {
		return false
	}
	if spec.Direct {
		return true
	}
	if strings.TrimSpace(t.ExtraJSON) != "" {
		var ex backhaulExtraOpts
		if json.Unmarshal([]byte(t.ExtraJSON), &ex) == nil && ex.EZServerDials {
			return true
		}
	}
	return false
}

func eztunnelBaseNeedsForeignFirst(trans string) bool {
	spec := normalizeEZTunnelTransport(trans)
	return spec.Direct && spec.Carrier != "fec-raw"
}

func eztunnelKnockPort(port int) int {
	if port+10000 <= 65535 {
		return port + 10000
	}
	if port-1000 >= 1 {
		return port - 1000
	}
	return port
}

func ezControlSockPath(tunnelID int64) string {
	return fmt.Sprintf("/run/mcontrol-eztun-%d.sock", tunnelID)
}

func ezCarrierUsesCertTLS(c string) bool {
	return c == "wss" || c == "https" || c == "xhttps" || c == "grpc" || c == "http2"
}

func ezCarrierUsesTLS(c string) bool {
	return ezCarrierUsesCertTLS(c) || c == "reality"
}

func ezCarrierUsesHTTP(c string) bool {
	return c == "http" || c == "https" || c == "ws" || c == "wss" || c == "xhttp" || c == "xhttps" || c == "grpc" || c == "http2"
}

func sanitizeEZRealitySite(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	s = strings.TrimSpace(s)
	if s == "" || !strings.Contains(s, ".") {
		return "www.cloudflare.com"
	}
	host := s
	if h, _, err := net.SplitHostPort(s); err == nil {
		host = h
	}
	if net.ParseIP(host) != nil {
		return "www.cloudflare.com"
	}
	return strings.ToLower(s)
}

func buildEZTunnelDeployScripts(t *db.Tunnel, iran, foreign *db.Server, ports []int, unit, cfgDir, baseTrans, ipMode, iranV4, forV4, iranAddr, forAddr, bindWild, dualStackPrep string, iranHasV6, forHasV6 bool) (string, string) {
	var ex backhaulExtraOpts
	if strings.TrimSpace(t.ExtraJSON) != "" {
		_ = json.Unmarshal([]byte(t.ExtraJSON), &ex)
	}
	spec := normalizeEZTunnelTransport(baseTrans)
	if ex.EZServerDials && spec.Carrier != "fec-raw" {
		spec.Direct = true
	}

	ezKey := deriveEZTunnelKey(t.Token, t.ID)
	tag := fmt.Sprintf("mc_tun_%d", t.ID)
	jsonPath := fmt.Sprintf("%s/%s.json", cfgDir, unit)
	sockPath := ezControlSockPath(t.ID)

	isRaw := spec.Carrier == "fec-raw"
	isPacketCarrier := isRaw || spec.Carrier == "fec-udp" || spec.Carrier == "kcp" || (spec.Carrier == "parallax" && spec.ParallaxMode == "packet")
	usesCertTLS := ezCarrierUsesCertTLS(spec.Carrier)
	usesTLS := ezCarrierUsesTLS(spec.Carrier)

	// Force IPv6 endpoints when transport is explicitly tcp6
	if spec.Carrier == "tcp6" && iranHasV6 && forHasV6 {
		iranAddr = iran.IPv6
		forAddr = foreign.IPv6
		bindWild = "[::]"
	}

	// Preset-tuned limits (low CPU/RAM footprint by default; EZTunnel benchmarks show worker_threads=1 uses ~60% less CPU)
	workerThreads := 1
	maxStreams := 2048
	maxStreamsPerIP := 1024
	maxConnections := 32
	streamWindow := 128
	hbSec := 10
	deadSec := 40
	connPool := 0
	connPoolMax := 0

	preset := strings.ToLower(strings.TrimSpace(ex.Preset))
	if preset == "" && spec.ManyUsers {
		preset = "many_users"
	}
	switch preset {
	case "eco":
		maxStreams, maxStreamsPerIP, maxConnections, streamWindow = 512, 512, 16, 64
		connPool, connPoolMax = 2, 4
	case "many_users":
		maxStreams, maxStreamsPerIP, maxConnections, streamWindow = 8192, 8192, 64, 128
		if isPacketCarrier {
			connPool, connPoolMax = 4, 8
		} else {
			connPool, connPoolMax = 9, 16
		}
	case "gaming":
		maxStreams, maxStreamsPerIP, maxConnections, streamWindow = 2048, 1024, 32, 64
		hbSec, deadSec = 5, 20
		if isPacketCarrier {
			workerThreads = 2
		}
	case "high_speed":
		maxStreams, maxStreamsPerIP, maxConnections, streamWindow = 4096, 2048, 48, 256
		if isPacketCarrier {
			workerThreads = 2
			connPool, connPoolMax = 4, 8
		} else {
			connPool, connPoolMax = 8, 16
		}
	}
	if isRaw {
		connPool, connPoolMax = 1, 1
	}

	// Map bind host on Iran & target host on Foreign
	mapBindHost := "0.0.0.0"
	if (ipMode == "v6" || ipMode == "v64" || ipMode == "6to6" || ipMode == "dual") && iranHasV6 {
		mapBindHost = "[::]"
	}
	targetHost := "127.0.0.1"
	if (ipMode == "v6" || ipMode == "v46" || ipMode == "6to6") && forHasV6 {
		targetHost = "[::1]"
	}

	mapsArr := make([]map[string]any, 0, len(ports)*2)
	seenP := map[int]bool{}
	for _, p := range ports {
		if p <= 0 || p > 65535 || seenP[p] {
			continue
		}
		seenP[p] = true
		mapsArr = append(mapsArr, map[string]any{
			"type":   "tcp",
			"bind":   fmt.Sprintf("%s:%d", mapBindHost, p),
			"target": fmt.Sprintf("%s:%d", targetHost, p),
		})
		if ex.EZForwardUDP {
			mapsArr = append(mapsArr, map[string]any{
				"type":   "udp",
				"bind":   fmt.Sprintf("%s:%d", mapBindHost, p),
				"target": fmt.Sprintf("%s:%d", targetHost, p),
			})
		}
	}

	// Listening bind wildcard for Foreign when Direct (server_dials=true)
	forListenWild := "0.0.0.0"
	if (ipMode == "v6" || ipMode == "6to6" || spec.Carrier == "tcp6") && forHasV6 {
		forListenWild = "[::]"
	}
	iranListenWild := bindWild
	if iranListenWild == "" {
		iranListenWild = "0.0.0.0"
	}

	var iranEndpoint, forEndpoint string
	if isRaw {
		iranEndpoint = fmt.Sprintf("0.0.0.0:%d", t.TunnelPort)
		forEndpoint = formatHostPort(iranV4, t.TunnelPort)
	} else if spec.Direct {
		// Direct: Iran dials Foreign, Foreign listens
		iranEndpoint = formatHostPort(forAddr, t.TunnelPort)
		forEndpoint = fmt.Sprintf("%s:%d", forListenWild, t.TunnelPort)
	} else {
		// Reverse (default): Iran listens, Foreign dials Iran
		iranEndpoint = fmt.Sprintf("%s:%d", iranListenWild, t.TunnelPort)
		forEndpoint = formatHostPort(iranAddr, t.TunnelPort)
	}

	sniClean := strings.TrimSpace(ex.SNI)
	if sniClean == "" && usesCertTLS {
		sniClean = pickCleanAntiDPISNI(fmt.Sprintf("%d:%s", t.ID, t.Token))
	}
	tlsProf := strings.ToLower(strings.TrimSpace(ex.EZTLSProfile))
	if tlsProf == "" {
		tlsProf = strings.ToLower(strings.TrimSpace(ex.UTLSFingerprint))
	}
	if tlsProf != "classic" {
		tlsProf = "chrome"
	}

	// Build shared carrier options helper (strictly obeying EZTunnel's #[serde(deny_unknown_fields)] & validation)
	applyCarrierOpts := func(entry map[string]any, isDialer bool, peerV4 string) {
		entry["transport"] = spec.Carrier
		if usesCertTLS {
			entry["tls_auto"] = true
			if isDialer {
				if sniClean != "" {
					entry["server_name"] = sniClean
				}
				if tlsProf == "chrome" {
					entry["tls_profile"] = "chrome"
				}
				if ex.TLSFragment != nil && *ex.TLSFragment {
					entry["tls_fragment"] = map[string]any{"enabled": true}
				}
			}
		} else if spec.Carrier == "reality" {
			site := sanitizeEZRealitySite(ex.RealityDest)
			if strings.TrimSpace(ex.RealityDest) == "" && strings.TrimSpace(ex.SNI) != "" {
				site = sanitizeEZRealitySite(ex.SNI)
			}
			entry["reality"] = map[string]any{"site": site}
			if isDialer {
				if tlsProf == "chrome" {
					entry["tls_profile"] = "chrome"
				}
				if ex.TLSFragment != nil && *ex.TLSFragment {
					entry["tls_fragment"] = map[string]any{"enabled": true}
				}
			}
		}

		if ezCarrierUsesHTTP(spec.Carrier) {
			if xp := strings.TrimSpace(ex.XHTTPPath); xp != "" && !strings.ContainsAny(xp, " \t\r\n?#\\") {
				if !strings.HasPrefix(xp, "/") {
					xp = "/" + xp
				}
				entry["http_path"] = xp
			}
		}
		if spec.Carrier == "xhttp" || spec.Carrier == "xhttps" {
			xobj := map[string]any{}
			if xm := strings.ToLower(strings.TrimSpace(ex.XHTTPMode)); xm == "auto" || xm == "stream-up" || xm == "packet-up" {
				xobj["mode"] = xm
			}
			if xh := strings.TrimSpace(ex.XHTTPHost); xh != "" && !strings.ContainsAny(xh, " \t\r\n/?#\\") {
				xobj["host"] = xh
			}
			if len(xobj) > 0 {
				entry["xhttp"] = xobj
			}
		}

		if spec.Carrier == "parallax" && spec.ParallaxMode == "packet" {
			lanes := ex.EZParallaxLanes
			if lanes < 2 || lanes > 8 {
				lanes = 3
			}
			entry["parallax"] = map[string]any{
				"mode":  "packet",
				"lanes": lanes,
			}
			pMax := ex.EZParityMax
			if pMax < 1 || pMax > 4 {
				pMax = 4
			}
			fecObj := map[string]any{
				"sndwnd":     2048,
				"rcvwnd":     2048,
				"parity_max": pMax,
			}
			if ex.MTU >= 512 && ex.MTU <= 1500 {
				fecObj["mtu"] = ex.MTU
			}
			entry["fec"] = fecObj
		}

		if spec.Carrier == "fec-udp" {
			pMax := ex.EZParityMax
			if pMax < 1 || pMax > 4 {
				pMax = 4
			}
			fecObj := map[string]any{
				"sndwnd":        2048,
				"rcvwnd":        2048,
				"parity_max":    pMax,
				"mtu_discovery": true,
			}
			if ex.MTU >= 512 && ex.MTU <= 1500 {
				fecObj["mtu"] = ex.MTU
			}
			if spec.Lookalike != "" {
				fecObj["lookalike"] = spec.Lookalike
				fecObj["knock"] = false
			}
			if preset == "gaming" {
				fecObj["profile"] = "gaming"
				fecObj["sndwnd"] = 1024
				fecObj["rcvwnd"] = 1024
			}
			entry["fec"] = fecObj
		}

		if spec.Carrier == "kcp" {
			kobj := map[string]any{
				"mtu_discovery": true,
			}
			if ex.MTU >= 512 && ex.MTU <= 1500 {
				kobj["mtu"] = ex.MTU
			}
			entry["kcp"] = kobj
		}

		if isRaw {
			pMax := ex.EZParityMax
			if pMax < 1 || pMax > 4 {
				pMax = 4
			}
			fecObj := map[string]any{
				"sndwnd":     2048,
				"rcvwnd":     2048,
				"parity_max": pMax,
			}
			if preset == "gaming" {
				fecObj["profile"] = "gaming"
				fecObj["sndwnd"] = 1024
				fecObj["rcvwnd"] = 1024
			}
			if ex.MTU >= 512 && ex.MTU <= 1500 {
				fecObj["mtu"] = ex.MTU
			}
			entry["fec"] = fecObj
			entry["raw"] = map[string]any{
				"profile":       spec.RawProfile,
				"peer_ip":       peerV4,
				"l4_port":       t.TunnelPort,
				"kernel_filter": true,
			}
			entry["connection_pool"] = 1
			entry["connection_pool_max"] = 1
		} else if isDialer && connPool > 0 {
			entry["connection_pool"] = connPool
			if connPoolMax >= connPool {
				entry["connection_pool_max"] = connPoolMax
			}
		}
	}

	iranListener := map[string]any{
		"addr": iranEndpoint,
		"maps": mapsArr,
	}
	applyCarrierOpts(iranListener, spec.Direct, forV4)

	forPath := map[string]any{
		"addr": forEndpoint,
	}
	applyCarrierOpts(forPath, !spec.Direct, iranV4)

	baseCfg := func(mode string) map[string]any {
		cfg := map[string]any{
			"mode":               mode,
			"tunnel_key":         ezKey,
			"wire_version":       3,
			"worker_threads":     workerThreads,
			"stats_interval_sec": 0,
			"tcp_congestion":     "bbr",
			"stream_early_data":  true,
			"memory_budget_mb":   0,
			"heartbeat_sec":      hbSec,
			"dead_timeout_sec":   deadSec,
			"max_streams":        maxStreams,
			"max_connections":    maxConnections,
			"stream_window":      streamWindow,
		}
		if spec.Direct && !isRaw {
			cfg["server_dials"] = true
		}
		return cfg
	}

	irCfg := baseCfg("server")
	irCfg["max_streams_per_ip"] = maxStreamsPerIP
	irCfg["listeners"] = []map[string]any{iranListener}
	if ex.RateLimitMbps > 0 {
		irCfg["speed_limit"] = map[string]any{
			"download_mbps": float64(ex.RateLimitMbps),
			"upload_mbps":   float64(ex.RateLimitMbps),
		}
	}

	frCfg := baseCfg("client")
	frCfg["paths"] = []map[string]any{forPath}
	frCfg["allowed_targets"] = []string{"127.0.0.1:*", "[::1]:*"}

	irJSONBytes, _ := json.MarshalIndent(irCfg, "", "  ")
	frJSONBytes, _ := json.MarshalIndent(frCfg, "", "  ")
	irJSON := string(irJSONBytes) + "\n"
	frJSON := string(frJSONBytes) + "\n"

	// Build tagged firewall / mangle prep + cleanup rules (all wrapped in flock -w 10 /run/mc-ipt.lock)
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
	cleanFilterRules := fmt.Sprintf(`(
  flock -w 10 200 2>/dev/null || true
  for ipt in iptables ip6tables; do
    command -v "$ipt" >/dev/null 2>&1 || continue
    if "$ipt"-save -t filter 2>/dev/null | grep -qE "%[1]s([^0-9]|$)"; then
      "$ipt"-save -t filter 2>/dev/null | grep -vE "%[1]s([^0-9]|$)" | "$ipt"-restore -w 5 -T filter 2>/dev/null || "$ipt"-save -t filter 2>/dev/null | grep -vE "%[1]s([^0-9]|$)" | "$ipt"-restore -w 5 2>/dev/null || true
    fi
  done
) 200>/run/mc-ipt.lock
`, tag)

	var irPrep, frPrep, irStop, frStop string
	if isRaw {
		// Raw carriers (fec-raw TCP / ICMP) need kernel reply suppression scoped strictly to peer_ip & tag
		buildRawPrep := func(peerIP string) (string, string) {
			cleanRaw := fmt.Sprintf(`(
  flock -w 10 200 2>/dev/null || true
  for tbl in raw mangle filter; do
    if iptables-save -t "$tbl" 2>/dev/null | grep -qE "%[1]s([^0-9]|$)"; then
      iptables-save -t "$tbl" 2>/dev/null | grep -vE "%[1]s([^0-9]|$)" | iptables-restore -w 5 -T "$tbl" 2>/dev/null || iptables-save -t "$tbl" 2>/dev/null | grep -vE "%[1]s([^0-9]|$)" | iptables-restore -w 5 2>/dev/null || true
    fi
  done
) 200>/run/mc-ipt.lock
`, tag)
			if spec.RawProfile == "tcp" {
				srcPort := t.TunnelPort + 1
				if srcPort > 65535 {
					srcPort = 65534
				}
				addRaw := fmt.Sprintf(`(
  flock -w 10 200 2>/dev/null || true
  EZ_P=%[1]s
  case "$EZ_P" in *[!0-9.]*) EZ_P=$(getent ahostsv4 "$EZ_P" 2>/dev/null | awk '{print $1; exit}' || true);; esac
  if [ -n "$EZ_P" ]; then
    for _rp in %[2]d %[3]d; do
      iptables -w 5 -t raw -I PREROUTING -p tcp -s "$EZ_P" --dport "$_rp" -m comment --comment %[4]s -j CT --notrack 2>/dev/null || iptables -w 5 -t raw -I PREROUTING -p tcp -s "$EZ_P" --dport "$_rp" -m comment --comment %[4]s -j NOTRACK 2>/dev/null || true
      iptables -w 5 -t mangle -I OUTPUT -p tcp -d "$EZ_P" --sport "$_rp" --tcp-flags RST RST -m comment --comment %[4]s -j DROP 2>/dev/null || true
    done
  fi
) 200>/run/mc-ipt.lock
`, sshclient.ShQuote(peerIP), t.TunnelPort, srcPort, tag)
				return cleanRaw + addRaw, cleanRaw
			}
			if spec.RawProfile == "icmp" {
				addICMP := fmt.Sprintf(`(
  flock -w 10 200 2>/dev/null || true
  EZ_P=%[1]s
  case "$EZ_P" in *[!0-9.]*) EZ_P=$(getent ahostsv4 "$EZ_P" 2>/dev/null | awk '{print $1; exit}' || true);; esac
  [ -n "$EZ_P" ] && iptables -w 5 -I OUTPUT -p icmp --icmp-type echo-reply -d "$EZ_P" -m comment --comment %[2]s -j DROP 2>/dev/null || true
) 200>/run/mc-ipt.lock
`, sshclient.ShQuote(peerIP), tag)
				return cleanRaw + addICMP, cleanRaw
			}
			return cleanRaw, cleanRaw
		}
		irPrep, irStop = buildRawPrep(forV4)
		frPrep, frStop = buildRawPrep(iranV4)
	} else {
		proto := "tcp"
		if eztunnelIsUDPBased(baseTrans) {
			proto = "udp"
		}
		irPrep = buildMangleCounterPrep(tag, proto, t.TunnelPort, !spec.Direct)
		if spec.Direct {
			frPrep = cleanFilterRules + openPortRule(proto, t.TunnelPort)
			if spec.Carrier == "fec-udp" && spec.Lookalike == "" {
				frPrep += openPortRule("udp", eztunnelKnockPort(t.TunnelPort))
			}
			frStop = cleanFilterRules
		} else {
			irPrep = cleanFilterRules + openPortRule(proto, t.TunnelPort) + irPrep
			if spec.Carrier == "fec-udp" && spec.Lookalike == "" {
				irPrep = cleanFilterRules + openPortRule("udp", eztunnelKnockPort(t.TunnelPort)) + openPortRule(proto, t.TunnelPort) + buildMangleCounterPrep(tag, proto, t.TunnelPort, true)
			}
			irStop = cleanFilterRules
		}
	}

	makeEZ := func(cfgJSON, prepSh, stopSh, sideRole, peerHostForRaw string) string {
		prepPath := fmt.Sprintf("%s/%s-prep.sh", cfgDir, unit)
		stopPath := fmt.Sprintf("%s/%s-stop.sh", cfgDir, unit)
		prepWrite := ""
		prepUnitLine := ""
		if strings.TrimSpace(prepSh) != "" {
			prepWrite = fmt.Sprintf("cat <<'MC_PREPEOF' > %s\n#!/usr/bin/env bash\n%sMC_PREPEOF\nchmod 755 %s\n", prepPath, prepSh, prepPath)
			prepUnitLine = "ExecStartPre=" + prepPath + "\n"
		}
		stopWrite := ""
		stopUnitLine := fmt.Sprintf("ExecStopPost=-/bin/rm -f %s\n", sockPath)
		if strings.TrimSpace(stopSh) != "" {
			stopWrite = fmt.Sprintf("cat <<'MC_STOPEOF' > %s\n#!/usr/bin/env bash\nrm -f %s 2>/dev/null || true\n%sMC_STOPEOF\nchmod 755 %s\n", stopPath, sockPath, stopSh, stopPath)
			stopUnitLine = "ExecStopPost=-" + stopPath + "\n"
		}
		// If raw mode peer_ip was a hostname instead of IPv4 literal, resolve at deploy time before --check
		rawResolve := ""
		if isRaw && !isValidIPv4Addr(peerHostForRaw) && peerHostForRaw != "" {
			rawResolve = fmt.Sprintf(`EZ_PEER_IP=$(getent ahostsv4 %s 2>/dev/null | awk '{print $1; exit}' || true)
[ -n "$EZ_PEER_IP" ] && sed -i "s|\"peer_ip\": \"%s\"|\"peer_ip\": \"${EZ_PEER_IP}\"|g; s|\"addr\": \"%s:|\"addr\": \"${EZ_PEER_IP}:|g" %s
`, sshclient.ShQuote(peerHostForRaw), peerHostForRaw, peerHostForRaw, jsonPath)
		}
		tlsHint := ""
		if usesTLS {
			tlsHint = "# TLS carrier with tls_auto / Chrome BoringSSL fingerprint\n"
		}
		return fmt.Sprintf(`set -e
BIN=$(command -v eztunnel 2>/dev/null || true)
[ -z "$BIN" ] && [ -x /usr/local/bin/eztunnel ] && BIN="/usr/local/bin/eztunnel"
[ -n "$BIN" ] || { echo "EZTunnel binary (eztunnel) not installed! Run Setup -> Install Static Bundle (or install EZTunnel) first." >&2; exit 1; }
%s
%smkdir -p %s
%s%scat <<'MC_EZEOF' > %s
%sMC_EZEOF
chmod 600 %s
%s"$BIN" --config %s --check >/dev/null 2>&1 || { "$BIN" --config %s --check >&2 || true; exit 1; }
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
%sEnvironment=EZTUNNEL_CONTROL=%s
%sExecStart=$BIN --config %s
%sRestart=always
RestartSec=2
TimeoutStopSec=10
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable %s.service
systemctl restart %s.service
sleep 1.4
if ! systemctl is-active --quiet %s.service; then
  journalctl -u %s.service -n 15 --no-pager -o cat >&2 || true
  exit 1
fi
echo "active"
`, tunnelKernelSysctlTuning, dualStackPrep, cfgDir, prepWrite, stopWrite, jsonPath, cfgJSON, jsonPath, rawResolve, jsonPath, jsonPath,
			unit, sideRole, t.ID, t.Name, tlsHint, sockPath, prepUnitLine, jsonPath, stopUnitLine, unit, unit, unit, unit)
	}

	return makeEZ(irJSON, irPrep, irStop, "Server", forV4), makeEZ(frJSON, frPrep, frStop, "Client", iranV4)
}
