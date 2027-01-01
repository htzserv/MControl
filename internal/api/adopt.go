package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/htzserv/MControl/internal/db"
	"github.com/htzserv/MControl/internal/geo"
	"github.com/htzserv/MControl/internal/sshclient"
)

// ─────────────────────────────────────────────────────────────────────────────
//  Existing MControl Tunnel & Peer Server Auto-Detection + Adoption
//  Detects tunnels created by another MControl panel instance on any server
//  (/etc/systemd/system/mcontrol-tun-*.service & /etc/mcontrol/tunnels/*)
//  and offers one-click adoption of both the tunnels and the missing peer node.
// ─────────────────────────────────────────────────────────────────────────────

const mcTunnelScanScript = `#!/bin/bash
for f in /etc/systemd/system/mcontrol-tun-*.service; do
  [ -f "$f" ] || continue
  u=$(basename "$f" .service)
  st=$(systemctl is-active "$u.service" 2>/dev/null || echo inactive)
  echo "@@UNIT $u $st"
  base64 < "$f" | tr -d '\n'; echo
  echo "@@END"
  for ext in toml bp.toml yaml yml mpulse.json ez.json json sh; do
    cf="/etc/mcontrol/tunnels/$u.$ext"
    if [ -f "$cf" ]; then
      echo "@@CFG $u $ext"
      base64 < "$cf" | tr -d '\n'; echo
      echo "@@END"
    fi
  done
done
if command -v ss >/dev/null 2>&1; then
  echo "@@SS"
  PORTS=$(grep -hoE '(bind_addr|remote_addr|listen_addr|addr|listen|peer|endpoint)"?[[:space:]]*[:=][[:space:]]*"?[^"#[:space:]]+:[0-9]{1,5}' /etc/mcontrol/tunnels/mcontrol-tun-*.toml /etc/mcontrol/tunnels/mcontrol-tun-*.yaml /etc/mcontrol/tunnels/mcontrol-tun-*.yml /etc/mcontrol/tunnels/mcontrol-tun-*.mpulse.json /etc/mcontrol/tunnels/mcontrol-tun-*.ez.json /etc/mcontrol/tunnels/mcontrol-tun-*.json 2>/dev/null | grep -oE '[0-9]{1,5}$' | sort -u | head -n 80)
  for p in $PORTS; do
    ss -tnH state established "( sport = :$p or dport = :$p )" 2>/dev/null | awk 'NF>=4 {print $(NF-1), $NF}' | head -n 8
    ss -unH "( sport = :$p or dport = :$p )" 2>/dev/null | awk 'NF>=4 {print $(NF-1), $NF}' | head -n 6
  done
  ss -tnH state established 2>/dev/null | awk 'NF>=4 {print $(NF-1), $NF}' | head -n 250
  echo "@@END"
fi
echo "@@IPTUN"
ip -o tunnel show 2>/dev/null | grep -E '^(mctun|sit_mctun)[0-9]+' || true
ip -o -d link show 2>/dev/null | grep -E ' (mctun|sit_mctun)[0-9]+[@:]' || true
echo "@@END"
echo "@@DONE"
`

type DetectedMCTunnel struct {
	Unit           string `json:"unit"`
	OrigID         int64  `json:"orig_id"`
	Name           string `json:"name"`
	Engine         string `json:"engine"`
	Transport      string `json:"transport"`
	Side           string `json:"side"` // "iran" or "foreign"
	TunnelPort     int    `json:"tunnel_port"`
	Token          string `json:"token"`
	Ports          string `json:"ports"`
	Subnet         string `json:"subnet"`
	PeerHost       string `json:"peer_host"`
	Active         bool   `json:"active"`
	PanelID        string `json:"panel_id,omitempty"`
	AlreadyInPanel bool   `json:"already_in_panel"`
	PeerServerID   int64  `json:"peer_server_id"`
	PeerServerName string `json:"peer_server_name"`
}

type MissingMCPeer struct {
	Host          string `json:"host"`
	SuggestedRole string `json:"suggested_role"`
	TunnelCount   int    `json:"tunnel_count"`
}

type rawMCUnit struct {
	Unit    string
	State   string
	Service string
	CfgExt  string
	CfgBody string
}

var (
	mcUnitNumRe       = regexp.MustCompile(`mcontrol-tun-(\d+)`)
	mcDescRe          = regexp.MustCompile(`(?i)Description=MControl\s+([A-Za-z0-9_+-]+)(?:\s+v\d+)?\s+(?:Tunnel|Server|Client|Entry|Exit)\s+#?\d+\s*\(([^)]+)\)`)
	mcKVQuoteRe       = regexp.MustCompile(`^\s*([a-zA-Z0-9_]+)\s*=\s*"([^"]*)"`)
	mcTomlSectionRe   = regexp.MustCompile(`^\s*\[([^\]]+)\]`)
	mcPortsStartRe    = regexp.MustCompile(`(?m)^\s*ports\s*=\s*\[`)
	mcRHServiceRe     = regexp.MustCompile(`(?i)\[(?:server|client)\.services\.(?:(?:tcp|udp)[_-]|p)?(\d{1,5})\]`)
	mcPaqetAddrRe     = regexp.MustCompile(`(?m)^\s*addr:\s*"?([^"\s#]+)"?`)
	mcPaqetKeyRe      = regexp.MustCompile(`(?m)^\s*key:\s*"?([^"\s#]+)"?`)
	mcPaqetLstRe      = regexp.MustCompile(`(?m)^\s*listen:\s*"?[^"\s:]*:(\d{1,5})"?`)
	mcGostPwdRe       = regexp.MustCompile(`(?m)^\s*password:\s*"?([^"\s#]+)"?`)
	mcGostFwdNameRe   = regexp.MustCompile(`(?m)^\s*-\s*name:\s*fwd-(?:tcp|udp)-(\d{1,5})\b`)
	mcGostTransRe     = regexp.MustCompile(`(?m)^\s*type:\s*"?(tls|wss|mtls|mwss|grpc|quic)"?\s*$`)
	mcShRemoteRe      = regexp.MustCompile(`\bremote\s+([0-9a-fA-F.:]+)`)
	mcShCfgRRe        = regexp.MustCompile(`(?m)^\s*CFG_R=['"]?([^'"\s#]+)['"]?`)
	mcShEndptRe       = regexp.MustCompile(`\bendpoint\s+(\[[^\]]+\]:\d+|[^:\s]+:\d+)`)
	mcShSubnetRe      = regexp.MustCompile(`(10\.\d{1,3}\.\d{1,3})\.(1|2)/30`)
	mcShDportRe       = regexp.MustCompile(`--dport\s+(\d{1,5})`)
	mcShDstPortRe     = regexp.MustCompile(`\bdstport\s+(\d{1,5})`)
	mcShLstPortRe     = regexp.MustCompile(`\blisten-port\s+(\d{1,5})`)
)

func cleanPeerIP(raw string) string {
	h := strings.Trim(strings.TrimSpace(raw), "[]")
	if i := strings.Index(h, "%"); i > 0 {
		h = h[:i]
	}
	low := strings.ToLower(h)
	if strings.HasPrefix(low, "::ffff:") {
		h = h[7:]
	}
	return h
}

func splitHostPortLoose(raw string) (string, int) {
	s := strings.TrimSpace(strings.Trim(raw, `"'`))
	if s == "" {
		return "", 0
	}
	if net.ParseIP(strings.Trim(s, "[]")) != nil {
		return cleanPeerIP(s), 0
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		return cleanPeerIP(h), atoiSafe(p)
	}
	if idx := strings.LastIndex(s, ":"); idx > 0 {
		h := cleanPeerIP(s[:idx])
		p := atoiSafe(s[idx+1:])
		if p > 0 {
			return h, p
		}
	}
	if idx := strings.Index(s, ":"); idx == 0 {
		if p := atoiSafe(s[1:]); p > 0 {
			return "", p
		}
	}
	return cleanPeerIP(s), 0
}

func isUsableRemoteIP(ipStr string) bool {
	ipStr = strings.Trim(strings.TrimSpace(ipStr), "[]")
	if i := strings.Index(ipStr, "%"); i > 0 {
		ipStr = ipStr[:i]
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return false
	}
	return true
}

func formatPortSet(portSet map[int]bool) string {
	if len(portSet) == 0 {
		return ""
	}
	ps := make([]int, 0, len(portSet))
	for p := range portSet {
		if p > 0 && p <= 65535 {
			ps = append(ps, p)
		}
	}
	sort.Ints(ps)
	ss := make([]string, len(ps))
	for i, p := range ps {
		ss[i] = strconv.Itoa(p)
	}
	return strings.Join(ss, ",")
}

// extractTomlArrayItems extracts all quoted string items from a TOML array (e.g. `ports = [...]`)
// while properly ignoring `]` characters inside quoted strings such as "[::]:443=127.0.0.1:443".
func extractTomlArrayItems(cfg string, startIdx int) []string {
	var items []string
	inQuote := false
	escaped := false
	var cur strings.Builder
	for i := startIdx; i < len(cfg); i++ {
		c := cfg[i]
		if inQuote {
			if escaped {
				cur.WriteByte(c)
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inQuote = false
				items = append(items, cur.String())
				cur.Reset()
				continue
			}
			cur.WriteByte(c)
		} else {
			if c == '"' {
				inQuote = true
				cur.Reset()
			} else if c == ']' {
				break
			}
		}
	}
	return items
}

// extractBackhaulPortToken parses any Backhaul port mapping entry such as:
// "443", "443=443", "443=127.0.0.1:443", "[::]:443=127.0.0.1:443", "0.0.0.0:8443=[::1]:8443", "8000-8002=8000-8002"
func extractBackhaulPortToken(raw string, portSet map[int]bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return
	}
	left := s
	if eq := strings.Index(s, "="); eq >= 0 {
		left = strings.TrimSpace(s[:eq])
	}
	if left == "" {
		return
	}
	// Strip host prefix if present (e.g. "[::]:443" -> "443", "0.0.0.0:8443" -> "8443")
	portPart := left
	if colon := strings.LastIndex(left, ":"); colon >= 0 {
		portPart = strings.TrimSpace(left[colon+1:])
	}
	if dash := strings.Index(portPart, "-"); dash > 0 {
		a := atoiSafe(strings.TrimSpace(portPart[:dash]))
		b := atoiSafe(strings.TrimSpace(portPart[dash+1:]))
		if a > 0 && b >= a && (b-a) <= 256 {
			for p := a; p <= b; p++ {
				portSet[p] = true
			}
		} else if a > 0 {
			portSet[a] = true
		}
		return
	}
	if p := atoiSafe(portPart); p > 0 && p <= 65535 {
		portSet[p] = true
	}
}

func parseMControlScan(out string, srv *db.Server) []DetectedMCTunnel {
	units := map[string]*rawMCUnit{}
	var order []string
	var ssLines []string
	var ipTunLines []string

	lines := strings.Split(out, "\n")
	mode := ""
	curUnit := ""
	curExt := ""
	var buf strings.Builder

	flush := func() {
		if mode == "unit" && curUnit != "" {
			if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(buf.String())); err == nil {
				units[curUnit].Service = string(raw)
			}
		} else if mode == "cfg" && curUnit != "" {
			if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(buf.String())); err == nil {
				units[curUnit].CfgExt = curExt
				units[curUnit].CfgBody = string(raw)
			}
		}
		buf.Reset()
		mode = ""
	}

	for _, ln := range lines {
		ln = strings.TrimRight(ln, "\r")
		switch {
		case strings.HasPrefix(ln, "@@UNIT "):
			flush()
			f := strings.Fields(ln)
			if len(f) >= 2 {
				u := f[1]
				st := ""
				if len(f) >= 3 {
					st = f[2]
				}
				if _, ok := units[u]; !ok {
					units[u] = &rawMCUnit{Unit: u, State: st}
					order = append(order, u)
				}
				curUnit = u
				mode = "unit"
			}
		case strings.HasPrefix(ln, "@@CFG "):
			flush()
			f := strings.Fields(ln)
			if len(f) >= 3 {
				u, ext := f[1], f[2]
				if _, ok := units[u]; !ok {
					units[u] = &rawMCUnit{Unit: u}
					order = append(order, u)
				}
				curUnit = u
				curExt = ext
				mode = "cfg"
			}
		case ln == "@@SS":
			flush()
			mode = "ss"
		case ln == "@@IPTUN":
			flush()
			mode = "iptun"
		case ln == "@@END":
			flush()
		case strings.HasPrefix(ln, "@@DONE"):
			flush()
		default:
			if mode == "unit" || mode == "cfg" {
				buf.WriteString(strings.TrimSpace(ln))
			} else if mode == "ss" && strings.TrimSpace(ln) != "" {
				ssLines = append(ssLines, strings.TrimSpace(ln))
			} else if mode == "iptun" && strings.TrimSpace(ln) != "" {
				ipTunLines = append(ipTunLines, strings.TrimSpace(ln))
			}
		}
	}
	flush()

	// Build controlPort -> remote peer IP map from live ss output (works for both Iran listener & Foreign dialer)
	livePeerByPort := map[int]string{}
	for _, sl := range ssLines {
		f := strings.Fields(sl)
		if len(f) < 2 {
			continue
		}
		_, lport := splitHostPortLoose(f[0])
		rhost, rport := splitHostPortLoose(f[1])
		if isUsableRemoteIP(rhost) && !hostMatches(rhost, srv) {
			if lport > 0 {
				if _, exists := livePeerByPort[lport]; !exists {
					livePeerByPort[lport] = rhost
				}
			}
			if rport > 0 {
				if _, exists := livePeerByPort[rport]; !exists {
					livePeerByPort[rport] = rhost
				}
			}
		}
	}
	// Build kernel tunnel origID -> live remote peer IP from ip tunnel / ip link
	liveKernelPeerByID := map[int64]string{}
	mcLiveIfRe := regexp.MustCompile(`\b(?:sit_)?mctun(\d+)\b`)
	for _, il := range ipTunLines {
		im := mcLiveIfRe.FindStringSubmatch(il)
		if len(im) != 2 {
			continue
		}
		tid, err := strconv.ParseInt(im[1], 10, 64)
		if err != nil || tid <= 0 {
			continue
		}
		if _, exists := liveKernelPeerByID[tid]; exists {
			continue
		}
		if rm := mcShRemoteRe.FindStringSubmatch(il); len(rm) == 2 && isUsableRemoteIP(rm[1]) && !hostMatches(rm[1], srv) {
			liveKernelPeerByID[tid] = cleanPeerIP(rm[1])
			continue
		}
		// wg show all endpoints format: mctun<id>	<pubkey>	<ip>:<port>
		f := strings.Fields(il)
		if len(f) >= 3 {
			ph, _ := splitHostPortLoose(f[len(f)-1])
			if isUsableRemoteIP(ph) && !hostMatches(ph, srv) {
				liveKernelPeerByID[tid] = ph
			}
		}
	}

	sort.Strings(order)
	var result []DetectedMCTunnel
	for _, uName := range order {
		ru := units[uName]
		var origID int64
		if m := mcUnitNumRe.FindStringSubmatch(uName); len(m) == 2 {
			if v, err := strconv.ParseInt(m[1], 10, 64); err == nil {
				origID = v
			}
		}

		dt := DetectedMCTunnel{
			Unit:   uName,
			OrigID: origID,
			Name:   uName,
			Side:   srv.Role,
			Active: strings.TrimSpace(ru.State) == "active",
		}
		if dt.Side == "" || dt.Side == "auto" {
			if strings.EqualFold(srv.CountryCode, "IR") {
				dt.Side = "iran"
			} else {
				dt.Side = "foreign"
			}
		}

		// Parse Panel-ID & Description from systemd service
		for _, sln := range strings.Split(ru.Service, "\n") {
			sln = strings.TrimSpace(sln)
			if strings.HasPrefix(sln, "# MControl-Panel-ID:") {
				dt.PanelID = strings.TrimSpace(strings.TrimPrefix(sln, "# MControl-Panel-ID:"))
				break
			}
		}
		if m := mcDescRe.FindStringSubmatch(ru.Service); len(m) == 3 {
			engTok := strings.ToLower(strings.TrimSpace(m[1]))
			if engTok != "kernel" {
				dt.Engine = engTok
			}
			dt.Name = strings.TrimSpace(m[2])
		}
		lowSvc := strings.ToLower(ru.Service)
		if dt.Engine == "" {
			switch {
			case strings.Contains(lowSvc, "rathole"):
				dt.Engine = "rathole"
			case strings.Contains(lowSvc, "mpulse"):
				dt.Engine = "mpulse"
			case strings.Contains(lowSvc, "backpack") || ru.CfgExt == "bp.toml":
				dt.Engine = "backpack"
			case strings.Contains(lowSvc, "eztunnel") || ru.CfgExt == "ez.json":
				dt.Engine = "eztunnel"
			case strings.Contains(lowSvc, "wattun") || ru.CfgExt == "yml":
				dt.Engine = "wattun"
			case strings.Contains(lowSvc, "gost"):
				dt.Engine = "gost"
			case strings.Contains(lowSvc, "paqet"):
				dt.Engine = "paqet"
			case strings.Contains(lowSvc, "backhaul") || strings.Contains(lowSvc, "/bh ") || strings.Contains(lowSvc, "bh -c"):
				dt.Engine = "backhaul"
			case ru.CfgExt == "mpulse.json" || (ru.CfgExt == "json" && strings.Contains(ru.CfgBody, `"transport"`) && (strings.Contains(ru.CfgBody, `"hybrid"`) || strings.Contains(ru.CfgBody, `"pulse-`) || strings.Contains(ru.CfgBody, `"udp-game"`) || strings.Contains(ru.CfgBody, `"udpmux"`) || strings.Contains(ru.CfgBody, `"udpsmux"`) || strings.Contains(ru.CfgBody, `"udp"`) || strings.Contains(ru.CfgBody, `"tcp-direct"`) || strings.Contains(ru.CfgBody, `"tcp-mux"`) || strings.Contains(ru.CfgBody, `"tls-mux"`))):
				dt.Engine = "mpulse"
			case ru.CfgExt == "yaml":
				if strings.Contains(ru.CfgBody, "chains:") || strings.Contains(ru.CfgBody, "mc-relay") || strings.Contains(ru.CfgBody, "forwarder:") {
					dt.Engine = "gost"
				} else {
					dt.Engine = "paqet"
				}
			case ru.CfgExt == "sh":
				dt.Engine = "gre"
			default:
				dt.Engine = "backhaul"
			}
		}

		cfg := ru.CfgBody
		switch ru.CfgExt {
		case "bp.toml":
			dt.Engine = "backpack"
			portSet := map[int]bool{}
			curSec := ""
			var bpTransport, bpEnc, bpSpeed, bpCarrier, bpKernel, bpMode, bpRole, bpAddr, bpEndpoint, bpRemote string
			for _, rawLine := range strings.Split(cfg, "\n") {
				line := strings.TrimSpace(rawLine)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				if sm := mcTomlSectionRe.FindStringSubmatch(line); len(sm) == 2 {
					curSec = strings.ToLower(strings.TrimSpace(sm[1]))
					continue
				}
				if strings.HasPrefix(line, "listen_port") || strings.HasPrefix(line, "port ") || strings.HasPrefix(line, "port=") {
					if eq := strings.Index(line, "="); eq > 0 {
						if p := atoiSafe(strings.TrimSpace(line[eq+1:])); p > 0 && dt.TunnelPort == 0 {
							dt.TunnelPort = p
						}
					}
					continue
				}
				km := mcKVQuoteRe.FindStringSubmatch(line)
				if len(km) != 3 {
					continue
				}
				k, v := strings.ToLower(km[1]), km[2]
				switch k {
				case "transport":
					bpTransport = strings.ToLower(v)
				case "encryption":
					bpEnc = strings.ToLower(v)
				case "speed":
					bpSpeed = strings.ToLower(v)
				case "carrier":
					bpCarrier = strings.ToLower(v)
				case "method":
					bpKernel = strings.ToLower(v)
				case "mode":
					bpMode = strings.ToLower(v)
				case "role":
					bpRole = strings.ToLower(v)
				case "token":
					dt.Token = v
				case "bind_addr", "addr":
					bpAddr = v
				case "remote_addr":
					bpRemote = v
				case "endpoint":
					bpEndpoint = v
				}
			}
			switch curSec {
			case "l3":
				if bpMode == "dial" {
					dt.Side = "iran"
				} else {
					dt.Side = "foreign"
				}
				if bpCarrier == "ip6gre" {
					dt.Transport = "l3-gre@v6"
				} else if bpCarrier != "" {
					dt.Transport = "l3-" + bpCarrier
				}
			case "awg", "awg.obfuscation":
				if bpEndpoint != "" {
					dt.Side = "iran"
				} else {
					dt.Side = "foreign"
				}
				dt.Transport = "awg"
			case "kernel":
				if bpRole == "iran" {
					dt.Side = "iran"
				} else {
					dt.Side = "foreign"
				}
				if bpKernel != "" {
					dt.Transport = "kernel-" + bpKernel
				}
			default:
				if strings.Contains(cfg, "[server]") {
					dt.Side = "iran"
				} else if strings.Contains(cfg, "[client]") {
					dt.Side = "foreign"
				}
				if bpTransport == "tcpmux" && bpSpeed == "stripe" {
					dt.Transport = "tcpmux-stripe"
				} else if bpTransport == "tcpmux" && bpEnc != "" {
					dt.Transport = "tcpmux-" + bpEnc
				} else if bpTransport != "" {
					dt.Transport = bpTransport
				} else {
					dt.Transport = "stealth"
				}
			}
			for _, candidate := range []string{bpRemote, bpEndpoint, bpAddr} {
				if candidate == "" {
					continue
				}
				ph, pp := splitHostPortLoose(candidate)
				if isUsableRemoteIP(ph) && !hostMatches(ph, srv) && dt.PeerHost == "" {
					dt.PeerHost = ph
				}
				if pp > 0 && dt.TunnelPort == 0 {
					dt.TunnelPort = pp
				}
			}
			if loc := mcPortsStartRe.FindStringIndex(cfg); loc != nil {
				for _, item := range extractTomlArrayItems(cfg, loc[1]) {
					extractBackhaulPortToken(item, portSet)
				}
			}
			dt.Ports = formatPortSet(portSet)

		case "ez.json":
			dt.Engine = "eztunnel"
			portSet := map[int]bool{}
			var ez struct {
				Mode        string `json:"mode"`
				TunnelKey   string `json:"tunnel_key"`
				ServerDials bool   `json:"server_dials"`
				Gaming      any    `json:"gaming"`
				Listeners   []struct {
					Transport string `json:"transport"`
					Addr      string `json:"addr"`
					Parallax  *struct {
						Mode string `json:"mode"`
					} `json:"parallax"`
					FEC *struct {
						Lookalike string `json:"lookalike"`
					} `json:"fec"`
					Raw *struct {
						Profile  string `json:"profile"`
						PeerIP   string `json:"peer_ip"`
						L4Port   int    `json:"l4_port"`
						TLSHello string `json:"tls_hello"`
					} `json:"raw"`
					Maps []struct {
						Bind string `json:"bind"`
					} `json:"maps"`
				} `json:"listeners"`
				Paths []struct {
					Transport string `json:"transport"`
					Addr      string `json:"addr"`
					Raw       *struct {
						Profile  string `json:"profile"`
						PeerIP   string `json:"peer_ip"`
						L4Port   int    `json:"l4_port"`
						TLSHello string `json:"tls_hello"`
					} `json:"raw"`
				} `json:"paths"`
			}
			if json.Unmarshal([]byte(ru.CfgBody), &ez) == nil {
				if strings.EqualFold(ez.Mode, "server") {
					dt.Side = "iran"
				} else if strings.EqualFold(ez.Mode, "client") {
					dt.Side = "foreign"
				}
				dt.Token = ez.TunnelKey
				if len(ez.Listeners) > 0 {
					l := ez.Listeners[0]
					tr := strings.ToLower(strings.TrimSpace(l.Transport))
					if tr == "tun" {
						tr = "raw-tun"
					} else if l.Raw != nil {
						if l.Raw.Profile == "icmp" {
							tr = "icmp"
						} else if l.Raw.TLSHello != "" {
							tr = "raw-tls"
						}
						if isUsableRemoteIP(l.Raw.PeerIP) && !hostMatches(l.Raw.PeerIP, srv) {
							dt.PeerHost = l.Raw.PeerIP
						}
						if l.Raw.L4Port > 0 {
							dt.TunnelPort = l.Raw.L4Port
						}
					} else {
						if tr == "parallax" && l.Parallax != nil && l.Parallax.Mode == "packet" {
							tr = "parallax-pkt"
						} else if tr == "fec-udp" && l.FEC != nil && l.FEC.Lookalike != "" {
							tr = strings.ToLower(l.FEC.Lookalike)
						} else if tr == "fec-udp" && ez.Gaming != nil {
							tr = "game"
						}
						if ez.ServerDials && tr != "" {
							tr += "-dir"
						}
					}
					dt.Transport = tr
					ph, pp := splitHostPortLoose(l.Addr)
					if isUsableRemoteIP(ph) && !hostMatches(ph, srv) && dt.PeerHost == "" {
						dt.PeerHost = ph
					}
					if pp > 0 && dt.TunnelPort == 0 {
						dt.TunnelPort = pp
					}
					for _, m := range l.Maps {
						if _, mp := splitHostPortLoose(m.Bind); mp > 0 {
							portSet[mp] = true
						}
					}
				} else if len(ez.Paths) > 0 {
					p0 := ez.Paths[0]
					tr := strings.ToLower(strings.TrimSpace(p0.Transport))
					if tr == "tun" {
						tr = "raw-tun"
					} else if p0.Raw != nil {
						if p0.Raw.Profile == "icmp" {
							tr = "icmp"
						} else if p0.Raw.TLSHello != "" {
							tr = "raw-tls"
						}
						if isUsableRemoteIP(p0.Raw.PeerIP) && !hostMatches(p0.Raw.PeerIP, srv) {
							dt.PeerHost = p0.Raw.PeerIP
						}
						if p0.Raw.L4Port > 0 {
							dt.TunnelPort = p0.Raw.L4Port
						}
					} else if ez.ServerDials && tr != "" {
						tr += "-dir"
					}
					dt.Transport = tr
					ph, pp := splitHostPortLoose(p0.Addr)
					if isUsableRemoteIP(ph) && !hostMatches(ph, srv) && dt.PeerHost == "" {
						dt.PeerHost = ph
					}
					if pp > 0 && dt.TunnelPort == 0 {
						dt.TunnelPort = pp
					}
				}
			}
			dt.Ports = formatPortSet(portSet)

		case "toml":
			if strings.Contains(cfg, "[server]") {
				dt.Side = "iran"
			} else if strings.Contains(cfg, "[client]") {
				dt.Side = "foreign"
			}
			// Section-aware TOML parser so [server.services.*] bind_addr NEVER overwrites [server] bind_addr!
			portSet := map[int]bool{}
			curSec := ""
			var rootBindAddr, rootRemoteAddr, rootTransport, rootToken, rhTransportType string

			for _, rawLine := range strings.Split(cfg, "\n") {
				line := strings.TrimSpace(rawLine)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				if sm := mcTomlSectionRe.FindStringSubmatch(line); len(sm) == 2 {
					curSec = strings.ToLower(strings.TrimSpace(sm[1]))
					// Extract Rathole service port from section header: [server.services.tcp_6431] / [client.services.udp_443] / [server.services.p443]
					if rm := mcRHServiceRe.FindStringSubmatch(line); len(rm) == 2 {
						if p := atoiSafe(rm[1]); p > 0 {
							portSet[p] = true
						}
					}
					continue
				}
				km := mcKVQuoteRe.FindStringSubmatch(line)
				if len(km) != 3 {
					continue
				}
				k := strings.ToLower(km[1])
				v := km[2]

				isSvcSec := strings.HasPrefix(curSec, "server.services.") || strings.HasPrefix(curSec, "client.services.")
				isTransSec := curSec == "server.transport" || curSec == "client.transport"
				isRootSec := curSec == "" || curSec == "server" || curSec == "client"

				if isSvcSec {
					if k == "bind_addr" || k == "local_addr" {
						_, sp := splitHostPortLoose(v)
						if sp > 0 {
							portSet[sp] = true
						}
					}
					continue
				}
				if isTransSec && k == "type" && v != "" {
					rhTransportType = strings.ToLower(v)
					continue
				}
				if isRootSec {
					switch k {
					case "transport":
						if rootTransport == "" {
							rootTransport = strings.ToLower(v)
						}
					case "token", "default_token":
						if rootToken == "" {
							rootToken = v
						}
					case "remote_addr":
						if rootRemoteAddr == "" {
							rootRemoteAddr = v
						}
					case "bind_addr":
						if rootBindAddr == "" {
							rootBindAddr = v
						}
					}
				}
			}

			if rootTransport != "" {
				dt.Transport = rootTransport
			} else if rhTransportType != "" {
				dt.Transport = rhTransportType
			} else if dt.Engine == "rathole" {
				dt.Transport = "tcp"
			}
			if rootToken != "" {
				dt.Token = rootToken
			}
			if rootRemoteAddr != "" {
				ph, pp := splitHostPortLoose(rootRemoteAddr)
				if ph != "" && !hostMatches(ph, srv) {
					dt.PeerHost = ph
				}
				if pp > 0 {
					dt.TunnelPort = pp
				}
			}
			if rootBindAddr != "" && dt.TunnelPort == 0 {
				_, bp := splitHostPortLoose(rootBindAddr)
				if bp > 0 {
					dt.TunnelPort = bp
				}
			}

			// Extract Backhaul `ports = [...]` (quote-aware so "[::]:443=127.0.0.1:443" never truncates at `]`!)
			if loc := mcPortsStartRe.FindStringIndex(cfg); loc != nil {
				for _, item := range extractTomlArrayItems(cfg, loc[1]) {
					extractBackhaulPortToken(item, portSet)
				}
			}
			// Safety: never include the control TunnelPort itself if it was only a control bind_addr
			dt.Ports = formatPortSet(portSet)

		case "json", "mpulse.json":
			if strings.Contains(ru.CfgBody, `"side"`) && strings.Contains(ru.CfgBody, `"transport"`) && !strings.Contains(ru.CfgBody, `"tunnel_key"`) {
				dt.Engine = "mpulse"
				portSet := map[int]bool{}
				var mp struct {
					Side       string `json:"side"`
					Transport  string `json:"transport"`
					IPMode     string `json:"ip_mode"`
					ListenAddr string `json:"listen_addr"`
					RemoteAddr string `json:"remote_addr"`
					VXLANPort  int    `json:"vxlan_port"`
					Token      string `json:"token"`
					Ports      []int  `json:"ports"`
					TCPPorts   []int  `json:"tcp_ports"`
					UDPPorts   []int  `json:"udp_ports"`
					AllowPorts []int  `json:"allow_ports"`
				}
				if json.Unmarshal([]byte(ru.CfgBody), &mp) == nil {
					if strings.EqualFold(mp.Side, "entry") {
						dt.Side = "iran"
					} else if strings.EqualFold(mp.Side, "exit") {
						dt.Side = "foreign"
					}
					if mp.Transport != "" {
						dt.Transport = mp.Transport
						if m := strings.ToLower(strings.TrimSpace(mp.IPMode)); m != "" && m != "v4" && !strings.Contains(dt.Transport, "@") {
							dt.Transport += "@" + m
						}
					}
					if mp.Token != "" {
						dt.Token = mp.Token
					}
					for _, list := range [][]int{mp.Ports, mp.TCPPorts, mp.UDPPorts, mp.AllowPorts} {
						for _, p := range list {
							if p > 0 && p <= 65535 {
								portSet[p] = true
							}
						}
					}
					if hStr, pStr, err := net.SplitHostPort(mp.ListenAddr); err == nil {
						_ = hStr
						if p, perr := strconv.Atoi(pStr); perr == nil && p > 0 {
							dt.TunnelPort = p
						}
					}
					if hStr, pStr, err := net.SplitHostPort(mp.RemoteAddr); err == nil {
						if isUsableRemoteIP(hStr) && !hostMatches(hStr, srv) && dt.PeerHost == "" {
							dt.PeerHost = hStr
						}
						if p, perr := strconv.Atoi(pStr); perr == nil && p > 0 && dt.TunnelPort == 0 {
							dt.TunnelPort = p
						}
					} else if isUsableRemoteIP(mp.RemoteAddr) && !hostMatches(mp.RemoteAddr, srv) && dt.PeerHost == "" {
						dt.PeerHost = mp.RemoteAddr
					}
					if dt.TunnelPort == 0 && mp.VXLANPort > 0 {
						dt.TunnelPort = mp.VXLANPort
					}
				}
				dt.Ports = formatPortSet(portSet)
				break
			}

		case "yml":
			dt.Engine = "wattun"
			if strings.Contains(cfg, "mode: client") {
				dt.Side = "iran"
			} else if strings.Contains(cfg, "mode: server") {
				dt.Side = "foreign"
			}
			for _, ln := range strings.Split(cfg, "\n") {
				tr := strings.TrimSpace(ln)
				if strings.HasPrefix(tr, "carrier:") {
					dt.Transport = strings.Trim(strings.TrimSpace(strings.TrimPrefix(tr, "carrier:")), `"'`)
				} else if strings.HasPrefix(tr, "key:") {
					dt.Token = strings.Trim(strings.TrimSpace(strings.TrimPrefix(tr, "key:")), `"'`)
				} else if strings.HasPrefix(tr, "peer:") {
					ph, pp := splitHostPortLoose(strings.Trim(strings.TrimSpace(strings.TrimPrefix(tr, "peer:")), `"'`))
					if isUsableRemoteIP(ph) && !hostMatches(ph, srv) {
						dt.PeerHost = ph
					}
					if pp > 0 && dt.TunnelPort == 0 {
						dt.TunnelPort = pp
					}
				} else if strings.HasPrefix(tr, "listen:") {
					_, pp := splitHostPortLoose(strings.Trim(strings.TrimSpace(strings.TrimPrefix(tr, "listen:")), `"'`))
					if pp > 0 && dt.TunnelPort == 0 {
						dt.TunnelPort = pp
					}
				}
			}
			if strings.Contains(cfg, "reverse: true") && dt.Transport != "" && !strings.HasSuffix(dt.Transport, "-rev") && !strings.Contains(dt.Transport, "+") {
				dt.Transport += "-rev"
			}
			portSet := map[int]bool{}
			inPorts := false
			for _, ln := range strings.Split(cfg, "\n") {
				tr := strings.TrimSpace(ln)
				if tr == "ports:" {
					inPorts = true
					continue
				}
				if inPorts {
					if strings.HasPrefix(tr, "- ") {
						if p := atoiSafe(strings.TrimSpace(strings.TrimPrefix(tr, "- "))); p > 0 && p <= 65535 {
							portSet[p] = true
						}
					} else if tr != "" {
						inPorts = false
					}
				}
			}
			dt.Ports = formatPortSet(portSet)

		case "yaml":
			isGost := dt.Engine == "gost" || strings.Contains(cfg, "chains:") || strings.Contains(cfg, "mc-relay") || strings.Contains(cfg, "forwarder:")
			if isGost {
				dt.Engine = "gost"
				if strings.Contains(cfg, "chains:") || strings.Contains(cfg, "fwd-tcp-") {
					dt.Side = "iran"
				} else if strings.Contains(cfg, "mc-relay") {
					dt.Side = "foreign"
				}
				if m := mcGostTransRe.FindStringSubmatch(cfg); len(m) == 2 {
					dt.Transport = strings.ToLower(m[1])
				} else {
					dt.Transport = "tls"
				}
				if m := mcGostPwdRe.FindStringSubmatch(cfg); len(m) == 2 {
					dt.Token = m[1]
				}
				portSet := map[int]bool{}
				for _, m := range mcGostFwdNameRe.FindAllStringSubmatch(cfg, -1) {
					if p := atoiSafe(m[1]); p > 0 {
						portSet[p] = true
					}
				}
				for _, m := range mcPaqetAddrRe.FindAllStringSubmatch(cfg, -1) {
					ph, pp := splitHostPortLoose(m[1])
					if isUsableRemoteIP(ph) && !hostMatches(ph, srv) && dt.PeerHost == "" {
						dt.PeerHost = ph
						if pp > 0 {
							dt.TunnelPort = pp
						}
					} else if dt.Side == "foreign" && pp > 0 && dt.TunnelPort == 0 {
						dt.TunnelPort = pp
					} else if dt.Side == "iran" && pp > 0 && ph == "" && pp != dt.TunnelPort {
						portSet[pp] = true
					}
				}
				dt.Ports = formatPortSet(portSet)
			} else {
				dt.Engine = "paqet"
				dt.Transport = "kcp"
				if strings.Contains(cfg, `role: "server"`) || strings.Contains(cfg, "role: server") {
					dt.Side = "foreign"
				} else if strings.Contains(cfg, `role: "client"`) || strings.Contains(cfg, "role: client") {
					dt.Side = "iran"
				}
				if m := mcPaqetKeyRe.FindStringSubmatch(cfg); len(m) == 2 {
					dt.Token = m[1]
				}
				for _, m := range mcPaqetAddrRe.FindAllStringSubmatch(cfg, -1) {
					ph, pp := splitHostPortLoose(m[1])
					if pp > 0 && dt.TunnelPort == 0 {
						dt.TunnelPort = pp
					}
					if isUsableRemoteIP(ph) && !hostMatches(ph, srv) && dt.PeerHost == "" {
						dt.PeerHost = ph
					}
				}
				portSet := map[int]bool{}
				for _, m := range mcPaqetLstRe.FindAllStringSubmatch(cfg, -1) {
					if p := atoiSafe(m[1]); p > 0 {
						portSet[p] = true
					}
				}
				dt.Ports = formatPortSet(portSet)
			}

		case "sh":
			lowCfg := strings.ToLower(cfg)
			switch {
			case strings.Contains(lowCfg, "type vxlan"):
				dt.Engine = "vxlan"
				dt.Transport = "raw"
			case strings.Contains(lowCfg, "mode ipip"):
				dt.Engine = "ipip"
				dt.Transport = "raw"
			case strings.Contains(lowCfg, "mode ip6gre") && !strings.Contains(lowCfg, "mode sit"):
				dt.Engine = "ip6gre"
				dt.Transport = "raw@v6"
			default:
				dt.Engine = "gre"
				if strings.Contains(lowCfg, "mode sit") {
					dt.Transport = "raw@6to4"
				} else {
					dt.Transport = "raw"
				}
			}
			if m := mcShCfgRRe.FindStringSubmatch(cfg); len(m) == 2 {
				cand := cleanPeerIP(m[1])
				if cand != "" && !hostMatches(cand, srv) && (isUsableRemoteIP(cand) || strings.Contains(cand, ".")) {
					dt.PeerHost = cand
				}
			}
			if dt.PeerHost == "" {
				if m := mcShRemoteRe.FindStringSubmatch(cfg); len(m) == 2 && isUsableRemoteIP(m[1]) && !hostMatches(m[1], srv) {
					dt.PeerHost = cleanPeerIP(m[1])
				}
			}
			if dt.PeerHost == "" && origID > 0 {
				if kp, ok := liveKernelPeerByID[origID]; ok {
					dt.PeerHost = kp
				}
			}
			if m := mcShEndptRe.FindStringSubmatch(cfg); len(m) == 2 {
				ph, pp := splitHostPortLoose(m[1])
				if isUsableRemoteIP(ph) && !hostMatches(ph, srv) {
					dt.PeerHost = ph
				}
				if pp > 0 {
					dt.TunnelPort = pp
				}
			}
			if m := mcShDstPortRe.FindStringSubmatch(cfg); len(m) == 2 && dt.TunnelPort == 0 {
				dt.TunnelPort = atoiSafe(m[1])
			}
			if m := mcShLstPortRe.FindStringSubmatch(cfg); len(m) == 2 && dt.TunnelPort == 0 {
				dt.TunnelPort = atoiSafe(m[1])
			}
			if m := mcShSubnetRe.FindStringSubmatch(cfg); len(m) == 3 {
				dt.Subnet = m[1]
				if m[2] == "1" {
					dt.Side = "iran"
				} else {
					dt.Side = "foreign"
				}
			}
			// Extract forwarded ports specifically from PREROUTING/DNAT rules (never mix in INPUT control ports for WG/VXLAN!)
			portSet := map[int]bool{}
			for _, ln := range strings.Split(cfg, "\n") {
				if !strings.Contains(ln, "PREROUTING") && !strings.Contains(ln, "DNAT") {
					continue
				}
				for _, m := range mcShDportRe.FindAllStringSubmatch(ln, -1) {
					if p := atoiSafe(m[1]); p > 0 {
						portSet[p] = true
					}
				}
			}
			dt.Ports = formatPortSet(portSet)
		}

		// Live socket fallback for server-side tunnels where remote IP isn't stored in config
		if dt.PeerHost == "" && dt.TunnelPort > 0 {
			if peerIP, ok := livePeerByPort[dt.TunnelPort]; ok {
				dt.PeerHost = peerIP
			}
		}
		if dt.Transport == "" {
			dt.Transport = "tcp"
		}
		result = append(result, dt)
	}
	return result
}

// enrichDetectedFromPeer fills missing Ports / Token / Subnet / Transport on a detected tunnel
// by matching against parsed tunnels from the opposite peer server (crucial when adopting from Foreign side,
// where Backhaul [client], Kernel .2, and GOST relay configs do not list forwarded ports).
func enrichDetectedFromPeer(dt *DetectedMCTunnel, peerTuns []DetectedMCTunnel) {
	if dt == nil || len(peerTuns) == 0 {
		return
	}
	var best *DetectedMCTunnel
	for i := range peerTuns {
		pt := &peerTuns[i]
		if dt.OrigID > 0 && pt.OrigID == dt.OrigID && strings.EqualFold(pt.Engine, dt.Engine) {
			best = pt
			break
		}
		if best == nil && strings.EqualFold(pt.Engine, dt.Engine) && dt.TunnelPort > 0 && pt.TunnelPort == dt.TunnelPort {
			best = pt
		}
		if best == nil && strings.EqualFold(pt.Engine, dt.Engine) && dt.Subnet != "" && pt.Subnet == dt.Subnet {
			best = pt
		}
	}
	if best == nil {
		return
	}
	if dt.Ports == "" && best.Ports != "" {
		dt.Ports = best.Ports
	}
	if dt.Token == "" && best.Token != "" {
		dt.Token = best.Token
	}
	if dt.Subnet == "" && best.Subnet != "" {
		dt.Subnet = best.Subnet
	}
	if (dt.Transport == "" || dt.Transport == "tcp") && best.Transport != "" {
		dt.Transport = best.Transport
	}
	if dt.TunnelPort == 0 && best.TunnelPort > 0 {
		dt.TunnelPort = best.TunnelPort
	}
}

// portsOverlapOrEqual returns true when both port lists are non-empty and either identical
// or every port of one side is already covered by the other.
func portsOverlapOrEqual(portsA, portsB string) bool {
	_, listA, errA := normalizePorts(portsA)
	_, listB, errB := normalizePorts(portsB)
	if errA != nil || errB != nil || len(listA) == 0 || len(listB) == 0 {
		return false
	}
	setA := make(map[int]bool, len(listA))
	for _, p := range listA {
		setA[p] = true
	}
	setB := make(map[int]bool, len(listB))
	for _, p := range listB {
		setB[p] = true
	}
	allAInB := true
	for p := range setA {
		if !setB[p] {
			allAInB = false
			break
		}
	}
	if allAInB {
		return true
	}
	allBInA := true
	for p := range setB {
		if !setA[p] {
			allBInA = false
			break
		}
	}
	return allBInA
}

// detectedMatchesExistingTunnel returns true if a detected tunnel on srv already exists in the panel DB
// by ID, control port, token, subnet, or matching (source server + destination server + forwarded ports).
func detectedMatchesExistingTunnel(t *DetectedMCTunnel, srvID int64, et db.Tunnel, srvByID map[int64]*db.Server) bool {
	if et.Status == "deleted" {
		return false
	}
	if et.IranServerID != srvID && et.ForeignServerID != srvID {
		return false
	}
	if t.OrigID > 0 && et.ID == t.OrigID {
		return true
	}
	if strings.EqualFold(et.Engine, t.Engine) && t.TunnelPort > 0 && et.TunnelPort == t.TunnelPort {
		return true
	}
	etPeerID := et.ForeignServerID
	if et.ForeignServerID == srvID {
		etPeerID = et.IranServerID
	}
	samePeer := t.PeerServerID > 0 && t.PeerServerID == etPeerID
	if !samePeer && t.PeerHost != "" {
		if pSrv := srvByID[etPeerID]; pSrv != nil && hostMatches(t.PeerHost, pSrv) {
			samePeer = true
		}
	}
	if samePeer {
		if t.Ports != "" && et.Ports != "" && portsOverlapOrEqual(t.Ports, et.Ports) {
			return true
		}
		if t.Token != "" && et.Token != "" && t.Token == et.Token {
			return true
		}
		if t.Subnet != "" && et.Subnet != "" && t.Subnet == et.Subnet {
			return true
		}
	}
	// On the same entry (Iran) server, identical forwarded port sets cannot belong to a separate tunnel
	if t.Side == "iran" && et.IranServerID == srvID && t.Ports != "" && et.Ports != "" && portsOverlapOrEqual(t.Ports, et.Ports) {
		return true
	}
	return false
}

func (h *Handler) scanMControlOnServer(srv *db.Server) ([]DetectedMCTunnel, []MissingMCPeer, error) {
	res := h.runOnServer(srv, mcTunnelScanScript, 25*time.Second)
	if res.Err != nil && res.Output == "" {
		return nil, nil, res.Err
	}
	tuns := parseMControlScan(res.Output, srv)
	existingSrvs, _ := h.store.ListServers()
	existingTuns, _ := h.store.ListTunnels()
	srvByID := make(map[int64]*db.Server, len(existingSrvs))
	for j := range existingSrvs {
		srvByID[existingSrvs[j].ID] = &existingSrvs[j]
	}

	missingMap := map[string]*MissingMCPeer{}
	needPeerEnrich := map[int64]bool{}
	for i := range tuns {
		t := &tuns[i]
		// Check if created by THIS panel instance or already tracked in this panel's database
		myPID := h.panelInstanceID()
		if (myPID != "" && t.PanelID == myPID) || t.OrigID >= 9000 || !t.Active {
			t.AlreadyInPanel = true
		}
		for _, et := range existingTuns {
			if detectedMatchesExistingTunnel(t, srv.ID, et, srvByID) {
				t.AlreadyInPanel = true
				break
			}
		}
		// Check if peer host already exists in this panel
		if t.PeerHost != "" {
			for j := range existingSrvs {
				if existingSrvs[j].ID != srv.ID && hostMatches(t.PeerHost, &existingSrvs[j]) {
					t.PeerServerID = existingSrvs[j].ID
					t.PeerServerName = existingSrvs[j].Name
					break
				}
			}
			if t.PeerServerID == 0 && !t.AlreadyInPanel {
				mp, ok := missingMap[t.PeerHost]
				if !ok {
					sRole := "foreign"
					if t.Side == "foreign" {
						sRole = "iran"
					}
					mp = &MissingMCPeer{Host: t.PeerHost, SuggestedRole: sRole}
					missingMap[t.PeerHost] = mp
				}
				mp.TunnelCount++
			}
		}
		if !t.AlreadyInPanel && t.Ports == "" && t.PeerServerID > 0 {
			needPeerEnrich[t.PeerServerID] = true
		}
	}

	// Cross-server peer resolution: if any unadopted tunnel (especially on an Iran server where
	// Backhaul/Rathole [server] configs don't store Foreign IP and sockets may be momentarily idle)
	// still has PeerServerID == 0, check opposite-role servers in the panel by matching Token or TunnelPort+Engine!
	needPeerResolve := false
	for i := range tuns {
		if !tuns[i].AlreadyInPanel && tuns[i].PeerServerID == 0 {
			needPeerResolve = true
			break
		}
	}
	if needPeerResolve && len(existingSrvs) > 1 {
		srvIsIran := strings.EqualFold(srv.Role, "iran") || strings.EqualFold(srv.CountryCode, "IR")
		var oppSrvs []db.Server
		for _, es := range existingSrvs {
			if es.ID == srv.ID {
				continue
			}
			esIsIran := strings.EqualFold(es.Role, "iran") || strings.EqualFold(es.CountryCode, "IR")
			if esIsIran != srvIsIran {
				oppSrvs = append(oppSrvs, es)
			}
		}
		if len(oppSrvs) > 14 {
			oppSrvs = oppSrvs[:14]
		}
		if len(oppSrvs) > 0 {
			type oppScanRes struct {
				srv  db.Server
				tuns []DetectedMCTunnel
			}
			oppResults := make([]oppScanRes, len(oppSrvs))
			var owg sync.WaitGroup
			osem := make(chan struct{}, 5)
			for idxO, osrv := range oppSrvs {
				iO, sO := idxO, osrv
				owg.Add(1)
				osem <- struct{}{}
				go func() {
					defer owg.Done()
					defer func() { <-osem }()
					fullSrv, ferr := h.store.GetServerWithSecret(sO.ID)
					if ferr != nil || fullSrv == nil {
						return
					}
					oRes := h.runOnServer(fullSrv, mcTunnelScanScript, 12*time.Second)
					if oRes.Err != nil && oRes.Output == "" {
						return
					}
					oppResults[iO] = oppScanRes{srv: sO, tuns: parseMControlScan(oRes.Output, fullSrv)}
				}()
			}
			owg.Wait()

			for i := range tuns {
				t := &tuns[i]
				if t.AlreadyInPanel || t.PeerServerID > 0 {
					continue
				}
				for _, or := range oppResults {
					if or.srv.ID == 0 || len(or.tuns) == 0 {
						continue
					}
					matched := false
					for _, pt := range or.tuns {
						if !strings.EqualFold(pt.Engine, t.Engine) {
							continue
						}
						// Strong match 1: identical tunnel Token
						if t.Token != "" && pt.Token != "" && t.Token == pt.Token {
							matched = true
						}
						// Strong match 2: opposite side explicitly points to this server + same TunnelPort or Subnet
						if !matched && pt.PeerHost != "" && hostMatches(pt.PeerHost, srv) {
							if (t.TunnelPort > 0 && pt.TunnelPort == t.TunnelPort) ||
								(t.Subnet != "" && pt.Subnet == t.Subnet) ||
								(t.OrigID > 0 && pt.OrigID == t.OrigID) {
								matched = true
							}
						}
						if matched {
							t.PeerServerID = or.srv.ID
							t.PeerServerName = or.srv.Name
							if t.PeerHost == "" {
								t.PeerHost = or.srv.Host
							}
							if t.Ports == "" && pt.Ports != "" {
								t.Ports = pt.Ports
							}
							if t.Token == "" && pt.Token != "" {
								t.Token = pt.Token
							}
							delete(missingMap, t.PeerHost)
							break
						}
					}
					if matched {
						break
					}
				}
			}
		}
	}

	// Enrich missing forwarded ports from known peer servers (e.g. scanning Foreign Backhaul/Kernel/GOST)
	if len(needPeerEnrich) > 0 {
		peerCache := map[int64][]DetectedMCTunnel{}
		var pmu sync.Mutex
		var pwg sync.WaitGroup
		for pid := range needPeerEnrich {
			peerID := pid
			pwg.Add(1)
			go func() {
				defer pwg.Done()
				pSrv, perr := h.store.GetServerWithSecret(peerID)
				if perr != nil || pSrv == nil {
					return
				}
				pRes := h.runOnServer(pSrv, mcTunnelScanScript, 18*time.Second)
				if pRes.Err != nil && pRes.Output == "" {
					return
				}
				parsed := parseMControlScan(pRes.Output, pSrv)
				pmu.Lock()
				peerCache[peerID] = parsed
				pmu.Unlock()
			}()
		}
		pwg.Wait()
		for i := range tuns {
			if tuns[i].Ports == "" && tuns[i].PeerServerID > 0 {
				enrichDetectedFromPeer(&tuns[i], peerCache[tuns[i].PeerServerID])
			}
		}
	}

	// Final post-enrichment dedup pass: now that PeerServerID & Ports have been resolved from peer servers,
	// suppress any tunnel that matches an existing panel tunnel by (source server, destination server, forwarded ports).
	finalMissingMap := map[string]*MissingMCPeer{}
	for i := range tuns {
		t := &tuns[i]
		if !t.AlreadyInPanel {
			for _, et := range existingTuns {
				if detectedMatchesExistingTunnel(t, srv.ID, et, srvByID) {
					t.AlreadyInPanel = true
					break
				}
			}
		}
		if !t.AlreadyInPanel && t.PeerServerID == 0 && t.PeerHost != "" {
			mp, ok := finalMissingMap[t.PeerHost]
			if !ok {
				sRole := "foreign"
				if t.Side == "foreign" {
					sRole = "iran"
				}
				mp = &MissingMCPeer{Host: t.PeerHost, SuggestedRole: sRole}
				finalMissingMap[t.PeerHost] = mp
			}
			mp.TunnelCount++
		}
	}

	var missing []MissingMCPeer
	for _, mp := range finalMissingMap {
		missing = append(missing, *mp)
	}
	sort.Slice(missing, func(i, j int) bool { return missing[i].Host < missing[j].Host })
	return tuns, missing, nil
}

func (h *Handler) handleScanMControl(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	tuns, missing, err := h.scanMControlOnServer(srv)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "found": false, "error": err.Error(), "tunnels": []any{}, "missing_peers": []any{}})
		return
	}
	newCount := 0
	for _, t := range tuns {
		if !t.AlreadyInPanel {
			newCount++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"found":         newCount > 0,
		"new_count":     newCount,
		"tunnels":       tuns,
		"missing_peers": missing,
	})
}

type adoptPeerInput struct {
	Host     string `json:"host"`
	Name     string `json:"name"`
	Role     string `json:"role"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	AuthType string `json:"auth_type"`
	Secret   string `json:"secret"`
}

type adoptMControlReq struct {
	Units    []string         `json:"units"`
	AddPeers []adoptPeerInput `json:"add_peers"`
	PeerMap  map[string]int64 `json:"peer_map"`
}

func renameMCUnitScript(oldID, newID int64, panelID string) string {
	oldU := fmt.Sprintf("mcontrol-tun-%d", oldID)
	newU := fmt.Sprintf("mcontrol-tun-%d", newID)
	stamp := ""
	if pid := strings.TrimSpace(panelID); pid != "" {
		stamp = fmt.Sprintf(`
if [ -f "/etc/systemd/system/%[1]s.service" ]; then
  sed -i '/^# *MControl-Panel-ID:/d' "/etc/systemd/system/%[1]s.service" 2>/dev/null || true
  sed -i 's/^\[Unit\]$/[Unit]\n# MControl-Panel-ID: %[2]s/' "/etc/systemd/system/%[1]s.service" 2>/dev/null || true
  systemctl daemon-reload 2>/dev/null || true
fi`, newU, pid)
	}
	if oldID <= 0 || oldID == newID {
		return stamp
	}
	oldIf := fmt.Sprintf("mctun%d", oldID)
	newIf := fmt.Sprintf("mctun%d", newID)
	oldVip := fmt.Sprintf("mcvip%d", oldID)
	newVip := fmt.Sprintf("mcvip%d", newID)
	oldTag := fmt.Sprintf("mc_tun_%d", oldID)
	newTag := fmt.Sprintf("mc_tun_%d", newID)
	return fmt.Sprintf(`if [ -f "/etc/systemd/system/%[1]s.service" ] && [ ! -f "/etc/systemd/system/%[2]s.service" ]; then
  was_active=0
  systemctl is-active --quiet "%[1]s.service" && was_active=1
  systemctl disable --now "%[1]s.service" 2>/dev/null || true
  ip link del "%[3]s" 2>/dev/null || true
  ip tunnel del "%[3]s" 2>/dev/null || true
  ip link del "sit_%[3]s" 2>/dev/null || true
  ip tunnel del "sit_%[3]s" 2>/dev/null || true
  ip link del "%[5]s" 2>/dev/null || true
  (
    flock -w 10 200 2>/dev/null || true
    for tbl in nat raw mangle filter; do
      for ipt in iptables ip6tables; do
        command -v "$ipt" >/dev/null 2>&1 || continue
        if "$ipt"-save -t "$tbl" 2>/dev/null | grep -qE "%[7]s([^0-9]|$)"; then
          "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE "%[7]s([^0-9]|$)" | "$ipt"-restore -c -w 5 -T "$tbl" 2>/dev/null || "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE "%[7]s([^0-9]|$)" | "$ipt"-restore -c -w 5 2>/dev/null || true
        fi
      done
    done
  ) 200>/run/mc-ipt.lock
  for ext in toml yaml yml mpulse.json json sh key; do
    [ -f "/etc/mcontrol/tunnels/%[1]s.$ext" ] && mv -f "/etc/mcontrol/tunnels/%[1]s.$ext" "/etc/mcontrol/tunnels/%[2]s.$ext"
  done
  for sfx in -prep.sh -stop.sh -tls.pfx -tls.crt -ca.crt; do
    [ -f "/etc/mcontrol/tunnels/%[1]s$sfx" ] && mv -f "/etc/mcontrol/tunnels/%[1]s$sfx" "/etc/mcontrol/tunnels/%[2]s$sfx"
  done
  for sf in "/etc/mcontrol/tunnels/%[2]s.sh" "/etc/mcontrol/tunnels/%[2]s-prep.sh" "/etc/mcontrol/tunnels/%[2]s-stop.sh" "/etc/mcontrol/tunnels/%[2]s.toml" "/etc/mcontrol/tunnels/%[2]s.yaml" "/etc/mcontrol/tunnels/%[2]s.yml" "/etc/mcontrol/tunnels/%[2]s.mpulse.json" "/etc/mcontrol/tunnels/%[2]s.json"; do
    if [ -f "$sf" ]; then
      sed -i -E "s/%[1]s([^0-9]|$)/%[2]s\1/g; s/%[3]s([^0-9]|$)/%[4]s\1/g; s/%[5]s([^0-9]|$)/%[6]s\1/g; s/%[7]s([^0-9]|$)/%[8]s\1/g" "$sf" 2>/dev/null || true
    fi
  done
  for sf in "/etc/mcontrol/tunnels/%[2]s.sh" "/etc/mcontrol/tunnels/%[2]s-prep.sh" "/etc/mcontrol/tunnels/%[2]s-stop.sh"; do
    [ -f "$sf" ] && chmod 755 "$sf" 2>/dev/null || true
  done
  sed -E "s/%[1]s([^0-9]|$)/%[2]s\1/g; s/%[3]s([^0-9]|$)/%[4]s\1/g; s/%[5]s([^0-9]|$)/%[6]s\1/g; s/%[7]s([^0-9]|$)/%[8]s\1/g" "/etc/systemd/system/%[1]s.service" > "/etc/systemd/system/%[2]s.service"
  rm -f "/etc/systemd/system/%[1]s.service"%[9]s
  systemctl daemon-reload
  systemctl enable "%[2]s.service" 2>/dev/null || true
  [ "$was_active" = "1" ] && systemctl restart "%[2]s.service" 2>/dev/null || true
fi`, oldU, newU, oldIf, newIf, oldVip, newVip, oldTag, newTag, stamp)
}

func (h *Handler) handleAdoptMControl(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	var req adoptMControlReq
	if !readJSON(w, r, &req) {
		return
	}
	if len(req.Units) == 0 {
		fail(w, http.StatusBadRequest, "no tunnels selected to adopt")
		return
	}

	var addedServers []map[string]any
	var warnings []string

	// Step 1: Add any requested missing peer servers first
	existingSrvs, _ := h.store.ListServers()
	for _, ap := range req.AddPeers {
		host := strings.TrimSpace(ap.Host)
		if host == "" || strings.TrimSpace(ap.Secret) == "" {
			continue
		}
		if !validHostRe.MatchString(host) {
			warnings = append(warnings, "invalid peer host skipped: "+host)
			continue
		}
		already := false
		for j := range existingSrvs {
			if hostMatches(host, &existingSrvs[j]) {
				already = true
				break
			}
		}
		if already {
			continue
		}
		port := ap.Port
		if port <= 0 {
			port = 22
		}
		user := strings.TrimSpace(ap.Username)
		if user == "" {
			user = "root"
		}
		authType := strings.TrimSpace(ap.AuthType)
		if authType != "key" {
			authType = "password"
		}
		name := strings.TrimSpace(ap.Name)
		if name == "" {
			name = host
		}

		var (
			g      geo.Info
			pingMs string
			authR  sshclient.Result
			wg     sync.WaitGroup
		)
		wg.Add(3)
		go func() { defer wg.Done(); g = geo.LookupWithProxy(host, h.geoSocksProxy()) }()
		go func() { defer wg.Done(); pingMs = sshclient.MeasurePingFromMaster(host, port) }()
		go func() {
			defer wg.Done()
			authR = sshclient.Run(sshclient.Target{Host: host, Port: port, User: user, Secret: ap.Secret, AuthType: authType}, "true", 8*time.Second, 8*time.Second)
		}()
		wg.Wait()

		if authR.Err != nil {
			warnings = append(warnings, fmt.Sprintf("peer %s SSH failed: %v", host, authR.Err))
			continue
		}
		role := strings.TrimSpace(ap.Role)
		if role == "" || role == "auto" {
			if strings.EqualFold(g.CountryCode, "IR") {
				role = "iran"
			} else {
				role = "foreign"
			}
		}
		newSrv := &db.Server{
			Name:        name,
			Role:        role,
			Host:        host,
			Port:        port,
			Username:    user,
			Password:    ap.Secret,
			AuthType:    authType,
			HostKey:     authR.HostKey,
			Country:     g.Country,
			CountryCode: g.CountryCode,
			Datacenter:  g.Datacenter,
			Status:      "online",
			CPU:         "---",
			RAM:         "---",
			Uptime:      "---",
			IPv4:        host,
			PingMs:      pingMs,
		}
		if qErr := h.checkLicenseQuota("servers"); qErr != nil {
			warnings = append(warnings, fmt.Sprintf("peer %s skipped: %v", host, qErr))
			continue
		}
		newSrvID, addErr := h.store.AddServer(newSrv)
		if addErr != nil {
			warnings = append(warnings, fmt.Sprintf("peer %s save failed: %v", host, addErr))
			continue
		}
		newSrv.ID = newSrvID
		existingSrvs = append(existingSrvs, *newSrv)
		addedServers = append(addedServers, map[string]any{"id": newSrvID, "name": name, "host": host, "role": role})
		go func(sid int64) { _, _ = h.probeServer(sid) }(newSrvID)
	}

	// Step 2: Re-scan server to get fresh parsed tunnels & updated peer links
	detected, _, scanErr := h.scanMControlOnServer(srv)
	if scanErr != nil {
		fail(w, http.StatusBadGateway, "re-scan failed: "+scanErr.Error())
		return
	}
	want := map[string]bool{}
	for _, u := range req.Units {
		want[strings.TrimSpace(u)] = true
	}

	// Cache opposite peer scans so any tunnel missing Ports (e.g. adopted from Foreign via peer_map) pulls Ports from Iran!
	peerScanCache := map[int64][]DetectedMCTunnel{}
	loadPeerTuns := func(pid int64) []DetectedMCTunnel {
		if pid <= 0 {
			return nil
		}
		if cached, ok := peerScanCache[pid]; ok {
			return cached
		}
		pSrv, perr := h.store.GetServerWithSecret(pid)
		if perr != nil || pSrv == nil {
			peerScanCache[pid] = nil
			return nil
		}
		pRes := h.runOnServer(pSrv, mcTunnelScanScript, 18*time.Second)
		if pRes.Err != nil && pRes.Output == "" {
			peerScanCache[pid] = nil
			return nil
		}
		parsed := parseMControlScan(pRes.Output, pSrv)
		peerScanCache[pid] = parsed
		return parsed
	}

	var adopted []map[string]any
	for _, dt := range detected {
		if !want[dt.Unit] || dt.AlreadyInPanel {
			continue
		}
		peerID := dt.PeerServerID
		if req.PeerMap != nil && req.PeerMap[dt.Unit] > 0 {
			peerID = req.PeerMap[dt.Unit]
		}
		if peerID == 0 {
			warnings = append(warnings, fmt.Sprintf("%s skipped: peer server (%s) is not in panel", dt.Unit, dt.PeerHost))
			continue
		}
		// If Ports/Token/Subnet are still missing (e.g. adopted from Foreign node via manual Peer dropdown), pull from peer server!
		if dt.Ports == "" || dt.Token == "" {
			enrichDetectedFromPeer(&dt, loadPeerTuns(peerID))
		}
		var iranID, forID int64
		if dt.Side == "foreign" {
			forID = srv.ID
			iranID = peerID
		} else {
			iranID = srv.ID
			forID = peerID
		}
		status := "stopped"
		if dt.Active {
			status = "active"
		}
		fwd := "internal"
		if dt.Engine == "gre" || dt.Engine == "ip6gre" || dt.Engine == "ipip" || dt.Engine == "vxlan" {
			fwd = "iptables"
		}
		if qErr := h.checkLicenseQuota("tunnels"); qErr != nil {
			warnings = append(warnings, fmt.Sprintf("%s skipped: %v", dt.Unit, qErr))
			continue
		}
		tRec := &db.Tunnel{
			Name:            dt.Name,
			Engine:          dt.Engine,
			Transport:       dt.Transport,
			IranServerID:    iranID,
			ForeignServerID: forID,
			TunnelPort:      dt.TunnelPort,
			Token:           dt.Token,
			Ports:           dt.Ports,
			Forwarder:       fwd,
			Subnet:          dt.Subnet,
			Status:          status,
		}
		newID, addErr := h.store.AddTunnel(tRec)
		if addErr != nil {
			warnings = append(warnings, fmt.Sprintf("%s DB error: %v", dt.Unit, addErr))
			continue
		}
		// Keep systemd unit ID synchronized & stamped with this panel's ID on both sides
		if syncCmd := strings.TrimSpace(renameMCUnitScript(dt.OrigID, newID, h.panelInstanceID())); syncCmd != "" {
			iranSrv, _ := h.store.GetServerWithSecret(iranID)
			forSrv, _ := h.store.GetServerWithSecret(forID)
			var rwg sync.WaitGroup
			if iranSrv != nil {
				rwg.Add(1)
				go func() { defer rwg.Done(); _ = h.runOnServer(iranSrv, syncCmd, 20*time.Second) }()
			}
			if forSrv != nil {
				rwg.Add(1)
				go func() { defer rwg.Done(); _ = h.runOnServer(forSrv, syncCmd, 20*time.Second) }()
			}
			rwg.Wait()
		}
		h.invalidateServerBinCache(iranID)
		h.invalidateServerBinCache(forID)
		adopted = append(adopted, map[string]any{
			"id":     newID,
			"name":   dt.Name,
			"engine": dt.Engine,
			"ports":  dt.Ports,
			"unit":   fmt.Sprintf("mcontrol-tun-%d", newID),
			"status": status,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"adopted":       adopted,
		"added_servers": addedServers,
		"warnings":      warnings,
	})
}

var validAdoptUnitRe = regexp.MustCompile(`^mcontrol-tun-([0-9]+)$`)

// handleDeleteDetectedMControl permanently stops and removes unwanted MControl tunnel units
// directly from the remote server (systemd service, config files, kernel/vip iface, and iptables rules).
func (h *Handler) handleDeleteDetectedMControl(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	var req struct {
		Units []string `json:"units"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if len(req.Units) == 0 {
		fail(w, http.StatusBadRequest, "no tunnel units specified")
		return
	}

	// Guard against deleting tunnels currently tracked and managed in this panel's DB on this server.
	trackedOnSrv := map[string]bool{}
	if allTuns, lerr := h.store.ListTunnels(); lerr == nil {
		for _, tu := range allTuns {
			if tu.Status == "deleted" {
				continue
			}
			if tu.IranServerID == id || tu.ForeignServerID == id {
				trackedOnSrv[fmt.Sprintf("mcontrol-tun-%d", tu.ID)] = true
			}
		}
	}

	var deleted []string
	var skippedTracked []string
	var sb strings.Builder
	for _, rawU := range req.Units {
		u := strings.TrimSuffix(strings.TrimSpace(rawU), ".service")
		mm := validAdoptUnitRe.FindStringSubmatch(u)
		if mm == nil {
			continue
		}
		if trackedOnSrv[u] {
			skippedTracked = append(skippedTracked, u)
			continue
		}
		num := mm[1]
		tag := "mc_tun_" + num
		ifName := "mctun" + num
		sitName := "sit_" + ifName
		vipName := "mcvip" + num
		fmt.Fprintf(&sb, `MP_IF=""
if [ -f "/etc/mcontrol/tunnels/%[1]s.mpulse.json" ]; then
  _MPB=$(command -v mpulse 2>/dev/null || ([ -x /usr/local/bin/mpulse ] && echo /usr/local/bin/mpulse) || true)
  if [ -n "$_MPB" ]; then
    MP_IF=$("$_MPB" -c "/etc/mcontrol/tunnels/%[1]s.mpulse.json" -check 2>/dev/null | sed -nE 's/.*iface=([a-zA-Z0-9_]+).*/\1/p' | head -n1 || true)
  fi
fi
systemctl disable --now %[1]s.service 2>/dev/null || true
rm -f /etc/systemd/system/%[1]s.service /etc/mcontrol/tunnels/%[1]s[._-]* 2>/dev/null || true
ip link del %[2]s 2>/dev/null || true
ip tunnel del %[2]s 2>/dev/null || true
ip -6 tunnel del %[2]s 2>/dev/null || true
ip link del %[5]s 2>/dev/null || true
ip tunnel del %[5]s 2>/dev/null || true
ip -6 tunnel del %[5]s 2>/dev/null || true
ip link del %[4]s 2>/dev/null || true
if [ -n "$MP_IF" ]; then
  ip link del "$MP_IF" 2>/dev/null || true
  ip tunnel del "$MP_IF" 2>/dev/null || true
  ip -6 tunnel del "$MP_IF" 2>/dev/null || true
fi
(
  flock -w 10 200 2>/dev/null || true
  for tbl in nat raw mangle filter; do
    for ipt in iptables ip6tables; do
      command -v "$ipt" >/dev/null 2>&1 || continue
      if "$ipt"-save -t "$tbl" 2>/dev/null | grep -qE "%[3]s([^0-9]|$)"; then
        "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE "%[3]s([^0-9]|$)" | "$ipt"-restore -c -w 5 -T "$tbl" 2>/dev/null || "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE "%[3]s([^0-9]|$)" | "$ipt"-restore -c -w 5 2>/dev/null || true
      fi
      if [ -n "$MP_IF" ] && "$ipt"-save -t "$tbl" 2>/dev/null | grep -q "mpulse_${MP_IF}"; then
        "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -v "mpulse_${MP_IF}" | "$ipt"-restore -c -w 5 -T "$tbl" 2>/dev/null || "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -v "mpulse_${MP_IF}" | "$ipt"-restore -c -w 5 2>/dev/null || true
      fi
    done
  done
) 200>/run/mc-ipt.lock
`, u, ifName, tag, vipName, sitName)
		deleted = append(deleted, u)
	}
	if len(deleted) == 0 {
		if len(skippedTracked) > 0 {
			fail(w, http.StatusConflict, "cannot remove active panel-managed tunnel(s) via adopt cleanup; delete them from the Tunnels tab instead: "+strings.Join(skippedTracked, ", "))
			return
		}
		fail(w, http.StatusBadRequest, "no valid mcontrol-tun-* unit names provided")
		return
	}
	sb.WriteString("systemctl daemon-reload 2>/dev/null || true\necho MC_DEL_OK\n")

	res := h.runOnServer(srv, sb.String(), 30*time.Second)
	if res.Err != nil && !strings.Contains(res.Output, "MC_DEL_OK") {
		fail(w, http.StatusBadGateway, "failed to remove tunnel(s) from server: "+res.Err.Error())
		return
	}
	h.invalidateServerBinCache(id)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"deleted": deleted,
		"message": fmt.Sprintf("Removed %d tunnel(s) from %s", len(deleted), srv.Name),
	})
}
