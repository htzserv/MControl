package api

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/htzserv/MControl/internal/sshclient"
)

var safeRouteHostRx = regexp.MustCompile(`^[A-Za-z0-9.\-]{1,253}$`)

func isSafeRouteHost(h string) bool {
	h = strings.Trim(strings.TrimSpace(h), "[]")
	if h == "" {
		return false
	}
	if net.ParseIP(h) != nil {
		return true
	}
	return safeRouteHostRx.MatchString(h)
}

type routeProbeCheck struct {
	Key     string `json:"key"`
	LabelEN string `json:"label_en"`
	LabelFA string `json:"label_fa"`
	OK      bool   `json:"ok"`
	Status  string `json:"status"` // "ok" | "warn" | "fail"
	Detail  string `json:"detail"`
}

type routeRecommendation struct {
	Rank           int    `json:"rank"`
	Engine         string `json:"engine"`          // canonical DB engine ("mpulse")
	UIEngine       string `json:"ui_engine"`       // "mpulse_direct" | "mpulse_rev"
	Transport      string `json:"transport"`       // e.g. "pulse-reality"
	IPMode         string `json:"ip_mode"`         // "v4" | "v6"
	TLSFingerprint string `json:"tls_fingerprint"` // "chrome" | "firefox"
	TLSFragment    bool   `json:"tls_fragment"`
	Label          string `json:"label"`
	ReasonEN       string `json:"reason_en"`
	ReasonFA       string `json:"reason_fa"`
	Score          int    `json:"score"`
}

// handleTunnelRouteProfile implements the fast (~5-8s) "Ping & Test" Route & DPI Profiler.
// It runs bidirectional IPv4/IPv6 ping alongside firewall-aware ephemeral Direct TCP,
// Reverse TCP, UDP, TLS/SNI, and Kernel IPsec probes between Iran and Foreign servers,
// returning live route diagnostics and ranked protocol recommendations.
func (h *Handler) handleTunnelRouteProfile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IranServerID    int64 `json:"iran_server_id"`
		ForeignServerID int64 `json:"foreign_server_id"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.IranServerID <= 0 || req.ForeignServerID <= 0 || req.IranServerID == req.ForeignServerID {
		fail(w, http.StatusBadRequest, "select two distinct servers (Iran & Foreign)")
		return
	}
	iran, err := h.store.GetServerWithSecret(req.IranServerID)
	if err != nil {
		fail(w, http.StatusNotFound, "Iran server not found")
		return
	}
	foreign, err := h.store.GetServerWithSecret(req.ForeignServerID)
	if err != nil {
		fail(w, http.StatusNotFound, "Foreign server not found")
		return
	}

	irV4 := effectiveServerIPv4(iran)
	frV4 := effectiveServerIPv4(foreign)
	irV6 := strings.TrimSpace(iran.IPv6)
	frV6 := strings.TrimSpace(foreign.IPv6)

	var wg6 sync.WaitGroup
	if !strings.Contains(irV6, ":") {
		wg6.Add(1)
		go func() { defer wg6.Done(); irV6 = h.probeServerGlobalIPv6(iran) }()
	}
	if !strings.Contains(frV6, ":") {
		wg6.Add(1)
		go func() { defer wg6.Done(); frV6 = h.probeServerGlobalIPv6(foreign) }()
	}
	wg6.Wait()

	hasIrV4 := irV4 != "" && !strings.EqualFold(irV4, "N/A") && isSafeRouteHost(irV4)
	hasFrV4 := frV4 != "" && !strings.EqualFold(frV4, "N/A") && isSafeRouteHost(frV4)
	hasIrV6 := strings.Contains(irV6, ":") && !strings.HasPrefix(strings.ToLower(irV6), "fe80:") && net.ParseIP(irV6) != nil
	hasFrV6 := strings.Contains(frV6, ":") && !strings.HasPrefix(strings.ToLower(frV6), "fe80:") && net.ParseIP(frV6) != nil

	var p4IF, p4FI, p6IF, p6FI SmartPingStat
	var tcpDirectOK, tcpRevOK, udpOK, greOK, sit6to4OK, ipipOK, tcp6OK, tlsSNIOK, kernelOK bool
	var tcpDirectMs, tcpRevMs, greMs, sit6to4Ms, ipipMs, tcp6Ms int
	var udpDetail, greDetail, sit6to4Detail, ipipDetail, tcp6Detail, tlsDetail, natMTUDetail, kernelDetail string
	var natIsBehind bool
	var nicMTU int

	var wg sync.WaitGroup
	if hasFrV4 {
		wg.Add(1)
		go func() { defer wg.Done(); p4IF = h.smartPingOne(iran, frV4, false) }()
	}
	if hasIrV4 {
		wg.Add(1)
		go func() { defer wg.Done(); p4FI = h.smartPingOne(foreign, irV4, false) }()
	}
	if hasFrV6 {
		wg.Add(1)
		go func() { defer wg.Done(); p6IF = h.smartPingOne(iran, frV6, true) }()
	}
	if hasIrV6 {
		wg.Add(1)
		go func() { defer wg.Done(); p6FI = h.smartPingOne(foreign, irV6, true) }()
	}

	frSSHPort := foreign.Port
	if frSSHPort <= 0 || frSSHPort > 65535 {
		frSSHPort = 22
	}
	irSSHPort := iran.Port
	if irSSHPort <= 0 || irSSHPort > 65535 {
		irSSHPort = 22
	}

	// Probe 1 (Iran -> Foreign): Ephemeral firewall-opened TCP, IPv6 TCP, UDP, GRE (47), 6to4/SIT (41),
	// and IPIP (4) echo responders on Foreign, plus TLS/SNI, NAT/NIC MTU & Kernel module checks on Iran.
	if hasFrV4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			base := int(time.Now().UnixNano() % 900)
			frProbePort := 24200 + base
			tag := fmt.Sprintf("mc_rp_f_%d", frProbePort)
			irTag := fmt.Sprintf("mc_rp_i_%d", frProbePort)
			tokBase := fmt.Sprintf("%04d", base)
			frV6Arg := ""
			if hasIrV6 && hasFrV6 {
				frV6Arg = frV6
			}

			// Spin up 10.0s multi-protocol responder on Foreign with temporary iptables/ip6tables ACCEPT + cleanup trap
			frCmd := fmt.Sprintf(`(
  ( flock -w 5 200 2>/dev/null || true
    iptables -w 5 -I INPUT 1 -p tcp --dport %[1]d -m comment --comment %[2]s -j ACCEPT 2>/dev/null || true
    iptables -w 5 -I INPUT 1 -p udp --dport %[1]d -m comment --comment %[2]s -j ACCEPT 2>/dev/null || true
    iptables -w 5 -I INPUT 1 -p 47 -m comment --comment %[2]s -j ACCEPT 2>/dev/null || true
    iptables -w 5 -I INPUT 1 -p 41 -m comment --comment %[2]s -j ACCEPT 2>/dev/null || true
    iptables -w 5 -I INPUT 1 -p 4 -m comment --comment %[2]s -j ACCEPT 2>/dev/null || true
    ip6tables -w 5 -I INPUT 1 -p tcp --dport %[1]d -m comment --comment %[2]s -j ACCEPT 2>/dev/null || true
  ) 200>/run/mc-pt-ipt.lock
  cleanup() {
    ( flock -w 5 200 2>/dev/null || true
      iptables -w 5 -D INPUT -p tcp --dport %[1]d -m comment --comment %[2]s -j ACCEPT 2>/dev/null || true
      iptables -w 5 -D INPUT -p udp --dport %[1]d -m comment --comment %[2]s -j ACCEPT 2>/dev/null || true
      iptables -w 5 -D INPUT -p 47 -m comment --comment %[2]s -j ACCEPT 2>/dev/null || true
      iptables -w 5 -D INPUT -p 41 -m comment --comment %[2]s -j ACCEPT 2>/dev/null || true
      iptables -w 5 -D INPUT -p 4 -m comment --comment %[2]s -j ACCEPT 2>/dev/null || true
      ip6tables -w 5 -D INPUT -p tcp --dport %[1]d -m comment --comment %[2]s -j ACCEPT 2>/dev/null || true
    ) 200>/run/mc-pt-ipt.lock
  }
  trap cleanup EXIT
  if command -v python3 >/dev/null 2>&1; then
    python3 -c '
import socket, select, time
tb = b"%[3]s"
g_tok, g_ack = b"MCGRE" + tb, b"ACK_MCGRE" + tb
s_tok, s_ack = b"MCSIT" + tb, b"ACK_MCSIT" + tb
i_tok, i_ack = b"MCPIP" + tb, b"ACK_MCPIP" + tb
v6_hdr = b"\x60\x00\x00\x00\x00\x10\x3b\x40" + b"\xfd\x00" + b"\x00"*13 + b"\x01" + b"\xfd\x00" + b"\x00"*13 + b"\x02"
v4_hdr = b"\x45\x00\x00\x24\x00\x01\x00\x00\x40\xfd\x65\xda\x0a\xff\xff\x01\x0a\xff\xff\x02"
end = time.time() + 10.0
socks = []
st = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
st.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
su = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
su.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
st6 = sg = ss = si = None
try:
    st.bind(("0.0.0.0", %[1]d)); st.listen(4); st.setblocking(False); socks.append(st)
    su.bind(("0.0.0.0", %[1]d)); su.setblocking(False); socks.append(su)
    try:
        st6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        st6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        st6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        st6.bind(("::", %[1]d)); st6.listen(4); st6.setblocking(False); socks.append(st6)
    except Exception:
        st6 = None
    for proto_num, name in ((47, "g"), (41, "s"), (4, "i")):
        try:
            rs = socket.socket(socket.AF_INET, socket.SOCK_RAW, proto_num)
            rs.setblocking(False)
            socks.append(rs)
            if name == "g": sg = rs
            elif name == "s": ss = rs
            else: si = rs
        except Exception:
            pass
    while time.time() < end:
        r, _, _ = select.select(socks, [], [], 0.35)
        for s in r:
            if s is st or (st6 is not None and s is st6):
                try:
                    c, _ = s.accept()
                    c.sendall(b"MC_TCP_PONG")
                    c.close()
                except Exception:
                    pass
            elif s is su:
                try:
                    d, a = su.recvfrom(64)
                    su.sendto(b"MC_UDP_PONG", a)
                except Exception:
                    pass
            elif sg is not None and s is sg:
                try:
                    d, a = sg.recvfrom(512)
                    if g_tok in d and g_ack not in d:
                        sg.sendto(b"\x00\x00\x08\x00" + g_ack, (a[0], 0))
                except Exception:
                    pass
            elif ss is not None and s is ss:
                try:
                    d, a = ss.recvfrom(512)
                    if s_tok in d and s_ack not in d:
                        ss.sendto(v6_hdr + s_ack.ljust(16, b"0")[:16], (a[0], 0))
                except Exception:
                    pass
            elif si is not None and s is si:
                try:
                    d, a = si.recvfrom(512)
                    if i_tok in d and i_ack not in d:
                        si.sendto(v4_hdr + i_ack.ljust(16, b"0")[:16], (a[0], 0))
                except Exception:
                    pass
except Exception:
    pass
finally:
    for s in socks:
        try: s.close()
        except Exception: pass
' >/dev/null 2>&1
  fi
) </dev/null >/dev/null 2>&1 &
echo STARTED`, frProbePort, tag, tokBase)
			_ = h.runOnServer(foreign, frCmd, 5*time.Second)
			time.Sleep(260 * time.Millisecond)

			irCmd := fmt.Sprintf(`
HOST=%[1]s
PPORT=%[2]d
SSHPORT=%[3]d
TOKBASE=%[4]s
HOST6=%[5]s
IRPUB=%[6]s
IRTAG=%[7]s
( flock -w 5 200 2>/dev/null || true
  iptables -w 5 -I INPUT 1 -s "$HOST" -p 47 -m comment --comment "$IRTAG" -j ACCEPT 2>/dev/null || true
  iptables -w 5 -I INPUT 1 -s "$HOST" -p 41 -m comment --comment "$IRTAG" -j ACCEPT 2>/dev/null || true
  iptables -w 5 -I INPUT 1 -s "$HOST" -p 4 -m comment --comment "$IRTAG" -j ACCEPT 2>/dev/null || true
) 200>/run/mc-pt-ipt.lock
ir_cleanup() {
  ( flock -w 5 200 2>/dev/null || true
    iptables -w 5 -D INPUT -s "$HOST" -p 47 -m comment --comment "$IRTAG" -j ACCEPT 2>/dev/null || true
    iptables -w 5 -D INPUT -s "$HOST" -p 41 -m comment --comment "$IRTAG" -j ACCEPT 2>/dev/null || true
    iptables -w 5 -D INPUT -s "$HOST" -p 4 -m comment --comment "$IRTAG" -j ACCEPT 2>/dev/null || true
  ) 200>/run/mc-pt-ipt.lock
}
trap ir_cleanup EXIT
if command -v python3 >/dev/null 2>&1; then
  python3 - "$HOST" "$PPORT" "$SSHPORT" "$TOKBASE" "$HOST6" <<'PY'
import socket, sys, time, threading
host, pport, sshp, tb, host6 = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4].encode(), sys.argv[5].strip()
v6_hdr = b"\x60\x00\x00\x00\x00\x10\x3b\x40" + b"\xfd\x00" + b"\x00"*13 + b"\x01" + b"\xfd\x00" + b"\x00"*13 + b"\x02"
v4_hdr = b"\x45\x00\x00\x24\x00\x01\x00\x00\x40\xfd\x65\xda\x0a\xff\xff\x01\x0a\xff\xff\x02"
out = {}

def p_udp():
    ok, ms = False, 0
    su = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    su.settimeout(0.95)
    t0 = time.time()
    for _ in range(2):
        try:
            su.sendto(b"MC_UDP_PING", (host, pport))
            d, _ = su.recvfrom(64)
            if b"MC_UDP_PONG" in d:
                ok, ms = True, int((time.time() - t0) * 1000)
                break
        except Exception:
            pass
    su.close()
    out["udp"] = f"UDP_OK:{ms}" if ok else "UDP_FAIL"

def p_raw(key, proto, tag_pfx, payload, ack):
    res = f"{tag_pfx}_SKIP"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, proto)
        s.settimeout(0.95)
        t0 = time.time()
        for _ in range(2):
            try:
                s.sendto(payload, (host, 0))
                dl = time.time() + 0.95
                while time.time() < dl:
                    d, _ = s.recvfrom(512)
                    if ack in d:
                        res = f"{tag_pfx}_OK:{int((time.time() - t0) * 1000)}"
                        break
                if res.startswith(f"{tag_pfx}_OK:"):
                    break
            except socket.timeout:
                pass
        if not res.startswith(f"{tag_pfx}_OK:"):
            res = f"{tag_pfx}_FAIL"
        s.close()
    except PermissionError:
        res = f"{tag_pfx}_SKIP"
    except Exception:
        res = f"{tag_pfx}_FAIL"
    out[key] = res

def p_tcp():
    ok, ms = False, 0
    for port in (pport, sshp):
        t0 = time.time()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.8)
        try:
            s.connect((host, port))
            ok, ms = True, int((time.time() - t0) * 1000)
            s.close()
            break
        except Exception:
            s.close()
    out["tcp"] = f"TCP_OK:{ms}" if ok else "TCP_FAIL:0"

def p_tcp6():
    if not host6:
        out["tcp6"] = "TCP6_NONE"
        return
    ok, ms = False, 0
    for port in (pport, sshp):
        t0 = time.time()
        s6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s6.settimeout(1.8)
        try:
            s6.connect((host6, port))
            ok, ms = True, int((time.time() - t0) * 1000)
            s6.close()
            break
        except Exception:
            s6.close()
    out["tcp6"] = f"TCP6_OK:{ms}" if ok else "TCP6_FAIL"

threads = [
    threading.Thread(target=p_udp),
    threading.Thread(target=p_raw, args=("gre", 47, "GRE", b"\x00\x00\x08\x00MCGRE" + tb, b"ACK_MCGRE" + tb)),
    threading.Thread(target=p_raw, args=("sit", 41, "SIT", v6_hdr + (b"MCSIT" + tb).ljust(16, b"0")[:16], b"ACK_MCSIT" + tb)),
    threading.Thread(target=p_raw, args=("ipip", 4, "IPIP", v4_hdr + (b"MCPIP" + tb).ljust(16, b"0")[:16], b"ACK_MCPIP" + tb)),
    threading.Thread(target=p_tcp),
    threading.Thread(target=p_tcp6),
]
for t in threads: t.start()
for t in threads: t.join(4.5)
for k in ("udp", "gre", "sit", "ipip", "tcp", "tcp6"):
    print(out.get(k, ""))
PY
else
  t0=$(date +%%s%%3N 2>/dev/null || echo 0)
  if timeout 2.5 bash -c 'exec 3<>/dev/tcp/'"$HOST"'/'"$PPORT" 2>/dev/null || timeout 2.5 bash -c 'exec 3<>/dev/tcp/'"$HOST"'/'"$SSHPORT" 2>/dev/null; then
    t1=$(date +%%s%%3N 2>/dev/null || echo 0)
    echo "TCP_OK:$((t1 - t0))"
  else
    echo "TCP_FAIL:0"
  fi
  echo "UDP_SKIP"
  echo "GRE_SKIP"
  echo "SIT_SKIP"
  echo "IPIP_SKIP"
  echo "TCP6_NONE"
fi
if command -v curl >/dev/null 2>&1; then
  hc=$(curl -s -o /dev/null -w '%%{http_code}' --connect-timeout 2 --max-time 3 https://www.cloudflare.com 2>/dev/null || true)
  if [ -z "$hc" ] || [ "$hc" = "000" ]; then
    hc=$(curl -s -o /dev/null -w '%%{http_code}' --connect-timeout 2 --max-time 3 https://updates.cdn-apple.com 2>/dev/null || true)
  fi
  if [ -n "$hc" ] && [ "$hc" != "000" ]; then
    echo "TLS_OK:$hc"
  else
    echo "TLS_RESTRICTED"
  fi
else
  echo "TLS_UNKNOWN"
fi
_rt=$(ip -4 route get "$HOST" 2>/dev/null || ip -4 route get 1.1.1.1 2>/dev/null || true)
_dev=$(printf '%%s\n' "$_rt" | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
_src=$(printf '%%s\n' "$_rt" | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
_mtu=0
[ -n "$_dev" ] && [ -r "/sys/class/net/$_dev/mtu" ] && _mtu=$(cat "/sys/class/net/$_dev/mtu" 2>/dev/null || echo 0)
_nat=0
if [ -n "$_src" ] && [ -n "$IRPUB" ] && [ "$_src" != "$IRPUB" ]; then _nat=1; fi
echo "NATMTU:${_dev:-nic}|${_mtu}|${_src}|${_nat}"
_km=""
(modprobe -n ip_gre 2>/dev/null || [ -d /sys/module/ip_gre ]) && _km="${_km}GRE,"
(modprobe -n sit 2>/dev/null || [ -d /sys/module/sit ]) && _km="${_km}SIT,"
(modprobe -n ip6_gre 2>/dev/null || [ -d /sys/module/ip6_gre ]) && _km="${_km}IP6GRE,"
(modprobe -n vxlan 2>/dev/null || [ -d /sys/module/vxlan ]) && _km="${_km}VXLAN,"
(modprobe -n ipip 2>/dev/null || [ -d /sys/module/ipip ]) && _km="${_km}IPIP,"
if [ -n "$_km" ]; then
  echo "KERNEL_MODS:${_km%%,}"
else
  echo "KERNEL_LIMITED"
fi
`, sshclient.ShQuote(frV4), frProbePort, frSSHPort, sshclient.ShQuote(tokBase), sshclient.ShQuote(frV6Arg), sshclient.ShQuote(irV4), sshclient.ShQuote(irTag))
			res := h.runOnServer(iran, irCmd, 16*time.Second)
			for _, ln := range strings.Split(res.Output, "\n") {
				ln = strings.TrimSpace(ln)
				switch {
				case strings.HasPrefix(ln, "TCP_OK:"):
					tcpDirectOK = true
					tcpDirectMs, _ = strconv.Atoi(strings.TrimPrefix(ln, "TCP_OK:"))
				case strings.HasPrefix(ln, "UDP_OK:"):
					udpOK = true
					udpDetail = "OK (" + strings.TrimPrefix(ln, "UDP_OK:") + "ms)"
				case ln == "UDP_FAIL":
					udpOK = false
					udpDetail = "Blocked / filtered"
				case ln == "UDP_SKIP":
					udpDetail = "Skipped"
				case strings.HasPrefix(ln, "GRE_OK:"):
					greOK = true
					greMs, _ = strconv.Atoi(strings.TrimPrefix(ln, "GRE_OK:"))
					greDetail = fmt.Sprintf("OK (%dms)", greMs)
				case ln == "GRE_FAIL":
					greOK = false
					greDetail = "Proto 47 blocked"
				case ln == "GRE_SKIP":
					greDetail = "Skipped"
				case strings.HasPrefix(ln, "SIT_OK:"):
					sit6to4OK = true
					sit6to4Ms, _ = strconv.Atoi(strings.TrimPrefix(ln, "SIT_OK:"))
					sit6to4Detail = fmt.Sprintf("OK (%dms)", sit6to4Ms)
				case ln == "SIT_FAIL":
					sit6to4OK = false
					sit6to4Detail = "Proto 41 blocked"
				case ln == "SIT_SKIP":
					sit6to4Detail = "Skipped"
				case strings.HasPrefix(ln, "IPIP_OK:"):
					ipipOK = true
					ipipMs, _ = strconv.Atoi(strings.TrimPrefix(ln, "IPIP_OK:"))
					ipipDetail = fmt.Sprintf("OK (%dms)", ipipMs)
				case ln == "IPIP_FAIL":
					ipipOK = false
					ipipDetail = "Proto 4 blocked"
				case ln == "IPIP_SKIP":
					ipipDetail = "Skipped"
				case strings.HasPrefix(ln, "TCP6_OK:"):
					tcp6OK = true
					tcp6Ms, _ = strconv.Atoi(strings.TrimPrefix(ln, "TCP6_OK:"))
					tcp6Detail = fmt.Sprintf("OK (%dms)", tcp6Ms)
				case ln == "TCP6_FAIL":
					tcp6OK = false
					tcp6Detail = "Blocked / timeout"
				case ln == "TCP6_NONE":
					tcp6Detail = "No IPv6 pair"
				case strings.HasPrefix(ln, "TLS_OK:"):
					tlsSNIOK = true
					tlsDetail = "OK (HTTP " + strings.TrimPrefix(ln, "TLS_OK:") + ")"
				case ln == "TLS_OK":
					tlsSNIOK = true
					tlsDetail = "OK"
				case ln == "TLS_RESTRICTED":
					tlsSNIOK = false
					tlsDetail = "Filtered / reset"
				case strings.HasPrefix(ln, "NATMTU:"):
					parts := strings.Split(strings.TrimPrefix(ln, "NATMTU:"), "|")
					if len(parts) >= 4 {
						devN := parts[0]
						nicMTU, _ = strconv.Atoi(parts[1])
						srcN := parts[2]
						natIsBehind = parts[3] == "1"
						if natIsBehind {
							natMTUDetail = fmt.Sprintf("%s · MTU %d · NAT (%s)", devN, nicMTU, srcN)
						} else if nicMTU > 0 {
							natMTUDetail = fmt.Sprintf("%s · MTU %d · Direct IP", devN, nicMTU)
						}
					}
				case strings.HasPrefix(ln, "KERNEL_MODS:"):
					mods := strings.TrimPrefix(ln, "KERNEL_MODS:")
					kernelOK = strings.Contains(mods, "GRE") || strings.Contains(mods, "VXLAN") || strings.Contains(mods, "SIT")
					kernelDetail = strings.ReplaceAll(mods, ",", " · ")
				case ln == "KERNEL_LIMITED":
					kernelOK = false
					kernelDetail = "Modules missing"
				}
			}
		}()
	}

	// Probe 2 (Foreign -> Iran): Ephemeral firewall-opened Reverse TCP probe on Iran
	if hasIrV4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			irProbePort := 25200 + int(time.Now().UnixNano()%900)
			tag := fmt.Sprintf("mc_rp_i_%d", irProbePort)

			irSrvCmd := fmt.Sprintf(`(
  ( flock -w 5 200 2>/dev/null || true
    iptables -w 5 -I INPUT 1 -p tcp --dport %[1]d -m comment --comment %[2]s -j ACCEPT 2>/dev/null || true
  ) 200>/run/mc-pt-ipt.lock
  cleanup() {
    ( flock -w 5 200 2>/dev/null || true
      iptables -w 5 -D INPUT -p tcp --dport %[1]d -m comment --comment %[2]s -j ACCEPT 2>/dev/null || true
    ) 200>/run/mc-pt-ipt.lock
  }
  trap cleanup EXIT
  if command -v python3 >/dev/null 2>&1; then
    python3 -c '
import socket, select, time
end = time.time() + 8.0
st = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
st.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    st.bind(("0.0.0.0", %[1]d)); st.listen(4); st.setblocking(False)
    while time.time() < end:
        r, _, _ = select.select([st], [], [], 0.4)
        if r:
            try:
                c, _ = st.accept()
                c.sendall(b"MC_REV_PONG")
                c.close()
                break
            except Exception:
                pass
except Exception:
    pass
finally:
    st.close()
' >/dev/null 2>&1
  fi
) </dev/null >/dev/null 2>&1 &
echo STARTED`, irProbePort, tag)
			_ = h.runOnServer(iran, irSrvCmd, 5*time.Second)
			time.Sleep(220 * time.Millisecond)

			frProbeCmd := fmt.Sprintf(`
HOST=%[1]s
PPORT=%[2]d
SSHPORT=%[3]d
if command -v python3 >/dev/null 2>&1; then
  python3 - "$HOST" "$PPORT" "$SSHPORT" <<'PY'
import socket, sys, time
host, pport, sshp = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
ok = False
ms = 0
for port in (pport, sshp):
    t0 = time.time()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2.5)
    try:
        s.connect((host, port))
        ok = True
        ms = int((time.time() - t0) * 1000)
        s.close()
        break
    except Exception:
        s.close()
print(f"REV_OK:{ms}" if ok else "REV_FAIL:0")
PY
else
  t0=$(date +%%s%%3N 2>/dev/null || echo 0)
  if timeout 3 bash -c 'exec 3<>/dev/tcp/'"$HOST"'/'"$PPORT" 2>/dev/null || timeout 3 bash -c 'exec 3<>/dev/tcp/'"$HOST"'/'"$SSHPORT" 2>/dev/null; then
    t1=$(date +%%s%%3N 2>/dev/null || echo 0)
    echo "REV_OK:$((t1 - t0))"
  else
    echo "REV_FAIL:0"
  fi
fi
`, sshclient.ShQuote(irV4), irProbePort, irSSHPort)
			res := h.runOnServer(foreign, frProbeCmd, 9*time.Second)
			for _, ln := range strings.Split(res.Output, "\n") {
				ln = strings.TrimSpace(ln)
				if strings.HasPrefix(ln, "REV_OK:") {
					tcpRevOK = true
					tcpRevMs, _ = strconv.Atoi(strings.TrimPrefix(ln, "REV_OK:"))
				}
			}
		}()
	}

	wg.Wait()

	v4OK := p4IF.OK || p4FI.OK || tcpDirectOK || tcpRevOK
	v6OK := (hasIrV6 && hasFrV6) && (p6IF.OK || p6FI.OK || tcp6OK)
	lossHigh := (p4IF.OK && p4IF.LossPct >= 5) || (p4FI.OK && p4FI.LossPct >= 5)

	checks := []routeProbeCheck{
		{
			Key: "tcp_direct", LabelEN: "Direct TCP", LabelFA: "TCP مستقیم",
			OK: tcpDirectOK, Status: map[bool]string{true: "ok", false: "fail"}[tcpDirectOK],
			Detail: func() string {
				if tcpDirectOK {
					return fmt.Sprintf("OK (%dms)", tcpDirectMs)
				}
				return "Blocked"
			}(),
		},
		{
			Key: "tcp_rev", LabelEN: "Reverse TCP", LabelFA: "TCP معکوس",
			OK: tcpRevOK, Status: map[bool]string{true: "ok", false: "fail"}[tcpRevOK],
			Detail: func() string {
				if tcpRevOK {
					return fmt.Sprintf("OK (%dms)", tcpRevMs)
				}
				return "Blocked"
			}(),
		},
		{
			Key: "udp", LabelEN: "UDP", LabelFA: "مسیر UDP",
			OK: udpOK, Status: map[bool]string{true: "ok", false: "warn"}[udpOK],
			Detail: func() string {
				if udpDetail != "" {
					return udpDetail
				}
				return "Unavailable"
			}(),
		},
		{
			Key: "gre", LabelEN: "GRE (Proto 47)", LabelFA: "GRE (پروتکل ۴۷)",
			OK: greOK, Status: map[bool]string{true: "ok", false: "warn"}[greOK],
			Detail: func() string {
				if greDetail != "" {
					return greDetail
				}
				return "Unavailable"
			}(),
		},
		{
			Key: "sit_6to4", LabelEN: "6to4 / SIT (Proto 41)", LabelFA: "6to4 / SIT (پروتکل ۴۱)",
			OK: sit6to4OK, Status: map[bool]string{true: "ok", false: "warn"}[sit6to4OK],
			Detail: func() string {
				if sit6to4Detail != "" {
					return sit6to4Detail
				}
				return "Unavailable"
			}(),
		},
		{
			Key: "ipip", LabelEN: "IPIP (Proto 4)", LabelFA: "IPIP (پروتکل ۴)",
			OK: ipipOK, Status: map[bool]string{true: "ok", false: "warn"}[ipipOK],
			Detail: func() string {
				if ipipDetail != "" {
					return ipipDetail
				}
				return "Unavailable"
			}(),
		},
		{
			Key: "tcp6", LabelEN: "IPv6 TCP", LabelFA: "TCP نسخه ۶ (IPv6)",
			OK: tcp6OK, Status: func() string {
				if tcp6OK {
					return "ok"
				}
				if hasIrV6 && hasFrV6 {
					return "warn"
				}
				return "warn"
			}(),
			Detail: func() string {
				if tcp6Detail != "" {
					return tcp6Detail
				}
				return "No IPv6 pair"
			}(),
		},
		{
			Key: "tls_sni", LabelEN: "TLS / SNI", LabelFA: "TLS / SNI",
			OK: tlsSNIOK, Status: map[bool]string{true: "ok", false: "warn"}[tlsSNIOK],
			Detail: func() string {
				if tlsDetail != "" {
					return tlsDetail
				}
				return "Unknown"
			}(),
		},
		{
			Key: "nat_mtu", LabelEN: "Iran NAT & NIC MTU", LabelFA: "NAT و MTU کارت شبکه",
			OK: nicMTU > 0, Status: func() string {
				if nicMTU > 0 && nicMTU < 1500 {
					return "warn"
				}
				if nicMTU > 0 {
					return "ok"
				}
				return "warn"
			}(),
			Detail: func() string {
				if natMTUDetail != "" {
					return natMTUDetail
				}
				return "Auto-detect"
			}(),
		},
		{
			Key: "kernel", LabelEN: "Kernel Modules", LabelFA: "ماژول‌های کرنل",
			OK: kernelOK, Status: map[bool]string{true: "ok", false: "warn"}[kernelOK],
			Detail: func() string {
				if kernelDetail != "" {
					return kernelDetail
				}
				return "Not verified"
			}(),
		},
	}

	bestIPMode := "v4"
	if v6OK && (!v4OK || (p6IF.OK && p4IF.OK && p6IF.Ms > 0 && p6IF.Ms+5 < p4IF.Ms)) {
		bestIPMode = "v6"
	}

	var recs []routeRecommendation
	addRec := func(uiEng, tr, ipm, fp string, frag bool, lbl, rEN, rFA string, sc int) {
		recs = append(recs, routeRecommendation{
			Rank: len(recs) + 1, Engine: "mpulse", UIEngine: uiEng, Transport: tr,
			IPMode: ipm, TLSFingerprint: fp, TLSFragment: frag,
			Label: lbl, ReasonEN: rEN, ReasonFA: rFA, Score: sc,
		})
	}

	var diagEN, diagFA, verdictStatus, headlineEN, headlineFA string
	if !tcpDirectOK && !tcpRevOK && !udpOK && !greOK && !sit6to4OK {
		verdictStatus = "blocked"
		headlineEN = "Heavy filtering — TCP, UDP & Kernel probes failed"
		headlineFA = "محدودیت شدید — TCP، UDP و پروتکل‌های کرنل بسته است"
		diagEN = "Try Reverse uTLS HTTP/2 gRPC, WebSocket, or X25519 MStealth-Rev."
		diagFA = "از MGRPC-Rev، MWS-Rev یا MStealth-Rev استفاده کنید."
		addRec("mpulse_rev", "pulse-grpc-rev", bestIPMode, "chrome", true, "MGRPC-Rev (HTTP/2 + uTLS)", "Reverse CDN-friendly bypass under heavy filtering", "عبور معکوس HTTP/2 + uTLS سازگار با CDN", 92)
		addRec("mpulse_rev", "pulse-ws-rev", bestIPMode, "chrome", true, "MWS-Rev (WebSocket + uTLS)", "Reverse RFC 6455 WebSocket over real uTLS", "عبور معکوس WebSocket با اثرانگشت واقعی uTLS", 86)
		addRec("mpulse_rev", "pulse-stealth-rev", bestIPMode, "chrome", false, "MStealth-Rev (X25519)", "Zero TLS signature, ephemeral X25519 AEAD stream", "بدون هیچ اثرانگشت TLS با کلید موقت X25519", 82)
	} else if greOK && !lossHigh && kernelOK {
		verdictStatus = "good"
		if sit6to4OK && udpOK {
			headlineEN = "All paths open — MGRE / M6to4 / MXLAN ready"
			headlineFA = "همه مسیرها باز است — MGRE، M6to4 و MXLAN آماده‌اند"
			diagEN = "GRE (47), 6to4 (41), UDP & TCP all passed cleanly with low loss."
			diagFA = "GRE (۴۷)، 6to4 (۴۱)، UDP و TCP همگی با پکت‌لاس کم باز هستند."
		} else if sit6to4OK {
			headlineEN = "GRE (47) & 6to4 (41) OPEN — use MGRE or M6to4"
			headlineFA = "GRE (۴۷) و 6to4 (۴۱) باز است — MGRE یا M6to4 بزنید"
			diagEN = "Pure kernel GRE & 6to4 passed directly (no UDP required)."
			diagFA = "GRE خالص و 6to4 مستقیم بدون نیاز به UDP با موفقیت عبور کردند."
		} else {
			headlineEN = "GRE (Proto 47) OPEN — use MGRE Direct"
			headlineFA = "GRE واقعی (پروتکل ۴۷) باز است — MGRE بزنید"
			diagEN = "Direct kernel GRE (proto 47) passed with NAT/MTU & TCPMSS protection."
			diagFA = "پروتکل ۴۷ (GRE) مستقیم باز است؛ MGRE با تنظیم خودکار NAT و MTU آماده است."
		}
		addRec("mpulse_direct", "pulse-l3", bestIPMode, "chrome", false, "MGRE (Kernel GRE · 8-vIP)", "Pure kernel GRE with auto NAT, safe MTU & TCPMSS", "تانل کرنلی GRE خالص با NAT/MTU خودکار و ۸ آی‌پی مجازی", 98)
		if sit6to4OK {
			addRec("mpulse_direct", "pulse-6to4", "6to4", "chrome", false, "M6to4 (SIT + IP6GRE · 8-vIP)", "Live Proto-41 SIT + IP6GRE verified OK", "تست زنده پروتکل ۴۱ (6to4) موفق بود", 96)
		}
		if udpOK {
			addRec("mpulse_direct", "pulse-mesh", bestIPMode, "chrome", false, "MXLAN (VXLAN · UDP · 8-vIP)", "UDP-based kernel VXLAN overlay (NAT-safe)", "تانل کرنلی VXLAN روی UDP (سازگار با NAT)", 95)
		} else {
			addRec("mpulse_rev", "pulse-reality", bestIPMode, "chrome", false, "MReality (TLS Mimic + BBR)", "High speed + strong anti-DPI protection over TCP", "سرعت بسیار بالا و مقاومت عالی روی TCP", 94)
		}
		if len(recs) < 3 {
			addRec("mpulse_rev", "pulse-xhttps", bestIPMode, "chrome", false, "MXHTTPS (Reverse Pool)", "High-throughput reverse HTTPS stream with BBR", "استریم معکوس پرسرعت HTTPS با BBR", 92)
		}
	} else if sit6to4OK && !lossHigh && kernelOK {
		verdictStatus = "good"
		headlineEN = "6to4 / SIT (Proto 41) OPEN — use M6to4!"
		headlineFA = "پروتکل ۴۱ (6to4) باز است — M6to4 بزنید!"
		diagEN = "GRE (47) is blocked, but real 6to4 SIT (41) passed cleanly — M6to4 bypasses the GRE block!"
		diagFA = "GRE (۴۷) بسته است ولی تست زنده 6to4 (پروتکل ۴۱) باز است؛ M6to4 بهترین انتخاب است."
		addRec("mpulse_direct", "pulse-6to4", "6to4", "chrome", false, "M6to4 (SIT + IP6GRE · 8-vIP)", "Live Proto-41 SIT verified OK — bypasses GRE block", "عبور واقعی از پروتکل ۴۱ (6to4) بدون نیاز به GRE47", 98)
		if udpOK {
			addRec("mpulse_direct", "pulse-mesh", bestIPMode, "chrome", false, "MXLAN (VXLAN · UDP · 8-vIP)", "UDP-based kernel VXLAN also open on this route", "VXLAN روی UDP نیز روی این مسیر باز است", 95)
		}
		addRec("mpulse_rev", "pulse-reality", bestIPMode, "chrome", false, "MReality (TLS Mimic + BBR)", "Strong anti-DPI backup over TCP", "پشتیبان ضد-DPI پرسرعت روی TCP", 93)
		if len(recs) < 3 {
			addRec("mpulse_rev", "pulse-xhttps", bestIPMode, "chrome", false, "MXHTTPS (Reverse Pool)", "High-throughput reverse HTTPS stream", "استریم معکوس پرسرعت HTTPS", 91)
		}
	} else if !tlsSNIOK {
		verdictStatus = "limited"
		headlineEN = "TLS/SNI filtered — use Stealth or Fragment"
		headlineFA = "حساسیت روی TLS/SNI — از Stealth یا Fragment استفاده کنید"
		diagEN = "Enable SNI Fragmentation on MReality or use zero-TLS MStealth-Rev."
		diagFA = "تکه‌سازی SNI را روی MReality فعال کنید یا MStealth-Rev بزنید."
		addRec("mpulse_rev", "pulse-reality", bestIPMode, "chrome", true, "MReality (SNI Frag)", "TLS mimic + Multi-Chunk SNI split + fallback", "شبیه‌سازی TLS + شکستن SNI + فالبک", 96)
		addRec("mpulse_rev", "pulse-stealth-rev", bestIPMode, "chrome", false, "MStealth-Rev (X25519)", "Zero TLS signature, reverse ephemeral X25519 AEAD", "بدون هیچ اثرانگشت TLS با کلید موقت X25519", 93)
		addRec("mpulse_rev", "pulse-realitymux", bestIPMode, "firefox", true, "MReality-MUX (QoS + Frag)", "Multi-lane stealth with 3-tier anti-bufferbloat QoS", "چندلاین ضد-DPI با اولویت‌بندی QoS", 90)
	} else if udpOK && !lossHigh && kernelOK && tcpDirectOK {
		verdictStatus = "good"
		headlineEN = "UDP open, GRE/6to4 blocked — use MXLAN"
		headlineFA = "UDP باز است، GRE/6to4 بسته — MXLAN یا MReality بزنید"
		diagEN = "Proto 47 & 41 did not reply; VXLAN over UDP passes cleanly."
		diagFA = "پروتکل ۴۷ و ۴۱ پاسخ ندادند؛ VXLAN روی UDP با سرعت کرنل باز است."
		addRec("mpulse_direct", "pulse-mesh", bestIPMode, "chrome", false, "MXLAN (VXLAN · UDP · 8-vIP)", "UDP-based kernel VXLAN bypasses GRE & 6to4 block", "عبور از مسدودسازی GRE با VXLAN روی UDP", 97)
		addRec("mpulse_rev", "pulse-reality", bestIPMode, "chrome", false, "MReality (TLS Mimic + BBR)", "High speed reverse TCP with BBR", "سرعت بالا و پایدار روی TCP با BBR", 95)
		addRec("mpulse_rev", "udpsmux", bestIPMode, "chrome", false, "MUDPSMux (KCP + FEC)", "Real kcp-go + smux v2 + FEC 10+3 + padding", "مبتنی بر kcp-go واقعی + smux v2 + FEC", 92)
	} else if lossHigh && udpOK {
		verdictStatus = "limited"
		headlineEN = "Packet loss detected — use FEC / QoS"
		headlineFA = "پکت‌لاس بالاست — از FEC یا MUX با QoS استفاده کنید"
		diagEN = "High RTT loss detected; FEC recovery keeps streams smooth."
		diagFA = "اتلاف بسته روی مسیر وجود دارد؛ ترمیم FEC یا صف QoS پیشنهاد می‌شود."
		addRec("mpulse_rev", "udpsmux", bestIPMode, "chrome", false, "MUDPSMux (KCP + FEC + Pad)", "Real kcp-go + Reed-Solomon FEC repairs lost packets", "ترمیم لحظه‌ای پکت‌لاس با kcp-go و FEC", 95)
		addRec("mpulse_rev", "pulse-realitymux", bestIPMode, "chrome", false, "MReality-MUX (3-Tier QoS)", "Interactive QoS keeps ping flat under congestion", "صف اولویت QoS برای پینگ ثابت", 92)
		addRec("mpulse_direct", "pulse-mesh", bestIPMode, "chrome", false, "MXLAN (VXLAN · 8-vIP)", "UDP-based kernel VXLAN overlay", "تانل کرنلی VXLAN روی UDP", 88)
	} else if tcpRevOK && !tcpDirectOK {
		verdictStatus = "limited"
		headlineEN = "Direct TCP blocked — use Reverse MPulse"
		headlineFA = "TCP مستقیم بسته است — از MPulse Reverse استفاده کنید"
		diagEN = "Foreign → Iran TCP works cleanly; reverse tunnels bypass direct blocks."
		diagFA = "مسیر خارج به ایران باز است؛ تانل‌های معکوس انتخاب درست هستند."
		addRec("mpulse_rev", "pulse-reality", bestIPMode, "chrome", false, "MReality (Reverse TLS Mimic)", "Foreign dials Iran with fallback resistance", "اتصال معکوس خارج به ایران با فالبک", 96)
		addRec("mpulse_rev", "pulse-xhttpsmux", bestIPMode, "chrome", false, "MXHTTPS-MUX (Reverse QoS)", "Reverse HTTPS stream with QoS & Hitless Rekey", "استریم معکوس HTTPS با QoS و Rekey", 93)
		addRec("mpulse_rev", "pulse-xhttps", bestIPMode, "firefox", false, "MXHTTPS (Reverse Pool)", "Pre-warmed high-throughput reverse pool", "استریم معکوس پرسرعت", 90)
	} else {
		verdictStatus = "good"
		headlineEN = "TCP healthy (GRE/6to4/UDP filtered) — use MReality"
		headlineFA = "TCP سالم است (GRE/6to4/UDP محدود) — MReality بزنید"
		diagEN = "Kernel L3 & UDP are filtered; use MReality, MXHTTPS, or MGRPC-Rev."
		diagFA = "تانل‌های کرنلی و UDP روی این مسیر محدودند؛ MReality یا MXHTTPS بهترین انتخاب است."
		addRec("mpulse_rev", "pulse-reality", bestIPMode, "chrome", false, "MReality (TLS Mimic + BBR)", "Top balance of speed and stability over TCP", "بهترین تعادل سرعت و پایداری روی TCP", 96)
		addRec("mpulse_rev", "pulse-xhttps", bestIPMode, "chrome", false, "MXHTTPS (Reverse Pool)", "High-throughput reverse HTTPS stream with BBR", "استریم معکوس پرسرعت HTTPS با BBR", 94)
		addRec("mpulse_rev", "pulse-grpc-rev", bestIPMode, "chrome", false, "MGRPC-Rev (HTTP/2 + uTLS)", "Real uTLS HTTP/2 bidirectional gRPC", "gRPC دوطرفه با اثرانگشت واقعی uTLS", 91)
	}

	verdict := map[string]any{
		"status":         verdictStatus,
		"headline_en":    headlineEN,
		"headline_fa":    headlineFA,
		"best_action_en": diagEN,
		"best_action_fa": diagFA,
		"gre_tested":     greDetail != "Skipped",
		"gre_ok":         greOK,
		"sit_6to4_ok":    sit6to4OK,
		"ipip_ok":        ipipOK,
		"tcp6_ok":        tcp6OK,
		"nat_detected":   natIsBehind,
		"nic_mtu":        nicMTU,
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"iran_name":       iran.Name,
		"foreign_name":    foreign.Name,
		"has_ir_v4":       hasIrV4,
		"has_fr_v4":       hasFrV4,
		"has_ir_v6":       hasIrV6,
		"has_fr_v6":       hasFrV6,
		"v4_ir_to_fr":     p4IF,
		"v4_fr_to_ir":     p4FI,
		"v6_ir_to_fr":     p6IF,
		"v6_fr_to_ir":     p6FI,
		"best_ip_mode":    bestIPMode,
		"route_checks":    checks,
		"verdict":         verdict,
		"diagnosis_en":    headlineEN + " — " + diagEN,
		"diagnosis_fa":    headlineFA + " — " + diagFA,
		"recommendations": recs,
	})
}

// ── System Doctor (Read-Only Health Diagnostics + Safe 1-Click Repairs) ─────

type doctorItem struct {
	ID       string `json:"id"`
	TitleEN  string `json:"title_en"`
	TitleFA  string `json:"title_fa"`
	Status   string `json:"status"` // "ok" | "warn" | "fail"
	DetailEN string `json:"detail_en"`
	DetailFA string `json:"detail_fa"`
	FixKey   string `json:"fix_key,omitempty"`
}

func (h *Handler) handleOpsDoctor(w http.ResponseWriter, r *http.Request) {
	var items []doctorItem

	if !h.tenantMode {
		if b, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); err == nil {
			if strings.TrimSpace(string(b)) == "1" {
				items = append(items, doctorItem{
					ID: "ip_forward", TitleEN: "IPv4 Forwarding", TitleFA: "فورواردینگ IPv4",
					Status: "ok", DetailEN: "Enabled (net.ipv4.ip_forward=1)", DetailFA: "فعال است",
				})
			} else {
				items = append(items, doctorItem{
					ID: "ip_forward", TitleEN: "IPv4 Forwarding", TitleFA: "فورواردینگ IPv4",
					Status: "warn", DetailEN: "Disabled on master host", DetailFA: "روی مستر غیرفعال است",
					FixKey: "sysctl-forward",
				})
			}
		}

		if b, err := os.ReadFile("/proc/sys/net/ipv4/tcp_congestion_control"); err == nil {
			cc := strings.TrimSpace(string(b))
			if cc == "bbr" {
				items = append(items, doctorItem{
					ID: "bbr", TitleEN: "TCP BBR Congestion Control", TitleFA: "کنترل ازدحام BBR",
					Status: "ok", DetailEN: "Active (bbr)", DetailFA: "فعال است (bbr)",
				})
			} else {
				items = append(items, doctorItem{
					ID: "bbr", TitleEN: "TCP BBR Congestion Control", TitleFA: "کنترل ازدحام BBR",
					Status: "warn", DetailEN: "Current: " + cc + " (BBR recommended)", DetailFA: "مقدار فعلی: " + cc,
					FixKey: "sysctl-bbr",
				})
			}
		}
	}

	srvs, _ := h.store.ListServers()
	offlineCnt := 0
	for _, s := range srvs {
		if s.Status != "online" {
			offlineCnt++
		}
	}
	if len(srvs) == 0 {
		items = append(items, doctorItem{
			ID: "servers", TitleEN: "Managed Servers", TitleFA: "سرورهای متصل",
			Status: "warn", DetailEN: "No servers added yet", DetailFA: "هنوز سروری اضافه نشده",
		})
	} else if offlineCnt == 0 {
		items = append(items, doctorItem{
			ID: "servers", TitleEN: "Managed Servers", TitleFA: "سرورهای متصل",
			Status: "ok", DetailEN: fmt.Sprintf("All %d servers online", len(srvs)), DetailFA: fmt.Sprintf("همه %d سرور آنلاین هستند", len(srvs)),
		})
	} else {
		items = append(items, doctorItem{
			ID: "servers", TitleEN: "Managed Servers", TitleFA: "سرورهای متصل",
			Status: "warn", DetailEN: fmt.Sprintf("%d of %d servers offline", offlineCnt, len(srvs)), DetailFA: fmt.Sprintf("%d سرور از %d سرور آفلاین است", offlineCnt, len(srvs)),
		})
	}

	tuns, _ := h.store.ListTunnels()
	errTuns := 0
	for _, t := range tuns {
		if t.Status == "error" || strings.TrimSpace(t.LastError) != "" {
			errTuns++
			items = append(items, doctorItem{
				ID:       fmt.Sprintf("tun_%d", t.ID),
				TitleEN:  fmt.Sprintf("Tunnel #%d (%s)", t.ID, t.Name),
				TitleFA:  fmt.Sprintf("تانل #%d (%s)", t.ID, t.Name),
				Status:   "fail",
				DetailEN: strings.TrimSpace(t.LastError),
				DetailFA: strings.TrimSpace(t.LastError),
				FixKey:   fmt.Sprintf("restart-tunnel:%d", t.ID),
			})
		}
	}
	if errTuns == 0 {
		items = append(items, doctorItem{
			ID: "tunnels_ok", TitleEN: "Tunnel Fleet Health", TitleFA: "سلامت کل تانل‌ها",
			Status: "ok", DetailEN: fmt.Sprintf("%d tunnel(s) checked — 0 errors", len(tuns)), DetailFA: fmt.Sprintf("%d تانل بررسی شد — بدون خطا", len(tuns)),
		})
	}

	if _, err := os.Stat("/usr/local/bin/mpulse"); err == nil {
		items = append(items, doctorItem{
			ID: "mpulse_bin", TitleEN: "MPulse Core Binary", TitleFA: "هسته MPulse",
			Status: "ok", DetailEN: "Installed on Master", DetailFA: "روی مستر نصب است",
		})
	} else {
		items = append(items, doctorItem{
			ID: "mpulse_bin", TitleEN: "MPulse Core Binary", TitleFA: "هسته MPulse",
			Status: "ok", DetailEN: "Managed via remote node bundles", DetailFA: "از طریق باندل سرورها مدیریت می‌شود",
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "items": items})
}

func (h *Handler) handleOpsDoctorFix(w http.ResponseWriter, r *http.Request) {
	var req struct {
		FixKey string `json:"fix_key"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	key := strings.TrimSpace(req.FixKey)
	switch {
	case key == "sysctl-forward":
		if h.tenantMode {
			fail(w, http.StatusForbidden, "host sysctl repair is restricted to superadmin")
			return
		}
		ctxF, cancelF := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancelF()
		out, err := exec.CommandContext(ctxF, "sysctl", "-w", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1").CombinedOutput()
		if err != nil {
			fail(w, http.StatusInternalServerError, "sysctl failed: "+strings.TrimSpace(string(out)))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "IPv4/IPv6 forwarding enabled"})
	case key == "sysctl-bbr":
		if h.tenantMode {
			fail(w, http.StatusForbidden, "host sysctl repair is restricted to superadmin")
			return
		}
		ctxB, cancelB := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancelB()
		_ = exec.CommandContext(ctxB, "modprobe", "tcp_bbr").Run()
		out, err := exec.CommandContext(ctxB, "sysctl", "-w", "net.core.default_qdisc=fq", "net.ipv4.tcp_congestion_control=bbr").CombinedOutput()
		if err != nil {
			fail(w, http.StatusInternalServerError, "BBR enable failed: "+strings.TrimSpace(string(out)))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "BBR + fq congestion control enabled"})
	case strings.HasPrefix(key, "restart-tunnel:"):
		idStr := strings.TrimPrefix(key, "restart-tunnel:")
		tid, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil || tid <= 0 {
			fail(w, http.StatusBadRequest, "invalid tunnel id")
			return
		}
		tun, err := h.store.GetTunnel(tid)
		if err != nil {
			fail(w, http.StatusNotFound, "tunnel not found")
			return
		}
		irS, err1 := h.store.GetServerWithSecret(tun.IranServerID)
		frS, err2 := h.store.GetServerWithSecret(tun.ForeignServerID)
		if err1 != nil || err2 != nil {
			fail(w, http.StatusNotFound, "tunnel servers not found")
			return
		}
		unit := fmt.Sprintf("mcontrol-tun-%d.service", tun.ID)
		cmd := fmt.Sprintf("systemctl restart %s && sleep 1 && systemctl is-active %s", sshclient.ShQuote(unit), sshclient.ShQuote(unit))
		foreignFirst := tunnelNeedsForeignFirst(tun)
		var r1, r2 sshclient.Result
		if foreignFirst {
			r2 = h.runOnServer(frS, cmd, 20*time.Second)
			r1 = h.runOnServer(irS, cmd, 20*time.Second)
		} else {
			r1 = h.runOnServer(irS, cmd, 20*time.Second)
			r2 = h.runOnServer(frS, cmd, 20*time.Second)
		}
		if r1.Err != nil || r2.Err != nil {
			fail(w, http.StatusBadGateway, fmt.Sprintf("restart error: iran=%v foreign=%v", r1.Err, r2.Err))
			return
		}
		_ = h.store.UpdateTunnelStatus(tun.ID, "active", "")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": fmt.Sprintf("Tunnel #%d restarted cleanly", tun.ID)})
	default:
		fail(w, http.StatusBadRequest, "unsupported fix_key: "+key)
	}
}
