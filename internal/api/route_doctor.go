package api

import (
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
	var tcpDirectOK, tcpRevOK, udpOK, greOK, tlsSNIOK, kernelOK bool
	var tcpDirectMs, tcpRevMs, greMs int
	var udpDetail, greDetail, tlsDetail, kernelDetail string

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

	// Probe 1 (Iran -> Foreign): Ephemeral firewall-opened TCP + UDP responder + raw GRE (proto 47) echo on Foreign,
	// plus TLS/SNI handshake and Kernel module readiness checks on Iran.
	if hasFrV4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			base := int(time.Now().UnixNano() % 900)
			frProbePort := 54800 + base
			tag := fmt.Sprintf("mc_rp_f_%d", frProbePort)
			greToken := fmt.Sprintf("MCGRE%04d", base)

			// Spin up 9.0s dual TCP+UDP+GRE(47) echo responder on Foreign with temporary iptables ACCEPT + cleanup trap
			frCmd := fmt.Sprintf(`(
  ( flock -w 5 200 2>/dev/null || true
    iptables -w 5 -I INPUT 1 -p tcp --dport %[1]d -m comment --comment %[2]s -j ACCEPT 2>/dev/null || true
    iptables -w 5 -I INPUT 1 -p udp --dport %[1]d -m comment --comment %[2]s -j ACCEPT 2>/dev/null || true
    iptables -w 5 -I INPUT 1 -p 47 -m comment --comment %[2]s -j ACCEPT 2>/dev/null || true
  ) 200>/run/mc-pt-ipt.lock
  cleanup() {
    ( flock -w 5 200 2>/dev/null || true
      iptables -w 5 -D INPUT -p tcp --dport %[1]d -m comment --comment %[2]s -j ACCEPT 2>/dev/null || true
      iptables -w 5 -D INPUT -p udp --dport %[1]d -m comment --comment %[2]s -j ACCEPT 2>/dev/null || true
      iptables -w 5 -D INPUT -p 47 -m comment --comment %[2]s -j ACCEPT 2>/dev/null || true
    ) 200>/run/mc-pt-ipt.lock
  }
  trap cleanup EXIT
  if command -v python3 >/dev/null 2>&1; then
    python3 -c '
import socket, select, time
tok = b"%[3]s"
pong = b"ACK_" + tok
end = time.time() + 9.0
socks = []
st = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
st.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
su = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
su.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sg = None
try:
    st.bind(("0.0.0.0", %[1]d)); st.listen(4); st.setblocking(False); socks.append(st)
    su.bind(("0.0.0.0", %[1]d)); su.setblocking(False); socks.append(su)
    try:
        sg = socket.socket(socket.AF_INET, socket.SOCK_RAW, 47)
        sg.setblocking(False)
        socks.append(sg)
    except Exception:
        sg = None
    while time.time() < end:
        r, _, _ = select.select(socks, [], [], 0.35)
        for s in r:
            if s is st:
                try:
                    c, _ = st.accept()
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
                    if tok in d and pong not in d:
                        sg.sendto(pong, (a[0], 0))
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
echo STARTED`, frProbePort, tag, greToken)
			_ = h.runOnServer(foreign, frCmd, 5*time.Second)
			time.Sleep(240 * time.Millisecond)

			irCmd := fmt.Sprintf(`
HOST=%[1]s
PPORT=%[2]d
SSHPORT=%[3]d
GRETOK=%[4]s
if command -v python3 >/dev/null 2>&1; then
  python3 - "$HOST" "$PPORT" "$SSHPORT" "$GRETOK" <<'PY'
import socket, sys, time
host, pport, sshp, tok = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4].encode()
pong = b"ACK_" + tok
udp_ok = False
udp_ms = 0
su = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
su.settimeout(1.0)
t0 = time.time()
for _ in range(2):
    try:
        su.sendto(b"MC_UDP_PING", (host, pport))
        d, _ = su.recvfrom(64)
        if b"MC_UDP_PONG" in d:
            udp_ok = True
            udp_ms = int((time.time() - t0) * 1000)
            break
    except Exception:
        pass
su.close()
print(f"UDP_OK:{udp_ms}" if udp_ok else "UDP_FAIL")

gre_res = "GRE_SKIP"
try:
    sg = socket.socket(socket.AF_INET, socket.SOCK_RAW, 47)
    sg.settimeout(1.0)
    t0 = time.time()
    for _ in range(2):
        try:
            sg.sendto(b"\x00\x00\x08\x00" + tok, (host, 0))
            deadline = time.time() + 1.0
            while time.time() < deadline:
                d, _ = sg.recvfrom(512)
                if pong in d:
                    gre_res = f"GRE_OK:{int((time.time() - t0) * 1000)}"
                    break
            if gre_res.startswith("GRE_OK:"):
                break
        except socket.timeout:
            pass
    if not gre_res.startswith("GRE_OK:"):
        gre_res = "GRE_FAIL"
    sg.close()
except PermissionError:
    gre_res = "GRE_SKIP"
except Exception:
    gre_res = "GRE_FAIL"
print(gre_res)

tcp_ok = False
tcp_ms = 0
for port in (pport, sshp):
    t0 = time.time()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2.0)
    try:
        s.connect((host, port))
        tcp_ok = True
        tcp_ms = int((time.time() - t0) * 1000)
        s.close()
        break
    except Exception:
        s.close()
print(f"TCP_OK:{tcp_ms}" if tcp_ok else "TCP_FAIL:0")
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
if (modprobe -n ip_gre 2>/dev/null || [ -d /sys/module/ip_gre ]) && (modprobe -n vxlan 2>/dev/null || [ -d /sys/module/vxlan ]) && (modprobe -n xfrm_user 2>/dev/null || [ -d /sys/module/xfrm_user ]); then
  echo "KERNEL_OK"
else
  echo "KERNEL_LIMITED"
fi
`, sshclient.ShQuote(frV4), frProbePort, frSSHPort, sshclient.ShQuote(greToken))
			res := h.runOnServer(iran, irCmd, 15*time.Second)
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
					greDetail = "Proto 47 blocked / dropped"
				case ln == "GRE_SKIP":
					greDetail = "Skipped"
				case strings.HasPrefix(ln, "TLS_OK:"):
					tlsSNIOK = true
					tlsDetail = "OK (HTTP " + strings.TrimPrefix(ln, "TLS_OK:") + ")"
				case ln == "TLS_OK":
					tlsSNIOK = true
					tlsDetail = "OK"
				case ln == "TLS_RESTRICTED":
					tlsSNIOK = false
					tlsDetail = "Filtered / reset"
				case ln == "KERNEL_OK":
					kernelOK = true
					kernelDetail = "GRE / VXLAN / XFRM installed"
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
			irProbePort := 55800 + int(time.Now().UnixNano()%900)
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
	v6OK := (hasIrV6 && hasFrV6) && (p6IF.OK || p6FI.OK)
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
	if !tcpDirectOK && !tcpRevOK && !udpOK {
		verdictStatus = "blocked"
		headlineEN = "Heavy filtering — TCP & UDP failed"
		headlineFA = "محدودیت شدید — TCP و UDP بسته است"
		diagEN = "Try Reverse uTLS HTTP/2 gRPC, WebSocket, or X25519 MStealth-Rev."
		diagFA = "از MGRPC-Rev، MWS-Rev یا MStealth-Rev استفاده کنید."
		addRec("mpulse_rev", "pulse-grpc-rev", bestIPMode, "chrome", true, "MGRPC-Rev (HTTP/2 + uTLS)", "Reverse CDN-friendly bypass under heavy filtering", "عبور معکوس HTTP/2 + uTLS سازگار با CDN", 92)
		addRec("mpulse_rev", "pulse-ws-rev", bestIPMode, "chrome", true, "MWS-Rev (WebSocket + uTLS)", "Reverse RFC 6455 WebSocket over real uTLS", "عبور معکوس WebSocket با اثرانگشت واقعی uTLS", 86)
		addRec("mpulse_rev", "pulse-stealth-rev", bestIPMode, "chrome", false, "MStealth-Rev (X25519)", "Zero TLS signature, ephemeral X25519 AEAD stream", "بدون هیچ اثرانگشت TLS با کلید موقت X25519", 82)
	} else if !tlsSNIOK {
		verdictStatus = "limited"
		headlineEN = "TLS/SNI filtered — use Stealth or Fragment"
		headlineFA = "حساسیت روی TLS/SNI — از Stealth یا Fragment استفاده کنید"
		diagEN = "Enable SNI Fragmentation on MReality or use zero-TLS MStealth-Rev."
		diagFA = "تکه‌سازی SNI را روی MReality فعال کنید یا MStealth-Rev بزنید."
		addRec("mpulse_rev", "pulse-reality", bestIPMode, "chrome", true, "MReality (SNI Frag)", "TLS mimic + Multi-Chunk SNI split + fallback", "شبیه‌سازی TLS + شکستن SNI + فالبک", 96)
		addRec("mpulse_rev", "pulse-stealth-rev", bestIPMode, "chrome", false, "MStealth-Rev (X25519)", "Zero TLS signature, reverse ephemeral X25519 AEAD", "بدون هیچ اثرانگشت TLS با کلید موقت X25519", 93)
		addRec("mpulse_rev", "pulse-realitymux", bestIPMode, "firefox", true, "MReality-MUX (QoS + Frag)", "Multi-lane stealth with 3-tier anti-bufferbloat QoS", "چندلاین ضد-DPI با اولویت‌بندی QoS", 90)
	} else if greOK && !lossHigh && kernelOK {
		verdictStatus = "good"
		if udpOK {
			headlineEN = "All paths open — MGRE / M6to4 / MXLAN ready"
			headlineFA = "همه مسیرها باز است — MGRE، M6to4 و MXLAN آماده‌اند"
			diagEN = "TCP, UDP & real GRE (proto 47) all passed with low packet loss."
			diagFA = "TCP، UDP و GRE واقعی (پروتکل ۴۷) همگی با اتلاف کم باز هستند."
		} else {
			headlineEN = "GRE (proto 47) open (UDP filtered) — use MGRE or M6to4"
			headlineFA = "GRE واقعی (پروتکل ۴۷) باز است — MGRE یا M6to4 بزنید"
			diagEN = "Direct kernel GRE (proto 47) passed even though UDP is filtered."
			diagFA = "پروتکل ۴۷ (GRE) مستقیم با موفقیت پاسخ داد؛ MGRE بدون نیاز به UDP کار می‌کند."
		}
		addRec("mpulse_direct", "pulse-l3", bestIPMode, "chrome", false, "MGRE Direct (GRE · 8-vIP · NAT/MTU Safe)", "Pure kernel GRE with NAT local_addr, safe MTU & TCPMSS", "تانل کرنلی GRE خالص با NAT/MTU خودکار و ۸ آی‌پی مجازی", 98)
		addRec("mpulse_direct", "pulse-6to4", "6to4", "chrome", false, "M6to4 Direct (SIT + IP6GRE · 8-vIP)", "Protocol-41 SIT + IP6GRE overlay over IPv4", "تانل 6to4 (SIT + IP6GRE) روی بستر IPv4", 96)
		if udpOK {
			addRec("mpulse_direct", "pulse-mesh", bestIPMode, "chrome", false, "MXLAN Direct (VXLAN · UDP · 8-vIP)", "UDP-based kernel VXLAN overlay (NAT-safe)", "تانل کرنلی VXLAN روی UDP (سازگار با NAT)", 95)
		} else {
			addRec("mpulse_rev", "pulse-reality", bestIPMode, "chrome", false, "MReality (TLS Mimic + BBR)", "High speed + strong anti-DPI protection over TCP", "سرعت بسیار بالا و مقاومت عالی روی TCP", 94)
		}
	} else if udpOK && !lossHigh && kernelOK && tcpDirectOK {
		verdictStatus = "good"
		headlineEN = "UDP open, GRE blocked — use MXLAN or M6to4"
		headlineFA = "UDP باز است، GRE بسته — MXLAN یا M6to4 بزنید"
		diagEN = "Protocol 47 (GRE) did not reply; VXLAN over UDP or 6to4 SIT bypasses GRE blocks."
		diagFA = "پروتکل ۴۷ (GRE) پاسخ نداد؛ VXLAN روی UDP یا 6to4 (پروتکل ۴۱) بهترین انتخاب است."
		addRec("mpulse_direct", "pulse-mesh", bestIPMode, "chrome", false, "MXLAN Direct (VXLAN · UDP · 8-vIP)", "UDP-based kernel VXLAN bypasses GRE block", "عبور از مسدودسازی GRE با VXLAN روی UDP", 97)
		addRec("mpulse_direct", "pulse-6to4", "6to4", "chrome", false, "M6to4 Direct (SIT + IP6GRE · 8-vIP)", "Protocol-41 SIT bypasses Protocol-47 GRE block", "عبور از مسدودسازی GRE با پروتکل ۴۱ (6to4)", 95)
		addRec("mpulse_rev", "pulse-reality", bestIPMode, "chrome", false, "MReality (TLS Mimic + BBR)", "High speed reverse TCP with BBR", "سرعت بالا و پایدار روی TCP با BBR", 94)
	} else if lossHigh && udpOK {
		verdictStatus = "limited"
		headlineEN = "Packet loss detected — use FEC / QoS"
		headlineFA = "پکت‌لاس بالاست — از FEC یا MUX با QoS استفاده کنید"
		diagEN = "High RTT loss detected; FEC recovery keeps streams smooth."
		diagFA = "اتلاف بسته روی مسیر وجود دارد؛ ترمیم FEC یا صف QoS پیشنهاد می‌شود."
		addRec("mpulse_rev", "udpsmux", bestIPMode, "chrome", false, "MUDPSMux (KCP + FEC + Pad)", "Real kcp-go + Reed-Solomon FEC repairs lost packets", "ترمیم لحظه‌ای پکت‌لاس با kcp-go و FEC", 95)
		addRec("mpulse_rev", "pulse-realitymux", bestIPMode, "chrome", false, "MReality-MUX (3-Tier QoS)", "Interactive QoS keeps ping flat under congestion", "صف اولویت QoS برای پینگ ثابت", 92)
		addRec("mpulse_direct", "pulse-mesh", bestIPMode, "chrome", false, "MXLAN Direct (VXLAN · 8-vIP)", "UDP-based kernel VXLAN overlay", "تانل کرنلی VXLAN روی UDP", 88)
	} else if tcpRevOK && !tcpDirectOK {
		verdictStatus = "limited"
		headlineEN = "Direct TCP blocked — use Reverse MPulse"
		headlineFA = "TCP مستقیم بسته است — از MPulse Reverse استفاده کنید"
		diagEN = "Foreign → Iran TCP works cleanly; reverse tunnels bypass direct blocks."
		diagFA = "مسیر خارج به ایران باز است؛ تانل‌های معکوس انتخاب درست هستند."
		addRec("mpulse_rev", "pulse-reality", bestIPMode, "chrome", false, "MReality (Reverse TLS Mimic)", "Foreign dials Iran with fallback resistance", "اتصال معکوس خارج به ایران با فالبک", 96)
		addRec("mpulse_rev", "pulse-xhttpsmux", bestIPMode, "chrome", false, "MXHTTPS-MUX (Reverse QoS)", "Reverse HTTPS stream with QoS & Hitless Rekey", "استریم معکوس HTTPS با QoS و Rekey", 93)
		addRec("mpulse_rev", "pulse-xhttps", bestIPMode, "firefox", false, "MXHTTPS (Reverse Pool)", "Pre-warmed high-throughput reverse pool", "استخر معکوس پرسرعت", 90)
	} else {
		verdictStatus = "good"
		headlineEN = "TCP healthy (UDP filtered) — use MReality"
		headlineFA = "TCP سالم است (UDP محدود) — MReality بزنید"
		diagEN = "Skip UDP/VXLAN on this route; use MReality, MXHTTPS, or MGRPC-Rev."
		diagFA = "از UDP/VXLAN روی این مسیر صرف‌نظر کنید؛ MReality یا MXHTTPS بزنید."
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
		out, err := exec.Command("sysctl", "-w", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1").CombinedOutput()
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
		_ = exec.Command("modprobe", "tcp_bbr").Run()
		out, err := exec.Command("sysctl", "-w", "net.core.default_qdisc=fq", "net.ipv4.tcp_congestion_control=bbr").CombinedOutput()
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
