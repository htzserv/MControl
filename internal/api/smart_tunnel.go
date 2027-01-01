package api

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"math/big"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/htzserv/MControl/internal/db"
	"github.com/htzserv/MControl/internal/sshclient"
)

type SmartPingStat struct {
	OK          bool    `json:"ok"`
	IP          string  `json:"ip"`
	Ms          float64 `json:"ms"`
	LossPct     float64 `json:"loss_pct"`
	ICMPBlocked bool    `json:"icmp_blocked,omitempty"`
	Error       string  `json:"error,omitempty"`
}

type SmartTunnelJob struct {
	Running         bool          `json:"running"`
	Done            bool          `json:"done"`
	Phase           string        `json:"phase"` // ping | test | apply | done | error
	Percent         int           `json:"percent"`
	Message         string        `json:"message"`
	Warning         string        `json:"warning,omitempty"`
	Error           string        `json:"error,omitempty"`
	StartedAt       int64         `json:"started_at"`
	ElapsedSec      int           `json:"elapsed_sec"`
	EstTotalSec     int           `json:"est_total_sec"`
	IranID          int64         `json:"iran_id"`
	IranName        string        `json:"iran_name"`
	IranBHVer       string        `json:"iran_bh_ver,omitempty"`
	ForeignID       int64         `json:"foreign_id"`
	ForeignName     string        `json:"foreign_name"`
	ForeignBHVer    string        `json:"foreign_bh_ver,omitempty"`
	BHMismatch      bool          `json:"bh_mismatch,omitempty"`
	Ports           string        `json:"ports"`
	SelectedStack   string        `json:"selected_stack"` // v4 | v6 | dual
	PingV4IrToFr    SmartPingStat `json:"ping_v4_ir_to_fr"`
	PingV4FrToIr    SmartPingStat `json:"ping_v4_fr_to_ir"`
	PingV6IrToFr    SmartPingStat `json:"ping_v6_ir_to_fr"`
	PingV6FrToIr    SmartPingStat `json:"ping_v6_fr_to_ir"`
	TotalCount      int           `json:"total_count"`
	DoneCount       int           `json:"done_count"`
	Candidates      []string      `json:"candidates"`
	Results         []BenchResult `json:"results"`
	Winner          *BenchResult  `json:"winner,omitempty"`
	AppliedTunnelID int64         `json:"applied_tunnel_id,omitempty"`
	AppliedName     string        `json:"applied_name,omitempty"`
	AppliedPort     int           `json:"applied_port,omitempty"`
}

var (
	smartPingAvgRe  = regexp.MustCompile(`(?:rtt|round-trip)[^=]+=\s*[0-9.]+/([0-9.]+)/`)
	smartPingTimeRe = regexp.MustCompile(`time=([0-9.]+)\s*ms`)
	smartPingLossRe = regexp.MustCompile(`([0-9.]+)%\s*packet loss`)
	smartBHVerRe    = regexp.MustCompile(`v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
)

// smartClientTcpPy speaks the EXACT MSmart benchSinkPy protocol ('P' echo + 'D'->'A' drain)
// and prints the EXACT MSmart metric lines (RTT_MS=, JITTER_MS=, LOSS_PCT=, Mbits/sec receiver).
// Uses up to 10 readiness probes (0.5s apart) so TLS/WSS/XHTTP handshakes finish cleanly,
// while fast tunnels connect immediately on probe #1.
const smartClientTcpPy = `import socket, sys, threading, time

host, port = sys.argv[1], int(sys.argv[2])
n_workers = int(sys.argv[3]) if len(sys.argv) > 3 else 3

def dial(tmo):
    try:
        return socket.create_connection((host, port), tmo)
    except Exception:
        if host == '127.0.0.1':
            return socket.create_connection(('::1', port), tmo)
        raise

ready_sock = None
last_err = ''
for _ in range(5):
    s = None
    try:
        s = dial(1.8)
        s.settimeout(1.8)
        try:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            pass
        s.sendall(b'P')
        if s.recv(1) == b'P':
            ready_sock = s
            break
        last_err = 'echo closed before reply (TLS/WSS handshake or pool not ready)'
        try: s.close()
        except Exception: pass
    except Exception as e:
        last_err = str(e)[:120]
        if s is not None:
            try: s.close()
            except Exception: pass
    time.sleep(0.5)

if ready_sock is None:
    print('LOSS_PCT=100.0')
    print('WORK_ERR=' + (last_err or 'timeout'))
    print('0.0 Mbits/sec receiver')
    sys.exit(0)

tries = 5
rtts = []
try:
    ready_sock.settimeout(2.5)
    for _ in range(tries):
        try:
            t0 = time.time()
            ready_sock.sendall(b'x')
            if not ready_sock.recv(1):
                break
            rtts.append((time.time() - t0) * 1000.0)
        except Exception:
            break
        time.sleep(0.03)
finally:
    try: ready_sock.close()
    except Exception: pass

loss = round(((tries - len(rtts)) / float(tries)) * 100.0, 1)
print(f'LOSS_PCT={loss:.1f}')
if rtts:
    avg_r = sum(rtts) / len(rtts)
    jit = sum(abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))) / max(1, len(rtts) - 1) if len(rtts) > 1 else 0.0
    print(f'RTT_MS={avg_r:.1f}')
    print(f'JITTER_MS={jit:.1f}')

# Accurate Post-Handshake Steady Speedtest (v1.0.8.6):
# Starts warm-up (1.4s) + steady window (3.6s) ONLY AFTER handshake & sink 'A' ack succeed!
total_steady = [0]
total_all = [0]
errs = []
lock = threading.Lock()
buf = b'x' * 65536
t_go = [0.0]
t_warm = [0.0]
t_end = [0.0]

def worker():
    sent_steady = 0
    sent_all = 0
    c = None
    try:
        c = dial(5.0)
        c.settimeout(5.0)
        try:
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            c.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1048576)
        except Exception:
            pass
        c.sendall(b'D')
        if c.recv(1) != b'A':
            raise Exception('drain ack failed')
        with lock:
            if t_go[0] == 0.0:
                now0 = time.time()
                t_go[0] = now0
                t_warm[0] = now0 + 1.4
                t_end[0] = now0 + 5.0
        c.settimeout(8.0)
        end_at = t_end[0]
        warm_at = t_warm[0]
        while True:
            now = time.time()
            if now >= end_at:
                break
            n = c.send(buf)
            if n <= 0:
                break
            sent_all += n
            if now >= warm_at:
                sent_steady += n
    except Exception as e:
        with lock:
            errs.append(str(e)[:120])
    finally:
        if c is not None:
            try: c.close()
            except Exception: pass
        with lock:
            total_steady[0] += sent_steady
            total_all[0] += sent_all

ts = [threading.Thread(target=worker) for _ in range(max(1, n_workers))]
for t in ts: t.start()
for t in ts: t.join()

now_end = time.time()
if total_steady[0] > 0 and t_warm[0] > 0:
    dt = max(0.6, min(now_end, t_end[0]) - t_warm[0])
    mbps = (total_steady[0] * 8.0) / (dt * 1e6)
elif total_all[0] > 0 and t_go[0] > 0:
    dt = max(0.4, min(now_end, t_end[0]) - t_go[0])
    mbps = (total_all[0] * 8.0) / (dt * 1e6)
else:
    mbps = 0.0

if mbps == 0.0 and errs:
    print('WORK_ERR=' + errs[0])
print(f'{mbps:.1f} Mbits/sec receiver')
`

func (h *Handler) smartStopped() bool {
	h.smartMu.Lock()
	defer h.smartMu.Unlock()
	return h.smartStop
}

func cleanSmartSideErr(side string, r sshclient.Result) string {
	raw := stripANSI(r.Output)
	var lines []string
	for _, ln := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(ln)
		if t == "" ||
			strings.Contains(t, "Applying TCP optimizations") ||
			strings.Contains(t, "Successfully set ") ||
			strings.Contains(t, "EPHEM_OK") {
			continue
		}
		lines = append(lines, t)
	}
	if len(lines) > 3 {
		lines = lines[len(lines)-3:]
	}
	detail := strings.Join(lines, " -> ")
	if len(detail) > 220 {
		detail = "..." + detail[len(detail)-217:]
	}
	if detail != "" {
		if strings.Contains(strings.ToLower(detail), "invalid transport") {
			return side + ": " + detail + " (Update Backhaul in Setup)"
		}
		return side + ": " + detail
	}
	return stripANSI(formatTunnelSideErr(side, r))
}

func (h *Handler) smartProbeBHVer(srv *db.Server) string {
	cmd := `BIN=$(command -v bh 2>/dev/null || command -v backhaul 2>/dev/null || ([ -x /usr/local/bin/bh ] && echo /usr/local/bin/bh) || true)
[ -n "$BIN" ] || exit 0
timeout 2 "$BIN" -v 2>&1 || timeout 2 "$BIN" --version 2>&1 || true`
	res := h.runOnServer(srv, cmd, 5*time.Second)
	raw := stripANSI(res.Output)
	if m := smartBHVerRe.FindStringSubmatch(raw); len(m) == 2 {
		return "v" + m[1]
	}
	return ""
}

// smartProbeInstalledTools probes live binaries on srv (eliminates stale DB InstalledTools during Smart Tunnel & MSmart).
func (h *Handler) smartProbeInstalledTools(srv *db.Server) map[string]bool {
	cmd := `for b in mpulse backpack eztunnel wattun bh backhaul rathole paqet gost; do
  if command -v "$b" >/dev/null 2>&1 || [ -x "/usr/local/bin/$b" ] || [ -x "/usr/bin/$b" ]; then
    echo "HAS:$b"
  fi
done`
	res := h.runOnServer(srv, cmd, 6*time.Second)
	out := map[string]bool{}
	for _, ln := range strings.Split(res.Output, "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "HAS:") {
			out[strings.TrimPrefix(ln, "HAS:")] = true
		}
	}
	if out["backhaul"] {
		out["bh"] = true
	}
	return out
}

func smartBHSupportsModern(ver string) bool {
	v := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(ver)), "v")
	if v == "" {
		return false
	}
	parts := strings.Split(v, ".")
	maj, _ := strconv.Atoi(parts[0])
	min := 0
	if len(parts) > 1 {
		min, _ = strconv.Atoi(parts[1])
	}
	return maj >= 1 || (maj == 0 && min >= 9)
}

func (h *Handler) handleSmartTunnelStatus(w http.ResponseWriter, r *http.Request) {
	h.smartMu.Lock()
	cp := h.smartJob
	if cp.Running && cp.StartedAt > 0 {
		cp.ElapsedSec = int(time.Now().Unix() - cp.StartedAt)
	}
	h.smartMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": cp})
}

func (h *Handler) handleSmartTunnelStop(w http.ResponseWriter, r *http.Request) {
	h.smartMu.Lock()
	h.smartStop = true
	h.smartMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) handleSmartTunnelStart(w http.ResponseWriter, r *http.Request) {
	if h.isLicenseTunnelsCut() {
		fail(w, http.StatusPaymentRequired, "tunnels are currently cut by license administrator")
		return
	}
	if err := h.checkLicenseQuota("tunnels"); err != nil {
		fail(w, http.StatusPaymentRequired, err.Error())
		return
	}
	var req struct {
		IranServerID    int64            `json:"iran_server_id"`
		ForeignServerID int64            `json:"foreign_server_id"`
		Ports           string           `json:"ports"`
		Name            string           `json:"name"`
		AutoSwitch      *bool            `json:"auto_switch"`
		Count           int              `json:"count"`
		Candidates      []BenchCandidate `json:"candidates"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.IranServerID <= 0 || req.ForeignServerID <= 0 || req.IranServerID == req.ForeignServerID {
		fail(w, http.StatusBadRequest, "select two distinct servers (Iran & Foreign)")
		return
	}
	normPorts, portList, err := normalizePorts(req.Ports)
	if err != nil || len(portList) == 0 {
		fail(w, http.StatusBadRequest, "at least one valid forward port (1-65535) is required")
		return
	}
	iranSrv, err := h.store.GetServerWithSecret(req.IranServerID)
	if err != nil {
		fail(w, http.StatusNotFound, "Iran server not found")
		return
	}
	forSrv, err := h.store.GetServerWithSecret(req.ForeignServerID)
	if err != nil {
		fail(w, http.StatusNotFound, "Foreign server not found")
		return
	}
	if rMsg := checkReservedManagementPorts(iranSrv, forSrv, 0, portList); rMsg != "" {
		fail(w, http.StatusConflict, rMsg)
		return
	}
	if existingTuns, lerr := h.store.ListTunnels(); lerr == nil {
		smartFailoverMu.Lock()
		sfMap := h.loadSmartFailoverMapLocked()
		smartFailoverMu.Unlock()
		for _, ex := range existingTuns {
			if (ex.Status != "active" && ex.Status != "deploying") || ex.IranServerID != iranSrv.ID {
				continue
			}
			isSamePairSmart := false
			if ex.ForeignServerID == forSrv.ID {
				if _, hasPol := sfMap[strconv.FormatInt(ex.ID, 10)]; hasPol {
					isSamePairSmart = true
				} else if strings.TrimSpace(ex.ExtraJSON) != "" {
					var exOpts backhaulExtraOpts
					if json.Unmarshal([]byte(ex.ExtraJSON), &exOpts) == nil && exOpts.SmartTunnel {
						isSamePairSmart = true
					}
				}
			}
			if isSamePairSmart {
				continue
			}
			if portsOverlapOrEqual(ex.Ports, normPorts) {
				fail(w, http.StatusConflict, fmt.Sprintf("Port conflict on Iran server: ports (%s) overlap with active tunnel %q (%s)", normPorts, ex.Name, ex.Ports))
				return
			}
		}
	}

	cnt := req.Count
	if len(req.Candidates) > 0 {
		if len(req.Candidates) > 14 {
			req.Candidates = req.Candidates[:14]
		}
		cnt = len(req.Candidates)
	} else {
		if cnt < 2 {
			cnt = 5
		}
		if cnt > 12 {
			cnt = 12
		}
	}

	h.smartMu.Lock()
	if h.smartJob.Running {
		h.smartMu.Unlock()
		fail(w, http.StatusConflict, "a Smart Tunnel job is already running")
		return
	}
	h.smartStop = false
	h.smartJob = SmartTunnelJob{
		Running:       true,
		Done:          false,
		Phase:         "ping",
		Percent:       4,
		Message:       "Cleaning lab, checking engines & pinging IPv4 / IPv6...",
		StartedAt:     time.Now().Unix(),
		EstTotalSec:   cnt*10 + 6,
		IranID:        iranSrv.ID,
		IranName:      iranSrv.Name,
		ForeignID:     forSrv.ID,
		ForeignName:   forSrv.Name,
		Ports:         normPorts,
		SelectedStack: "v4",
		TotalCount:    cnt,
		Candidates:    []string{},
		Results:       []BenchResult{},
	}
	h.smartMu.Unlock()

	autoSw := true
	if req.AutoSwitch != nil {
		autoSw = *req.AutoSwitch
	}
	go h.runSmartTunnelJob(iranSrv, forSrv, strings.TrimSpace(req.Name), normPorts, portList, autoSw, cnt, req.Candidates)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) smartPingOne(from *db.Server, targetIP string, isV6 bool) SmartPingStat {
	targetIP = strings.TrimSpace(strings.Trim(targetIP, "[]"))
	if targetIP == "" || strings.EqualFold(targetIP, "N/A") {
		if isV6 {
			return SmartPingStat{OK: false, LossPct: 100, Error: "No IPv6"}
		}
		return SmartPingStat{OK: false, LossPct: 100, Error: "No IP"}
	}
	if isV6 && !strings.Contains(targetIP, ":") {
		return SmartPingStat{OK: false, LossPct: 100, Error: "No IPv6"}
	}
	flag := "-4"
	if isV6 {
		flag = "-6"
	}
	cmd := fmt.Sprintf("ping %s -c 3 -W 2 -i 0.25 %s 2>&1 || true", flag, sshclient.ShQuote(targetIP))
	if isV6 {
		cmd = fmt.Sprintf(`if ping -6 -c 1 -W 1 ::1 >/dev/null 2>&1; then
  ping -6 -c 3 -W 2 -i 0.25 %[1]s 2>&1 || true
elif command -v ping6 >/dev/null 2>&1; then
  ping6 -c 3 -W 2 -i 0.25 %[1]s 2>&1 || true
else
  ping -6 -c 3 -W 2 -i 0.25 %[1]s 2>&1 || true
fi`, sshclient.ShQuote(targetIP))
	}
	res := h.runOnServer(from, cmd, 9*time.Second)
	out := res.Output
	st := SmartPingStat{IP: targetIP, LossPct: 100}
	if m := smartPingLossRe.FindStringSubmatch(out); len(m) == 2 {
		if v, e := strconv.ParseFloat(m[1], 64); e == nil {
			st.LossPct = math.Round(v)
		}
	}
	if m := smartPingAvgRe.FindStringSubmatch(out); len(m) == 2 {
		if v, e := strconv.ParseFloat(m[1], 64); e == nil && v > 0 {
			st.Ms = math.Round(v*10) / 10
			st.OK = st.LossPct < 100
			return st
		}
	}
	if m := smartPingTimeRe.FindStringSubmatch(out); len(m) == 2 {
		if v, e := strconv.ParseFloat(m[1], 64); e == nil && v > 0 {
			st.Ms = math.Round(v*10) / 10
			st.OK = true
			if st.LossPct >= 100 {
				st.LossPct = 0
			}
			return st
		}
	}
	// If ICMPv6 echo fails/is filtered, fall back to a real TCPv6 SYN/ACK-or-RST RTT probe
	// (a connect OR ECONNREFUSED/RST both prove live IPv6 routing and measure real RTT).
	if isV6 {
		tcpCmd := fmt.Sprintf(`if command -v python3 >/dev/null 2>&1; then
  python3 - %s <<'PY'
import errno, socket, sys, time
ip = sys.argv[1]
for port in (22, 443, 80, 2054):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.settimeout(1.8)
    t0 = time.monotonic()
    try:
        s.connect((ip, port, 0, 0))
        ms = (time.monotonic() - t0) * 1000.0
        print(f"TCP6_OK:{ms:.1f}")
        s.close()
        sys.exit(0)
    except OSError as e:
        ms = (time.monotonic() - t0) * 1000.0
        s.close()
        if e.errno in (errno.ECONNREFUSED, errno.ECONNRESET):
            print(f"TCP6_OK:{ms:.1f}")
            sys.exit(0)
        if e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL):
            print("TCP6_UNREACH")
            sys.exit(0)
print("TCP6_TIMEOUT")
PY
fi`, sshclient.ShQuote(targetIP))
		tr := h.runOnServer(from, tcpCmd, 8*time.Second)
		for _, ln := range strings.Split(tr.Output, "\n") {
			ln = strings.TrimSpace(ln)
			if strings.HasPrefix(ln, "TCP6_OK:") {
				if v, e := strconv.ParseFloat(strings.TrimPrefix(ln, "TCP6_OK:"), 64); e == nil && v > 0 {
					st.Ms = math.Round(v*10) / 10
					st.LossPct = 0
					st.OK = true
					return st
				}
			}
			if ln == "TCP6_UNREACH" {
				st.Error = "No IPv6 route"
				return st
			}
		}
		if strings.Contains(strings.ToLower(out), "network is unreachable") || strings.Contains(strings.ToLower(out), "cannot assign requested address") {
			st.Error = "No IPv6 route"
		} else {
			st.Error = "Timeout"
		}
		return st
	}
	st.Error = "Unreachable"
	return st
}

func smartShuffleCandidates(pool []BenchCandidate) {
	for i := len(pool) - 1; i > 0; i-- {
		nBig, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		j := 0
		if err == nil {
			j = int(nBig.Int64())
		}
		pool[i], pool[j] = pool[j], pool[i]
	}
}

func (h *Handler) runSmartTunnelJob(iran, foreign *db.Server, customName, normPorts string, portList []int, autoSwitch bool, testCount int, manualCands []BenchCandidate) {
	started := time.Now()
	finishErr := func(msg string) {
		h.smartMu.Lock()
		h.smartJob.Running = false
		h.smartJob.Done = true
		h.smartJob.Phase = "error"
		h.smartJob.Error = msg
		h.smartJob.Message = msg
		h.smartJob.ElapsedSec = int(time.Since(started).Seconds())
		h.smartMu.Unlock()
	}
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[smart-tunnel] panic recovered: %v", r)
			finishErr(fmt.Sprintf("internal error: %v", r))
		}
	}()

	// ── PHASE 1: Wipe lab + Probe IPv6 + Probe Backhaul versions on both sides ──
	irV4 := effectiveServerIPv4(iran)
	frV4 := effectiveServerIPv4(foreign)
	irV6 := strings.TrimSpace(iran.IPv6)
	frV6 := strings.TrimSpace(foreign.IPv6)
	var irBHVer, frBHVer string
	var irToolsMap, frToolsMap map[string]bool

	var preWg sync.WaitGroup
	preWg.Add(2)
	go func() {
		defer preWg.Done()
		_ = h.runOnServer(iran, deepWipeBenchScript, 14*time.Second)
		if !strings.Contains(irV6, ":") {
			irV6 = h.probeServerGlobalIPv6(iran)
		}
		irBHVer = h.smartProbeBHVer(iran)
		irToolsMap = h.smartProbeInstalledTools(iran)
	}()
	go func() {
		defer preWg.Done()
		_ = h.runOnServer(foreign, deepWipeBenchScript, 14*time.Second)
		if !strings.Contains(frV6, ":") {
			frV6 = h.probeServerGlobalIPv6(foreign)
		}
		frBHVer = h.smartProbeBHVer(foreign)
		frToolsMap = h.smartProbeInstalledTools(foreign)
	}()
	preWg.Wait()
	hasToolBoth := func(name string) bool {
		return irToolsMap[name] && frToolsMap[name]
	}

	hasIrV6 := strings.Contains(irV6, ":") && !strings.HasPrefix(strings.ToLower(irV6), "fe80:")
	hasFrV6 := strings.Contains(frV6, ":") && !strings.HasPrefix(strings.ToLower(frV6), "fe80:")
	if hasIrV6 {
		iran.IPv6 = irV6
	}
	if hasFrV6 {
		foreign.IPv6 = frV6
	}

	irModern := smartBHSupportsModern(irBHVer)
	frModern := smartBHSupportsModern(frBHVer)
	bothModernBH := irModern && frModern
	bhMismatch := (irBHVer != "" && frBHVer != "" && irBHVer != frBHVer) || !bothModernBH
	warnMsg := ""
	if irBHVer == "" || frBHVer == "" {
		warnMsg = fmt.Sprintf("Backhaul missing on one server (Iran: %s, Foreign: %s) — click Update Backhaul below.",
			func() string { if irBHVer != "" { return irBHVer }; return "None" }(),
			func() string { if frBHVer != "" { return frBHVer }; return "None" }())
	} else if !bothModernBH || irBHVer != frBHVer {
		warnMsg = fmt.Sprintf("Backhaul version mismatch (Iran: %s vs Foreign: %s) — TLS/XHTTPS/WSS require matching v1.2+ on both servers.", irBHVer, frBHVer)
	}

	h.smartMu.Lock()
	h.smartJob.IranBHVer = irBHVer
	h.smartJob.ForeignBHVer = frBHVer
	h.smartJob.BHMismatch = bhMismatch
	h.smartJob.Warning = warnMsg
	h.smartJob.Percent = 12
	h.smartJob.Message = "Pinging IPv4 & IPv6 from Iran and Foreign..."
	h.smartMu.Unlock()

	var p4IF, p4FI, p6IF, p6FI SmartPingStat
	var pwg sync.WaitGroup
	pwg.Add(2)
	go func() { defer pwg.Done(); p4IF = h.smartPingOne(iran, frV4, false) }()
	go func() { defer pwg.Done(); p4FI = h.smartPingOne(foreign, irV4, false) }()
	if hasFrV6 {
		pwg.Add(1)
		go func() { defer pwg.Done(); p6IF = h.smartPingOne(iran, frV6, true) }()
	} else {
		p6IF = SmartPingStat{OK: false, LossPct: 100, Error: "No IPv6"}
	}
	if hasIrV6 {
		pwg.Add(1)
		go func() { defer pwg.Done(); p6FI = h.smartPingOne(foreign, irV6, true) }()
	} else {
		p6FI = SmartPingStat{OK: false, LossPct: 100, Error: "No IPv6"}
	}
	pwg.Wait()

	if h.smartStopped() {
		finishErr("Stopped by user")
		return
	}

	// Decide optimal outer IP stack for userspace tunnels
	stack := "v4"
	v4Both := p4IF.OK && p4FI.OK
	v6Both := hasIrV6 && hasFrV6 && p6IF.OK && p6FI.OK
	if v6Both && p6IF.LossPct <= 34 && p6FI.LossPct <= 34 {
		v4Avg := (p4IF.Ms + p4FI.Ms) / 2.0
		v6Avg := (p6IF.Ms + p6FI.Ms) / 2.0
		if !v4Both || v6Avg <= v4Avg*1.12 {
			stack = "v6"
		}
	}
	stackTag := "IPv4"
	if stack == "v6" {
		stackTag = "IPv6"
	}

	var cands []BenchCandidate
	if len(manualCands) > 0 {
		for _, mc := range manualCands {
			eng, _ := normalizeTunnelEngineAlias(mc.Engine)
			tr := strings.ToLower(strings.TrimSpace(mc.Transport))
			ipm := strings.ToLower(strings.TrimSpace(mc.IPMode))
			lbl := strings.TrimSpace(mc.Label)
			if eng == "" {
				continue
			}
			if eng == "gre6" {
				if hasIrV6 && hasFrV6 {
					eng, tr, ipm = "ip6gre", "raw", "v6"
					if lbl == "" {
						lbl = "GRE 6 (IPv6)"
					}
				} else {
					eng, tr, ipm = "gre", "raw", "6to4"
					if lbl == "" {
						lbl = "GRE 6 (6to4)"
					}
				}
			}
			if ipm == "" || ipm == "auto" {
				if eng == "gre" {
					ipm = "v4"
				} else {
					ipm = stack
				}
			}
			if tr == "" {
				if eng == "gre" || eng == "ip6gre" {
					tr = "raw"
				} else if eng == "gost" {
					tr = "tls"
				} else if eng == "mpulse" {
					tr = "pulse-reality"
				} else if eng == "backpack" {
					tr = "stealth"
				} else if eng == "eztunnel" {
					tr = "reality"
				} else if eng == "wattun" {
					tr = "tcp"
				} else {
					tr = "tcp"
				}
			}
			if lbl == "" {
				lbl = strings.ToUpper(eng) + " " + strings.ToUpper(tr) + " (" + strings.ToUpper(ipm) + ")"
			}
			cands = append(cands, BenchCandidate{Engine: eng, Transport: tr, IPMode: ipm, Underlay: "ip", Label: lbl})
		}
	}

	if len(cands) == 0 {
		// Auto mode: build per-engine buckets from LIVE installed binaries on BOTH servers,
		// then round-robin pick across engines so Smart Tunnel ALWAYS compares multiple engines
		// (MPulse, Backhaul, Rathole, Paqet) instead of filling all slots with one engine!
		hasWT := hasToolBoth("wattun")
		hasMP := hasToolBoth("mpulse")
		hasBP := hasToolBoth("backpack")
		hasEZ := hasToolBoth("eztunnel")
		hasBH := irBHVer != "" && frBHVer != ""
		var buckets [][]BenchCandidate

		if hasBP {
			buckets = append(buckets, []BenchCandidate{
				{Engine: "backpack", Transport: "stealth", IPMode: stack, Underlay: "ip", Label: "BackPack Stealth Reverse (" + stackTag + ")"},
				{Engine: "backpack", Transport: "tcpmux-stealth+", IPMode: stack, Underlay: "ip", Label: "BackPack TCPMUX Stealth+ (" + stackTag + ")"},
				{Engine: "backpack", Transport: "l3-pck", IPMode: "v4", Underlay: "ip", Label: "BackPack L3-PCK Direct (V4)"},
				{Engine: "backpack", Transport: "kcp", IPMode: stack, Underlay: "ip", Label: "BackPack KCP+FEC Reverse (" + stackTag + ")"},
			})
		}
		if hasEZ {
			buckets = append(buckets, []BenchCandidate{
				{Engine: "eztunnel", Transport: "reality", IPMode: stack, Underlay: "ip", Label: "EZTunnel REALITY Reverse (" + stackTag + ")"},
				{Engine: "eztunnel", Transport: "reality-dir", IPMode: stack, Underlay: "ip", Label: "EZTunnel REALITY Direct (" + stackTag + ")"},
				{Engine: "eztunnel", Transport: "xhttps", IPMode: stack, Underlay: "ip", Label: "EZTunnel XHTTPS Reverse (" + stackTag + ")"},
				{Engine: "eztunnel", Transport: "grpc-dir", IPMode: stack, Underlay: "ip", Label: "EZTunnel gRPC Direct (" + stackTag + ")"},
			})
		}

		if hasWT {
			buckets = append(buckets, []BenchCandidate{
				{Engine: "wattun", Transport: "tcp", IPMode: stack, Underlay: "ip", Label: "WatTunnel TCP Pool (" + stackTag + ")"},
				{Engine: "wattun", Transport: "tls", IPMode: stack, Underlay: "ip", Label: "WatTunnel TLS Stealth (" + stackTag + ")"},
				{Engine: "wattun", Transport: "wss", IPMode: stack, Underlay: "ip", Label: "WatTunnel WSS (" + stackTag + ")"},
				{Engine: "wattun", Transport: "tcp-rev", IPMode: stack, Underlay: "ip", Label: "WatTunnel TCP-Rev (" + stackTag + ")"},
				{Engine: "wattun", Transport: "udp-hop", IPMode: stack, Underlay: "ip", Label: "WatTunnel UDP-Hop (" + stackTag + ")"},
			})
		}
		if hasMP {
			// MPulse Reverse Zero-Copy + BBR carriers FIRST, plus kernel GRE & VXLAN direct overlays
			b := []BenchCandidate{
				{Engine: "mpulse", Transport: "pulse-reality", IPMode: stack, Underlay: "ip", Label: "MReality Reverse (" + stackTag + ")"},
				{Engine: "mpulse", Transport: "pulse-xhttps", IPMode: stack, Underlay: "ip", Label: "MXHTTPS Reverse (" + stackTag + ")"},
				{Engine: "mpulse", Transport: "pulse-realitymux", IPMode: stack, Underlay: "ip", Label: "MReality-MUX (" + stackTag + ")"},
				{Engine: "mpulse", Transport: "pulse-xhttpsmux", IPMode: stack, Underlay: "ip", Label: "MXHTTPS-MUX (" + stackTag + ")"},
				{Engine: "mpulse", Transport: "pulse-kcp", IPMode: stack, Underlay: "ip", Label: "MKCP Reverse (" + stackTag + ")"},
				{Engine: "mpulse", Transport: "udpsmux", IPMode: stack, Underlay: "ip", Label: "MUDPSMux FEC (" + stackTag + ")"},
				{Engine: "mpulse", Transport: "pulse-l3", IPMode: stack, Underlay: "ip", Label: "MGRE Direct (" + stackTag + " 8-vIP)"},
				{Engine: "mpulse", Transport: "pulse-l3", IPMode: "6to4", Underlay: "ip", Label: "M6to4 Direct (SIT + IP6GRE 8-vIP)"},
				{Engine: "mpulse", Transport: "pulse-mesh", IPMode: stack, Underlay: "ip", Label: "MXLAN Direct (" + stackTag + " 8-vIP)"},
			}
			buckets = append(buckets, b)
		}
		if hasBH {
			// Backhaul original transports only (tcp, tcpmux, ws, wsmux, wss, wssmux)
			b := []BenchCandidate{
				{Engine: "backhaul", Transport: "tcpmux", IPMode: stack, Underlay: "ip", Label: "Backhaul TCPMUX (" + stackTag + ")"},
				{Engine: "backhaul", Transport: "tcp", IPMode: stack, Underlay: "ip", Label: "Backhaul TCP (" + stackTag + ")"},
				{Engine: "backhaul", Transport: "wssmux", IPMode: stack, Underlay: "ip", Label: "Backhaul WSSMUX (" + stackTag + ")"},
				{Engine: "backhaul", Transport: "wsmux", IPMode: stack, Underlay: "ip", Label: "Backhaul WSMUX (" + stackTag + ")"},
				{Engine: "backhaul", Transport: "ws", IPMode: stack, Underlay: "ip", Label: "Backhaul WS (" + stackTag + ")"},
			}
			buckets = append(buckets, b)
		}
		if hasToolBoth("rathole") {
			buckets = append(buckets, []BenchCandidate{
				{Engine: "rathole", Transport: "tcp", IPMode: stack, Underlay: "ip", Label: "Rathole TCP (" + stackTag + ")"},
			})
		}
		if len(buckets) == 0 {
			var kb []BenchCandidate
			if v6Both {
				kb = append(kb, BenchCandidate{Engine: "ip6gre", Transport: "raw", IPMode: "v6", Underlay: "ip", Label: "IP6GRE (IPv6)"})
			}
			kb = append(kb, BenchCandidate{Engine: "gre", Transport: "raw", IPMode: "v4", Underlay: "ip", Label: "GRE (IPv4)"})
			buckets = append(buckets, kb)
		}
		// Round-robin interleave across engine buckets
		for depth := 0; len(cands) < testCount; depth++ {
			added := false
			for _, b := range buckets {
				if depth < len(b) && len(cands) < testCount {
					cands = append(cands, b[depth])
					added = true
				}
			}
			if !added {
				break
			}
		}
	}

	candNames := make([]string, len(cands))
	for i, c := range cands {
		candNames[i] = c.Label
	}

	h.smartMu.Lock()
	h.smartJob.PingV4IrToFr = p4IF
	h.smartJob.PingV4FrToIr = p4FI
	h.smartJob.PingV6IrToFr = p6IF
	h.smartJob.PingV6FrToIr = p6FI
	h.smartJob.SelectedStack = stack
	h.smartJob.Phase = "test"
	h.smartJob.Percent = 20
	h.smartJob.Candidates = candNames
	h.smartJob.TotalCount = len(cands)
	h.smartJob.EstTotalSec = len(cands)*10 + 6
	h.smartJob.Message = fmt.Sprintf("Ping done (best: %s). Testing %d tunnels (~%ds)...", stackTag, len(cands), len(cands)*10)
	h.smartMu.Unlock()

	// ── PHASE 2: MSmart-Infrastructure Benchmark (20% -> 88%) ────────────────
	usedPorts := map[int]bool{}
	paths := map[string]benchPath{}
	var results []BenchResult

	pushRes := func(r BenchResult) {
		results = append(results, r)
		rankBenchResults(results, "balanced")
		h.smartMu.Lock()
		h.smartJob.Results = append([]BenchResult(nil), results...)
		h.smartJob.DoneCount = len(results)
		h.smartJob.Percent = 20 + int(float64(len(results))/float64(len(cands))*68.0)
		h.smartJob.ElapsedSec = int(time.Since(started).Seconds())
		h.smartMu.Unlock()
	}

	for idx, c := range cands {
		if h.smartStopped() || h.isStopped() {
			finishErr("Stopped by user")
			return
		}
		h.smartMu.Lock()
		h.smartJob.Percent = 20 + int(float64(idx)/float64(len(cands))*68.0)
		h.smartJob.Message = fmt.Sprintf("Testing %d/%d: %s...", idx+1, len(cands), c.Label)
		h.smartJob.ElapsedSec = int(time.Since(started).Seconds())
		h.smartMu.Unlock()

		res := BenchResult{
			Engine:    c.Engine,
			Transport: c.Transport,
			IPMode:    c.IPMode,
			Underlay:  "ip",
			Label:     c.Label,
			LossPct:   100,
		}

		isKernelCand := c.Engine == "gre" || c.Engine == "ip6gre" || c.Engine == "ipip" || c.Engine == "vxlan"
		isEphemDirect := c.Engine == "backhaul" || c.Engine == "rathole"
		lowTr := strings.ToLower(c.Transport)
		isRawUDP := (c.Engine == "backhaul" && lowTr == "udp") || (c.Engine == "mpulse" && mpulseIsUDPOnly(lowTr))
		isTLSBased := lowTr == "tls" || lowTr == "tlsmux" || lowTr == "tls-mux" || lowTr == "ws" || lowTr == "wsmux" || lowTr == "wss" || lowTr == "wssmux" || lowTr == "xhttps" || lowTr == "xhttpsmux" || lowTr == "reality" || lowTr == "realitymux" || lowTr == "xhttp" || lowTr == "xhttpmux" || lowTr == "grpc" || lowTr == "grpcmux" || lowTr == "mwss" || lowTr == "mtls" || lowTr == "pulse-mtls" || lowTr == "pulse-reality" || lowTr == "pulse-realitymux" || lowTr == "pulse-xhttps" || lowTr == "pulse-xhttpsmux" || lowTr == "pulse-tls" || lowTr == "pulse-tlsmux"

		// MSmart bidirectional network preflight (once per target outer address)
		effCtrlPort := 0
		useRevDial := false
		if isEphemDirect {
			ep := benchResolveEndpoint(iran, foreign, c.IPMode)
			pth, seen := paths[ep.addr]
			if !seen {
				pth = h.benchPreflight(iran, foreign, ep, 0)
				if pth.state == benchPathFail && !h.smartStopped() {
					stdPorts := []int{443, 8443, 2053, 5201, 3080, 8080}
					busyIran := h.benchBusyPorts(iran, stdPorts...)
					for _, sp := range stdPorts {
						if busyIran[sp] || h.smartStopped() {
							continue
						}
						if fb := h.benchPreflight(iran, foreign, ep, sp); fb.state == benchPathOK {
							pth = fb
							break
						}
					}
				}
				// Backhaul & Rathole deploy in Foreign->Iran direction in Phase 3; do not accept reverse-dial as a false winner.
				paths[ep.addr] = pth
			}
			if pth.state == benchPathFail {
				res.Error = pth.reason
				if res.Error == "" {
					res.Error = "TCP control path blocked"
				}
				pushRes(res)
				continue
			}
			if pth.revDial {
				useRevDial = true
			}
			if pth.state == benchPathOK && pth.port > 0 && pth.port < benchCtrlLo {
				effCtrlPort = pth.port
			}
		}

		srvNode, cliNode := iran, foreign
		srvLabel, cliLabel := "Iran", "Foreign"
		if isEphemDirect && useRevDial {
			srvNode, cliNode = foreign, iran
			srvLabel, cliLabel = "Foreign", "Iran"
		}

		needIranCtrl := !isEphemDirect || !useRevDial
		needForCtrl := !isEphemDirect || useRevDial
		candCtrlPort, candDataPort, perr := h.benchPickPorts(iran, foreign, usedPorts, effCtrlPort, needIranCtrl, needForCtrl)
		if perr != nil {
			res.Error = perr.Error()
			pushRes(res)
			continue
		}

		ephemTag := benchRandHex(3)
		ephemID := int64(benchIDBase + benchRandInt(1, 65000))
		ephemSub := fmt.Sprintf("10.%d.%d", benchRandInt(241, 249), benchRandInt(10, 240))
		ephemTok := "sm_" + benchRandHex(6)
		dir := "/tmp/mc-bench-" + ephemTag
		fwTag := "mc_bench_" + ephemTag
		mpIface := ""
		if c.Engine == "mpulse" && mpulseIsKernelTransport(c.Transport) {
			mpIface = mpulseIfaceName(ephemTok, ephemID, c.Transport)
		}

		teardownCand := fmt.Sprintf(`for _pf in %[1]s/sink.pid %[1]s/tun.pid; do
  if [ -f "$_pf" ]; then
    _p=$(cat "$_pf" 2>/dev/null | tr -dc '0-9')
    if [ -n "$_p" ] && [ "$_p" -gt 1 ] && tr '\0' ' ' < "/proc/$_p/cmdline" 2>/dev/null | grep -qiE 'python|mpulse|backpack|eztunnel|wattun|bh|backhaul|rathole|gost|paqet'; then
      kill -9 "$_p" 2>/dev/null || true
    fi
  fi
done
rm -rf %[1]s 2>/dev/null || true
systemctl disable --now mcontrol-tun-%[2]d.service 2>/dev/null || true
[ -x /etc/mcontrol/tunnels/mcontrol-tun-%[2]d-stop.sh ] && /etc/mcontrol/tunnels/mcontrol-tun-%[2]d-stop.sh 2>/dev/null || true
rm -f /etc/systemd/system/mcontrol-tun-%[2]d.service /etc/mcontrol/tunnels/mcontrol-tun-%[2]d[.-]* /run/backpack/mcontrol-tun-%[2]d.bp.sock /run/mcontrol-ez-%[2]d.sock 2>/dev/null || true
ip link del mctun%[2]d 2>/dev/null || true
ip link del mcvip%[2]d 2>/dev/null || true
ip link del bp%[2]d 2>/dev/null || true
ip link del bpawg%[2]d 2>/dev/null || true
ip link del bpk%[2]d 2>/dev/null || true
ip link del ez%[2]d 2>/dev/null || true
ip tunnel del mctun%[2]d 2>/dev/null || true
ip link del sit_mctun%[2]d 2>/dev/null || true
ip tunnel del sit_mctun%[2]d 2>/dev/null || true
if [ -n "%[3]s" ]; then
  ip link del "%[3]s" 2>/dev/null || true
  ip tunnel del "%[3]s" 2>/dev/null || true
  ip -6 tunnel del "%[3]s" 2>/dev/null || true
  for tbl in nat mangle filter; do
    for ipt in iptables ip6tables; do
      command -v "$ipt" >/dev/null 2>&1 || continue
      if "$ipt"-save -t "$tbl" 2>/dev/null | grep -q "mpulse_%[3]s"; then
        "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -v "mpulse_%[3]s" | "$ipt"-restore -c -w 5 -T "$tbl" 2>/dev/null || "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -v "mpulse_%[3]s" | "$ipt"-restore -c -w 5 2>/dev/null || true
      fi
    done
  done
fi
(
  flock -w 3 200 2>/dev/null || true
  for tbl in nat raw mangle filter; do
    for ipt in iptables ip6tables; do
      command -v "$ipt" >/dev/null 2>&1 || continue
      if "$ipt"-save -t "$tbl" 2>/dev/null | grep -qE 'mc_tun_%[2]d([^0-9]|$)'; then
        "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE 'mc_tun_%[2]d([^0-9]|$)' | "$ipt"-restore -c -w 2 -T "$tbl" 2>/dev/null || "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE 'mc_tun_%[2]d([^0-9]|$)' | "$ipt"-restore -c -w 2 2>/dev/null || true
      fi
    done
  done
) 200>/run/mc-pt-ipt.lock
`, dir, ephemID, mpIface) + benchFwCloseScript(fwTag)

		doTeardown := func() {
			var cwg sync.WaitGroup
			cwg.Add(2)
			go func() { defer cwg.Done(); _ = h.runOnServer(iran, teardownCand, 25*time.Second) }()
			go func() { defer cwg.Done(); _ = h.runOnServer(foreign, teardownCand, 25*time.Second) }()
			cwg.Wait()
		}

		// STEP A: Start MSmart dual TCP+UDP benchSinkPy on cliNode FIRST
		srvSink := fmt.Sprintf(`command -v python3 >/dev/null 2>&1 || { echo "SINK_ERR=python3 missing on %[4]s"; exit 0; }
rm -rf %[1]s && mkdir -p %[1]s
cat <<'PYEOF' > %[1]s/sink.py
%[2]sPYEOF
setsid python3 %[1]s/sink.py %[3]d 45 %[1]s </dev/null >%[1]s/sink.log 2>&1 &
echo $! > %[1]s/sink.pid
sleep 0.25
echo "SINK_OK"`, dir, benchSinkPy, candDataPort, cliLabel)

		sinkRes := h.runOnServer(cliNode, srvSink, 10*time.Second)
		if strings.Contains(sinkRes.Output, "SINK_ERR=") || sinkRes.Err != nil {
			doTeardown()
			res.Error = "python3 missing or sink failed on " + cliLabel
			pushRes(res)
			continue
		}

		// STEP B: Start ephemeral tunnel (userspace OR kernel)
		var rI, rF sshclient.Result
		if isEphemDirect {
			srvStart, cliStart := buildEphemeralUserspaceBench(ephemTag, c.Engine, c.Transport, c.IPMode, ephemTok, candCtrlPort, candDataPort, srvNode, cliNode)
			rI = h.runOnServer(srvNode, srvStart, 18*time.Second)
			if rI.Err == nil {
				rF = h.runOnServer(cliNode, cliStart, 18*time.Second)
			}
		} else {
			transMode := c.Transport
			if c.IPMode != "" && c.IPMode != "v4" {
				transMode = c.Transport + "@" + c.IPMode
			}
			tun := &db.Tunnel{
				ID:         ephemID,
				Name:       "smart-" + ephemTag,
				Engine:     c.Engine,
				Transport:  transMode,
				TunnelPort: candCtrlPort,
				Token:      ephemTok,
				Forwarder:  "iptables",
				Subnet:     ephemSub,
			}
			iranDeploy, forDeploy := buildTunnelDeployScripts(tun, iran, foreign, []int{candDataPort}, h.panelInstanceID())
			uTmp := fmt.Sprintf("mcontrol-tun-%d.service", ephemID)
			for _, sp := range []*string{&iranDeploy, &forDeploy} {
				*sp = strings.ReplaceAll(*sp, "systemctl enable "+uTmp, "true")
				*sp = strings.ReplaceAll(*sp, tunnelKernelSysctlTuning, "true")
				*sp = strings.ReplaceAll(*sp, "sleep 1.4", "sleep 0.45")
				*sp = strings.ReplaceAll(*sp, "sleep 1.6", "sleep 0.6")
				*sp = strings.ReplaceAll(*sp, "flock -w 10 200", "flock -w 3 200")
				*sp = strings.ReplaceAll(*sp, "200>/run/mc-ipt.lock", "200>/run/mc-pt-ipt.lock")
			}
			fwOpen := benchFwOpenScript(candCtrlPort, fwTag, true)
			if tunnelBaseNeedsForeignFirst(c.Engine, c.Transport) {
				// Direct Iran -> Foreign tunnels: start Foreign listener FIRST to avoid handshake race
				rF = h.runOnServer(foreign, benchBasePrep+fwOpen+forDeploy, 25*time.Second)
				if rF.Err == nil {
					rI = h.runOnServer(iran, benchBasePrep+fwOpen+iranDeploy, 25*time.Second)
				}
			} else if tunnelBaseNeedsIranFirst(c.Engine, c.Transport) {
				rI = h.runOnServer(iran, benchBasePrep+fwOpen+iranDeploy, 18*time.Second)
				if rI.Err == nil {
					rF = h.runOnServer(foreign, benchBasePrep+fwOpen+forDeploy, 18*time.Second)
				}
			} else {
				var kwg sync.WaitGroup
				kwg.Add(2)
				go func() { defer kwg.Done(); rI = h.runOnServer(iran, benchBasePrep+fwOpen+iranDeploy, 22*time.Second) }()
				go func() { defer kwg.Done(); rF = h.runOnServer(foreign, benchBasePrep+fwOpen+forDeploy, 22*time.Second) }()
				kwg.Wait()
			}
		}

		if rI.Err != nil || rF.Err != nil {
			var errs []string
			if rI.Err != nil {
				errs = append(errs, cleanSmartSideErr(srvLabel, rI))
			}
			if rF.Err != nil {
				errs = append(errs, cleanSmartSideErr(cliLabel, rF))
			}
			doTeardown()
			res.Error = strings.Join(errs, " | ")
			pushRes(res)
			continue
		}

		// STEP C: Settle window (longer for TLS/WSS/XHTTP handshakes) + verify cliNode process stayed alive
		if isEphemDirect {
			settle := "0.35"
			if isTLSBased {
				settle = "1.1"
			}
			waitEst := fmt.Sprintf(`if command -v ss >/dev/null 2>&1; then
  for _ in 1 2 3 4 5 6 7 8; do
    if [ -f %[1]s/tun.pid ] && ! kill -0 "$(cat %[1]s/tun.pid 2>/dev/null)" 2>/dev/null; then break; fi
    ss -tln 2>/dev/null | awk 'NR>1{print $4}' | grep -Eq '(:|\.)%[2]d$' && break
    sleep 0.35
  done
fi
sleep %[3]s`, dir, candDataPort, settle)
			_ = h.runOnServer(srvNode, waitEst, 9*time.Second)

			// Check if cliNode crashed during TLS/WS handshake (gives exact FATAL instead of "echo closed")
			chkCli := h.runOnServer(cliNode, fmt.Sprintf(`if [ -f %[1]s/tun.pid ] && ! kill -0 "$(cat %[1]s/tun.pid 2>/dev/null)" 2>/dev/null; then
  cat %[1]s/run.log 2>/dev/null || true
  exit 1
fi`, dir), 5*time.Second)
			if chkCli.Err != nil {
				doTeardown()
				res.Error = cleanSmartSideErr(cliLabel, chkCli)
				pushRes(res)
				continue
			}
		} else {
			time.Sleep(1100 * time.Millisecond)
		}

		// STEP D: Run MSmart-protocol fast TCP or Raw UDP probe & throughput benchmark on srvNode
		targetHost := "127.0.0.1"
		if isKernelCand {
			targetHost = ephemSub + ".2"
		} else if c.Engine == "mpulse" && mpulseIsKernelTransport(c.Transport) {
			targetHost = mpulseFirstExitVIP(ephemTok, ephemID)
		} else if c.Engine == "backpack" && normalizeBackPackTransport(c.Transport).HasIface {
			_, targetHost = backpackTunnelIPs(ephemID, normalizeBackPackTransport(c.Transport).Mode)
		} else if c.Engine == "eztunnel" && normalizeEZTunnelTransport(c.Transport).IsTun {
			_, targetHost = eztunnelTunIPs(ephemID)
		}
		var cliTest string
		if isRawUDP {
			cliTest = "command -v python3 >/dev/null 2>&1 || { echo 'WORK_ERR=python3 not installed'; exit 0; }\n" +
				"python3 - " + sshclient.ShQuote(targetHost) + " " + strconv.Itoa(candDataPort) + " <<'PYEOF' 2>&1\n" +
				benchClientUdpPy + "PYEOF\n"
		} else {
			workers := 5
			if strings.HasPrefix(lowTr, "xhttp") || strings.HasPrefix(lowTr, "quic") {
				workers = 3
			}
			cliTest = "command -v python3 >/dev/null 2>&1 || { echo 'WORK_ERR=python3 not installed'; exit 0; }\n" +
				"python3 - " + sshclient.ShQuote(targetHost) + " " + strconv.Itoa(candDataPort) + " " + strconv.Itoa(workers) + " <<'PYEOF' 2>&1\n" +
				smartClientTcpPy + "PYEOF\n"
		}

		tOut := h.runOnServer(srvNode, cliTest, 22*time.Second)
		mbps := parseIperfMbps(tOut.Output)
		pingMs, jitterMs, lossPct := 0.0, 0.0, 100.0
		if m := tcpPingRe.FindStringSubmatch(tOut.Output); len(m) == 2 {
			pingMs, _ = strconv.ParseFloat(m[1], 64)
		}
		if m := tcpJitterRe.FindStringSubmatch(tOut.Output); len(m) == 2 {
			jitterMs, _ = strconv.ParseFloat(m[1], 64)
		}
		if m := tcpLossRe.FindStringSubmatch(tOut.Output); len(m) == 2 {
			lossPct, _ = strconv.ParseFloat(m[1], 64)
		}

		if isRawUDP || mbps == 0 {
			stRes := h.runOnServer(cliNode, fmt.Sprintf("sleep 0.2; cat %s/sink_stats.txt 2>/dev/null || true", dir), 5*time.Second)
			if isRawUDP {
				udpDur := 3.2
				if m := udpDurRe.FindStringSubmatch(tOut.Output); len(m) == 2 {
					if v, e := strconv.ParseFloat(m[1], 64); e == nil && v >= 0.5 {
						udpDur = v
					}
				}
				if m := sinkUdpRxRe.FindStringSubmatch(stRes.Output); len(m) == 2 {
					if rx, e := strconv.ParseInt(m[1], 10, 64); e == nil && rx > 0 {
						mbps = math.Round(((float64(rx)*8.0)/(udpDur*1e6))*10) / 10
					}
				}
			} else if m := sinkTcpRxRe.FindStringSubmatch(stRes.Output); len(m) == 2 {
				if rx, e := strconv.ParseInt(m[1], 10, 64); e == nil && rx > 0 {
					mbps = math.Round(((float64(rx)*8.0)/(2.0*1e6))*10) / 10
				}
			}
		}

		// If data plane failed, capture truthful diagnostics from run.log or MPulse /stats last_error
		var failHint string
		if !(mbps > 0 || (pingMs > 0 && lossPct < 100)) {
			if isEphemDirect {
				clLog := h.runOnServer(cliNode, fmt.Sprintf("grep -iE 'error|fatal|panic|fail|refused|reset|eof|invalid|denied|handshake' %s/run.log 2>/dev/null | grep -vi 'established successfully' | tail -n 3 || true", dir), 4*time.Second)
				if strings.TrimSpace(clLog.Output) != "" {
					failHint = cleanSmartSideErr(cliLabel, sshclient.Result{Output: clLog.Output})
				}
			} else if c.Engine == "mpulse" {
				sp := mpulseStatsPort(ephemID)
				var stIr, stFr sshclient.Result
				var dwg sync.WaitGroup
				dwg.Add(2)
				go func() { defer dwg.Done(); stIr = h.runOnServer(iran, fmt.Sprintf("curl -fsS --max-time 1.5 http://127.0.0.1:%d/stats 2>/dev/null || true", sp), 3*time.Second) }()
				go func() { defer dwg.Done(); stFr = h.runOnServer(foreign, fmt.Sprintf("curl -fsS --max-time 1.5 http://127.0.0.1:%d/stats 2>/dev/null || true", sp), 3*time.Second) }()
				dwg.Wait()
				extractLE := func(raw string) string {
					var m struct { LastError string `json:"last_error"` }
					if json.Unmarshal([]byte(strings.TrimSpace(raw)), &m) == nil { return strings.TrimSpace(m.LastError) }
					return ""
				}
				if le := extractLE(stFr.Output); le != "" {
					failHint = "Foreign MPulse: " + le
				} else if le := extractLE(stIr.Output); le != "" {
					failHint = "Iran MPulse: " + le
				}
			}
		}

		doTeardown()

		if mbps > 0 || (pingMs > 0 && lossPct < 100) {
			res.OK = true
			res.PingMs = math.Round(pingMs*10) / 10
			res.JitterMs = math.Round(jitterMs*10) / 10
			res.LossPct = math.Round(lossPct*10) / 10
			res.Mbps = mbps
		} else {
			res.OK = false
			res.Error = "No end-to-end response"
			for _, ln := range strings.Split(tOut.Output, "\n") {
				if strings.HasPrefix(strings.TrimSpace(ln), "WORK_ERR=") {
					res.Error = strings.TrimPrefix(strings.TrimSpace(ln), "WORK_ERR=")
					break
				}
			}
			if failHint != "" {
				res.Error = failHint
			}
		}

		pushRes(res)
	}

	if h.smartStopped() {
		finishErr("Stopped by user")
		return
	}

	// Pick #1 winning tunnel
	rankBenchResults(results, "balanced")
	var winner *BenchResult
	for i := range results {
		if results[i].OK {
			cp := results[i]
			winner = &cp
			break
		}
	}
	if winner == nil {
		finishErr("None of the tested tunnels established a connection — check firewall or update Backhaul on both servers")
		return
	}

	// ── PHASE 3: Auto-Apply Optimal Winning Tunnel (88% -> 100%) ─────────────
	h.smartMu.Lock()
	h.smartJob.Phase = "apply"
	h.smartJob.Percent = 90
	h.smartJob.Winner = winner
	h.smartJob.Message = fmt.Sprintf("Applying optimal tunnel: %s...", winner.Label)
	h.smartJob.ElapsedSec = int(time.Since(started).Seconds())
	h.smartMu.Unlock()

	applyPort, _, perr := h.benchPickPorts(iran, foreign, usedPorts, 0, true, true)
	if perr != nil || applyPort <= 0 {
		applyPort = 30000 + benchRandInt(100, 14000)
	}

	tName := customName
	if tName == "" {
		cleanSeg := func(s string) string {
			var b strings.Builder
			for _, ch := range strings.ToLower(s) {
				if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
					b.WriteRune(ch)
				}
			}
			out := b.String()
			if len(out) > 10 {
				out = out[:10]
			}
			if out == "" {
				return "node"
			}
			return out
		}
		tName = fmt.Sprintf("smart-%s-%s-%s", cleanSeg(iran.Name), cleanSeg(foreign.Name), benchRandHex(2))
	}
	if !safeLegacyName.MatchString(tName) {
		tName = "smart-tun-" + benchRandHex(3)
	}

	transportVal := winner.Transport
	if winner.IPMode != "" && winner.IPMode != "v4" && !strings.Contains(transportVal, "@") {
		transportVal = transportVal + "@" + winner.IPMode
	}
	fwdMode := "internal"
	if winner.Engine == "gre" || winner.Engine == "ip6gre" || winner.Engine == "ipip" || winner.Engine == "vxlan" {
		fwdMode = "iptables"
	}

	// Clean up any previous Smart Tunnel on the exact same server pair & overlapping ports (or name)
	if existingTuns, lerr := h.store.ListTunnels(); lerr == nil {
		smartFailoverMu.Lock()
		sfMap := h.loadSmartFailoverMapLocked()
		smartFailoverMu.Unlock()
		for _, ex := range existingTuns {
			if ex.Status == "deleted" || ex.IranServerID != iran.ID || ex.ForeignServerID != foreign.ID {
				continue
			}
			isPrevSmart := false
			if _, hasPol := sfMap[strconv.FormatInt(ex.ID, 10)]; hasPol {
				isPrevSmart = true
			} else if strings.TrimSpace(ex.ExtraJSON) != "" {
				var exOpts backhaulExtraOpts
				if json.Unmarshal([]byte(ex.ExtraJSON), &exOpts) == nil && exOpts.SmartTunnel {
					isPrevSmart = true
				}
			}
			if !isPrevSmart {
				continue
			}
			if strings.EqualFold(ex.Name, tName) || portsOverlapOrEqual(ex.Ports, normPorts) {
				h.markTunnelDeleting(ex.ID, true)
				h.cleanupTunnelOnServers(ex.ID, 15*time.Second, iran, foreign)
				h.clearTunnelRuntimeState(ex.ID, true)
				_ = h.store.DeleteTunnel(ex.ID)
				h.markTunnelDeleting(ex.ID, false)
			}
		}
	}

	extraBytes, _ := json.Marshal(backhaulExtraOpts{Preset: "balanced", SmartTunnel: true})
	tun := &db.Tunnel{
		Name:            tName,
		Engine:          winner.Engine,
		Transport:       transportVal,
		ExtraJSON:       string(extraBytes),
		IranServerID:    iran.ID,
		ForeignServerID: foreign.ID,
		TunnelPort:      applyPort,
		Token:           randTunnelToken(),
		Ports:           normPorts,
		Forwarder:       fwdMode,
		LBMode:          "none",
		Status:          "deploying",
	}
	tid, err := h.store.AddTunnel(tun)
	if err != nil {
		finishErr("Failed to save tunnel: " + err.Error())
		return
	}
	tun.ID = tid
	tun.Subnet = fmt.Sprintf("10.10.%d", (tid%240)+10)
	_ = h.store.UpdateTunnelSubnet(tid, tun.Subnet)

	iranCmd, forCmd := buildTunnelDeployScripts(tun, iran, foreign, portList, h.panelInstanceID())
	var resIran, resFor sshclient.Result
	if tunnelNeedsForeignFirst(tun) {
		resFor = h.runOnServer(foreign, forCmd, 45*time.Second)
		if resFor.Err == nil {
			resIran = h.runOnServer(iran, iranCmd, 45*time.Second)
		}
	} else if tunnelNeedsIranFirst(tun) {
		resIran = h.runOnServer(iran, iranCmd, 45*time.Second)
		if resIran.Err == nil {
			resFor = h.runOnServer(foreign, forCmd, 45*time.Second)
		}
	} else {
		var dwg sync.WaitGroup
		dwg.Add(2)
		go func() { defer dwg.Done(); resIran = h.runOnServer(iran, iranCmd, 45*time.Second) }()
		go func() { defer dwg.Done(); resFor = h.runOnServer(foreign, forCmd, 45*time.Second) }()
		dwg.Wait()
	}

	if resIran.Err != nil || resFor.Err != nil {
		var errs []string
		if resIran.Err != nil {
			errs = append(errs, cleanSmartSideErr("Iran", resIran))
		}
		if resFor.Err != nil {
			errs = append(errs, cleanSmartSideErr("Foreign", resFor))
		}
		errMsg := strings.Join(errs, " | ")
		_ = h.store.UpdateTunnelStatus(tid, "error", errMsg)
		finishErr("Winner chosen but deploy failed: " + errMsg)
		return
	}

	_ = h.store.UpdateTunnelStatus(tid, "active", "")
	if autoSwitch {
		var okCands []SmartFailoverCand
		for _, r := range results {
			if r.OK {
				okCands = append(okCands, SmartFailoverCand{
					Engine:    r.Engine,
					Transport: r.Transport,
					IPMode:    r.IPMode,
					Label:     r.Label,
				})
			}
		}
		if len(okCands) >= 2 {
			h.saveSmartFailoverPolicy(SmartFailoverPolicy{
				TunnelID:   tid,
				TunnelName: tun.Name,
				IranID:     iran.ID,
				ForeignID:  foreign.ID,
				Enabled:    true,
				CurrentIdx: 0,
				Candidates: okCands,
			})
		}
	}
	log.Printf("[smart-tunnel] auto-deployed #%d (%s / %s %s) Iran(%d)<->Foreign(%d) in %ds (auto_switch=%v)",
		tid, tun.Name, tun.Engine, tun.Transport, iran.ID, foreign.ID, int(time.Since(started).Seconds()), autoSwitch)

	h.smartMu.Lock()
	h.smartJob.Running = false
	h.smartJob.Done = true
	h.smartJob.Phase = "done"
	h.smartJob.Percent = 100
	h.smartJob.AppliedTunnelID = tid
	h.smartJob.AppliedName = tun.Name
	h.smartJob.AppliedPort = applyPort
	h.smartJob.Message = fmt.Sprintf("Optimal tunnel (%s) applied & active!", winner.Label)
	h.smartJob.ElapsedSec = int(time.Since(started).Seconds())
	h.smartMu.Unlock()
}

// ── Compact Pair-Ping Handler for New Tunnel Modal ───────────────────────────
// Tests each of the 4 directions independently (2, 3, or 4 active checks).

func (h *Handler) handleTunnelPairPing(w http.ResponseWriter, r *http.Request) {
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
	validGlobalV6 := func(v string) bool {
		v = strings.TrimSpace(v)
		return strings.Contains(v, ":") && !strings.HasPrefix(strings.ToLower(v), "fe80:") && !strings.EqualFold(v, "N/A") && v != "::1"
	}
	if !validGlobalV6(irV6) {
		wg6.Add(1)
		go func() { defer wg6.Done(); irV6 = h.probeServerGlobalIPv6(iran) }()
	}
	if !validGlobalV6(frV6) {
		wg6.Add(1)
		go func() { defer wg6.Done(); frV6 = h.probeServerGlobalIPv6(foreign) }()
	}
	wg6.Wait()

	hasIrV4 := irV4 != "" && !strings.EqualFold(irV4, "N/A")
	hasFrV4 := frV4 != "" && !strings.EqualFold(frV4, "N/A")
	hasIrV6 := validGlobalV6(irV6)
	hasFrV6 := validGlobalV6(frV6)

	var p4IF, p4FI, p6IF, p6FI SmartPingStat
	var wg sync.WaitGroup
	testedCount := 0

	if hasFrV4 {
		testedCount++
		wg.Add(1)
		go func() { defer wg.Done(); p4IF = h.smartPingOne(iran, frV4, false) }()
	}
	if hasIrV4 {
		testedCount++
		wg.Add(1)
		go func() { defer wg.Done(); p4FI = h.smartPingOne(foreign, irV4, false) }()
	}
	if hasFrV6 {
		if hasIrV6 {
			testedCount++
			wg.Add(1)
			go func() { defer wg.Done(); p6IF = h.smartPingOne(iran, frV6, true) }()
		} else {
			p6IF = SmartPingStat{IP: frV6, LossPct: 100, Error: "No IPv6 on Iran"}
		}
	}
	if hasIrV6 {
		if hasFrV6 {
			testedCount++
			wg.Add(1)
			go func() { defer wg.Done(); p6FI = h.smartPingOne(foreign, irV6, true) }()
		} else {
			p6FI = SmartPingStat{IP: irV6, LossPct: 100, Error: "No IPv6 on Foreign"}
		}
	}
	wg.Wait()

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"tested_count": testedCount,
		"has_ir_v4":    hasIrV4,
		"has_fr_v4":    hasFrV4,
		"has_ir_v6":    hasIrV6,
		"has_fr_v6":    hasFrV6,
		"ir_v6":        irV6,
		"fr_v6":        frV6,
		"v4_ir_to_fr":  p4IF,
		"v4_fr_to_ir":  p4FI,
		"v6_ir_to_fr":  p6IF,
		"v6_fr_to_ir":  p6FI,
	})
}

// ── Smart Tunnel Auto-Heal (Auto-Switch Transport on Outage) ─────────────────

type SmartFailoverCand struct {
	Engine    string `json:"engine"`
	Transport string `json:"transport"`
	IPMode    string `json:"ip_mode"`
	Label     string `json:"label"`
}

type SmartFailoverPolicy struct {
	TunnelID     int64               `json:"tunnel_id"`
	TunnelName   string              `json:"tunnel_name"`
	IranID       int64               `json:"iran_id"`
	ForeignID    int64               `json:"foreign_id"`
	Enabled      bool                `json:"enabled"`
	CurrentIdx   int                 `json:"current_idx"`
	Candidates   []SmartFailoverCand `json:"candidates"`
	FailStreak   int                 `json:"fail_streak"`
	LastSwitchAt int64               `json:"last_switch_at"`
	SwitchCount  int                 `json:"switch_count"`
}

var smartFailoverMu sync.Mutex

func (h *Handler) loadSmartFailoverMapLocked() map[string]SmartFailoverPolicy {
	raw := h.store.GetSetting("smart_autofailover_json")
	m := map[string]SmartFailoverPolicy{}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &m)
	}
	return m
}

func (h *Handler) saveSmartFailoverMapLocked(m map[string]SmartFailoverPolicy) {
	if b, err := json.Marshal(m); err == nil {
		_ = h.store.SetSetting("smart_autofailover_json", string(b))
	}
}

func (h *Handler) saveSmartFailoverPolicy(p SmartFailoverPolicy) {
	smartFailoverMu.Lock()
	defer smartFailoverMu.Unlock()
	m := h.loadSmartFailoverMapLocked()
	m[strconv.FormatInt(p.TunnelID, 10)] = p
	h.saveSmartFailoverMapLocked(m)
}

func (h *Handler) deleteSmartFailoverPolicy(tunnelID int64) {
	key := strconv.FormatInt(tunnelID, 10)
	smartFailoverMu.Lock()
	defer smartFailoverMu.Unlock()
	m := h.loadSmartFailoverMapLocked()
	if _, ok := m[key]; ok {
		delete(m, key)
		h.saveSmartFailoverMapLocked(m)
	}
}

func (h *Handler) resetSmartFailoverStreak(tunnelID, iranID, foreignID int64, tunnelName string) {
	key := strconv.FormatInt(tunnelID, 10)
	smartFailoverMu.Lock()
	defer smartFailoverMu.Unlock()
	m := h.loadSmartFailoverMapLocked()
	if p, ok := m[key]; ok {
		p.FailStreak = 0
		p.LastSwitchAt = 0
		if iranID > 0 {
			p.IranID = iranID
		}
		if foreignID > 0 {
			p.ForeignID = foreignID
		}
		if strings.TrimSpace(tunnelName) != "" {
			p.TunnelName = strings.TrimSpace(tunnelName)
		}
		m[key] = p
		h.saveSmartFailoverMapLocked(m)
	}
}

func (h *Handler) handleSmartAutoFailoverList(w http.ResponseWriter, r *http.Request) {
	smartFailoverMu.Lock()
	m := h.loadSmartFailoverMapLocked()
	smartFailoverMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "policies": m})
}

func (h *Handler) handleSmartAutoFailoverToggle(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TunnelID int64 `json:"tunnel_id"`
		Enabled  bool  `json:"enabled"`
		Remove   bool  `json:"remove"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.TunnelID <= 0 {
		fail(w, http.StatusBadRequest, "tunnel_id required")
		return
	}
	key := strconv.FormatInt(req.TunnelID, 10)
	smartFailoverMu.Lock()
	m := h.loadSmartFailoverMapLocked()
	if req.Remove {
		delete(m, key)
	} else if p, ok := m[key]; ok {
		p.Enabled = req.Enabled
		p.FailStreak = 0
		m[key] = p
	}
	h.saveSmartFailoverMapLocked(m)
	smartFailoverMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "policies": m})
}

func (h *Handler) checkSmartAutoSwitch(t db.Tunnel, iranSrv, forSrv *db.Server, healthy bool) {
	// Alert-Only Mode (v1.0.8.4): never automatically wipe, restart, or switch tunnel protocols in background.
	// If a Smart-monitored tunnel is down for 2 consecutive checks, notify via Telegram & panel incident only.
	if h.isTunnelDeleting(t.ID) || h.isServerReplacing(t.IranServerID) || h.isServerReplacing(t.ForeignServerID) {
		return
	}
	key := strconv.FormatInt(t.ID, 10)
	smartFailoverMu.Lock()
	m := h.loadSmartFailoverMapLocked()
	p, ok := m[key]
	if !ok || !p.Enabled || len(p.Candidates) < 2 {
		smartFailoverMu.Unlock()
		return
	}
	if healthy {
		if p.FailStreak != 0 {
			p.FailStreak = 0
			m[key] = p
			h.saveSmartFailoverMapLocked(m)
		}
		smartFailoverMu.Unlock()
		return
	}
	p.FailStreak++
	now := time.Now().Unix()
	shouldAlert := p.FailStreak >= 2 && (now-p.LastSwitchAt) >= 300
	if !shouldAlert {
		m[key] = p
		h.saveSmartFailoverMapLocked(m)
		smartFailoverMu.Unlock()
		return
	}
	p.FailStreak = 0
	p.LastSwitchAt = now
	m[key] = p
	h.saveSmartFailoverMapLocked(m)
	smartFailoverMu.Unlock()

	irName, frName := "Iran", "Foreign"
	if iranSrv != nil {
		irName = iranSrv.Name
	}
	if forSrv != nil {
		frName = forSrv.Name
	}
	_ = h.store.AddIncident(0, t.Name, "down", fmt.Sprintf("Tunnel %s appears disconnected (%s <-> %s) — auto-switch disabled (alert-only)", t.Name, irName, frName), 0)
	cfg := h.loadTelegramCfg()
	if cfg.Enabled && cfg.AlertTunnels && strings.TrimSpace(cfg.BotToken) != "" {
		msg := fmt.Sprintf(
			" <b>Tunnel Down Alert (No Auto-Restart)</b>\n\nTunnel: <code>%s</code> (#%d)\nRoute: %s ⇄ %s\nEngine: <code>%s:%s</code>\nAction: Manual review/restart required in panel.",
			tgEsc(t.Name), t.ID, tgEsc(irName), tgEsc(frName), tgEsc(strings.ToUpper(t.Engine)), tgEsc(t.Transport),
		)
		for cid := range parseAdminIDs(cfg.AdminIDs) {
			_ = h.tgSendMessage(cfg.BotToken, cid, msg, nil)
		}
	}
}

// ── Single-Protocol MSmart Tester (Manual New Tunnel Modal) ──────────────────
// Runs a completely isolated ephemeral MSmart benchmark for ONE chosen protocol
// between Iran and Foreign, then cleanly tears everything down without deploying.


const smartPingOnlyTcpPy = `import socket, sys, time

host, port = sys.argv[1], int(sys.argv[2])

def dial(tmo):
    try:
        return socket.create_connection((host, port), tmo)
    except Exception:
        if host == '127.0.0.1':
            return socket.create_connection(('::1', port), tmo)
        raise

ready_sock = None
last_err = ''
for _ in range(4):
    s = None
    try:
        s = dial(1.3)
        s.settimeout(1.3)
        try:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            pass
        s.sendall(b'P')
        if s.recv(1) == b'P':
            ready_sock = s
            break
        last_err = 'echo closed before reply (handshake or pool not ready)'
        try: s.close()
        except Exception: pass
    except Exception as e:
        last_err = str(e)[:120]
        if s is not None:
            try: s.close()
            except Exception: pass
    time.sleep(0.3)

if ready_sock is None:
    print('LOSS_PCT=100.0')
    print('WORK_ERR=' + (last_err or 'timeout'))
    sys.exit(0)

tries = 5
rtts = []
try:
    ready_sock.settimeout(2.5)
    for _ in range(tries):
        try:
            t0 = time.time()
            ready_sock.sendall(b'x')
            if not ready_sock.recv(1):
                break
            rtts.append((time.time() - t0) * 1000.0)
        except Exception:
            break
        time.sleep(0.03)
finally:
    try: ready_sock.close()
    except Exception: pass

loss = round(((tries - len(rtts)) / float(tries)) * 100.0, 1)
print(f'LOSS_PCT={loss:.1f}')
if rtts:
    avg_r = sum(rtts) / len(rtts)
    jit = sum(abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))) / max(1, len(rtts) - 1) if len(rtts) > 1 else 0.0
    print(f'RTT_MS={avg_r:.1f}')
    print(f'JITTER_MS={jit:.1f}')
`

const smartSpeedOnlyTcpPy = `import socket, sys, threading, time

host, port = sys.argv[1], int(sys.argv[2])
n_workers = int(sys.argv[3]) if len(sys.argv) > 3 else 3

def dial(tmo):
    try:
        return socket.create_connection((host, port), tmo)
    except Exception:
        if host == '127.0.0.1':
            return socket.create_connection(('::1', port), tmo)
        raise

total_steady = [0]
total_all = [0]
errs = []
lock = threading.Lock()
buf = b'x' * 65536
t_go = [0.0]
t_warm = [0.0]
t_end = [0.0]

def worker():
    sent_steady = 0
    sent_all = 0
    c = None
    try:
        c = dial(5.0)
        c.settimeout(5.0)
        try:
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            c.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1048576)
        except Exception:
            pass
        c.sendall(b'D')
        if c.recv(1) != b'A':
            raise Exception('drain ack failed')
        with lock:
            if t_go[0] == 0.0:
                now0 = time.time()
                t_go[0] = now0
                t_warm[0] = now0 + 1.2
                t_end[0] = now0 + 4.4
        c.settimeout(8.0)
        end_at = t_end[0]
        warm_at = t_warm[0]
        while True:
            now = time.time()
            if now >= end_at:
                break
            n = c.send(buf)
            if n <= 0:
                break
            sent_all += n
            if now >= warm_at:
                sent_steady += n
    except Exception as e:
        with lock:
            errs.append(str(e)[:120])
    finally:
        if c is not None:
            try: c.close()
            except Exception: pass
        with lock:
            total_steady[0] += sent_steady
            total_all[0] += sent_all

ts = [threading.Thread(target=worker) for _ in range(max(1, n_workers))]
for t in ts: t.start()
for t in ts: t.join()

now_end = time.time()
if total_steady[0] > 0 and t_warm[0] > 0:
    dt = max(0.6, min(now_end, t_end[0]) - t_warm[0])
    mbps = (total_steady[0] * 8.0) / (dt * 1e6)
elif total_all[0] > 0 and t_go[0] > 0:
    dt = max(0.4, min(now_end, t_end[0]) - t_go[0])
    mbps = (total_all[0] * 8.0) / (dt * 1e6)
else:
    mbps = 0.0

if mbps == 0.0 and errs:
    print('WORK_ERR=' + errs[0])
print(f'{mbps:.1f} Mbits/sec receiver')
`

type msmartSingleSession struct {
	iran         *db.Server
	foreign      *db.Server
	srvNode      *db.Server
	cliNode      *db.Server
	eng          string
	trans        string
	modeEff      string
	label        string
	dir          string
	targetHost   string
	candDataPort int
	isRawUDP     bool
	pingMs       float64
	jitterMs     float64
	lossPct      float64
	udpMbps      float64
	teardownCand string
	cleanupOnce  sync.Once
	timer        *time.Timer
}

func (h *Handler) cleanupMSmartSingleSession(sid string, s *msmartSingleSession) {
	if s == nil {
		return
	}
	s.cleanupOnce.Do(func() {
		if s.timer != nil {
			s.timer.Stop()
		}
		h.msmartSingleMu.Lock()
		delete(h.msmartSingleSess, sid)
		h.msmartSingleMu.Unlock()
		go func() {
			var cwg sync.WaitGroup
			cwg.Add(2)
			go func() { defer cwg.Done(); _ = h.runOnServer(s.iran, s.teardownCand, 12*time.Second) }()
			go func() { defer cwg.Done(); _ = h.runOnServer(s.foreign, s.teardownCand, 12*time.Second) }()
			cwg.Wait()
		}()
	})
}

func (h *Handler) handleMSmartSingleTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IranServerID    int64  `json:"iran_server_id"`
		ForeignServerID int64  `json:"foreign_server_id"`
		Engine          string `json:"engine"`
		Transport       string `json:"transport"`
		IPMode          string `json:"ip_mode"`
		TunnelPort      int    `json:"tunnel_port"`
		Phase           string `json:"phase"`
		SessionID       string `json:"session_id"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	phase := strings.ToLower(strings.TrimSpace(req.Phase))
	if phase == "speed" {
		sid := strings.TrimSpace(req.SessionID)
		h.msmartSingleMu.Lock()
		sess := h.msmartSingleSess[sid]
		if sess != nil {
			delete(h.msmartSingleSess, sid)
			if sess.timer != nil {
				sess.timer.Stop()
			}
		}
		h.msmartSingleMu.Unlock()
		if sess == nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "passed": false, "phase": "speed", "error": "test session expired"})
			return
		}
		defer h.cleanupMSmartSingleSession(sid, sess)

		mbps := sess.udpMbps
		if !sess.isRawUDP {
			workers := 5
			if strings.HasPrefix(sess.trans, "xhttp") || strings.HasPrefix(sess.trans, "quic") {
				workers = 3
			}
			spdCmd := "command -v python3 >/dev/null 2>&1 || { echo 'WORK_ERR=python3 not installed'; exit 0; }\n" +
				"python3 - " + sshclient.ShQuote(sess.targetHost) + " " + strconv.Itoa(sess.candDataPort) + " " + strconv.Itoa(workers) + " <<'PYEOF' 2>&1\n" +
				smartSpeedOnlyTcpPy + "PYEOF\n"
			sOut := h.runOnServer(sess.srvNode, spdCmd, 20*time.Second)
			mbps = parseIperfMbps(sOut.Output)
			if mbps == 0 {
				stRes := h.runOnServer(sess.cliNode, fmt.Sprintf("sleep 0.2; cat %s/sink_stats.txt 2>/dev/null || true", sess.dir), 5*time.Second)
				if m := sinkTcpRxRe.FindStringSubmatch(stRes.Output); len(m) == 2 {
					if rx, e := strconv.ParseInt(m[1], 10, 64); e == nil && rx > 0 {
						mbps = math.Round(((float64(rx)*8.0)/(2.0*1e6))*10) / 10
					}
				}
			}
		}

		resList := []BenchResult{{
			Engine:    sess.eng,
			Transport: sess.trans,
			IPMode:    sess.modeEff,
			Label:     sess.label,
			OK:        true,
			Mbps:      mbps,
			PingMs:    math.Round(sess.pingMs*10) / 10,
			JitterMs:  math.Round(sess.jitterMs*10) / 10,
			LossPct:   math.Round(sess.lossPct*10) / 10,
		}}
		rankBenchResults(resList, "balanced")
		r0 := resList[0]
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":        true,
			"passed":    true,
			"phase":     "speed",
			"label":     r0.Label,
			"ping_ms":   r0.PingMs,
			"jitter_ms": r0.JitterMs,
			"loss_pct":  r0.LossPct,
			"mbps":      r0.Mbps,
			"score":     r0.Score,
		})
		return
	}

	if req.IranServerID <= 0 || req.ForeignServerID <= 0 || req.IranServerID == req.ForeignServerID {
		fail(w, http.StatusBadRequest, "select two distinct servers (Iran & Foreign)")
		return
	}
	eng, _ := normalizeTunnelEngineAlias(req.Engine)
	switch eng {
	case "mpulse", "backpack", "eztunnel", "wattun", "backhaul", "rathole", "paqet", "gost", "gre", "ip6gre", "vxlan":
	default:
		fail(w, http.StatusBadRequest, "unsupported engine: "+eng)
		return
	}
	trans := strings.ToLower(strings.TrimSpace(req.Transport))
	if trans == "" {
		if eng == "backhaul" {
			trans = "tlsmux"
		} else if eng == "rathole" {
			trans = "tcp"
		} else if eng == "paqet" {
			trans = "kcp"
		} else if eng == "gost" {
			trans = "tls"
		} else if eng == "mpulse" {
			trans = "pulse-reality"
		} else if eng == "backpack" {
			trans = "stealth"
		} else if eng == "eztunnel" {
			trans = "reality"
		} else if eng == "wattun" {
			trans = "tcp"
		} else {
			trans = "raw"
		}
	}
	ipMode := strings.ToLower(strings.TrimSpace(req.IPMode))
	if ipMode == "" {
		if eng == "ip6gre" {
			ipMode = "v6"
		} else {
			ipMode = "v4"
		}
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

	isKernelCand := eng == "gre" || eng == "ip6gre" || eng == "ipip" || eng == "vxlan"
	isEphemDirect := eng == "backhaul" || eng == "rathole"
	isRawUDP := (eng == "backhaul" && trans == "udp") || (eng == "mpulse" && mpulseIsUDPOnly(trans)) || (eng == "backpack" && backpackIsUDPOnly(trans))
	isUDPCarrier := isRawUDP || trans == "kcp" || trans == "kcpmux" || trans == "quic" || trans == "quicmux" || eng == "paqet" ||
		(eng == "mpulse" && normalizeMPulseTransport(trans).UDPBased) ||
		(eng == "backpack" && backpackIsUDPBased(trans)) ||
		(eng == "eztunnel" && eztunnelIsUDPBased(trans))
	isTLSBased := trans == "tls" || trans == "tlsmux" || trans == "tls-mux" || trans == "ws" || trans == "wsmux" || trans == "wss" || trans == "wssmux" ||
		trans == "xhttps" || trans == "xhttpsmux" || trans == "reality" || trans == "realitymux" ||
		trans == "grpc" || trans == "quic" || trans == "quicmux" || trans == "failover" ||
		trans == "mwss" || trans == "mtls" || trans == "pulse-mtls" || trans == "pulse-reality" ||
		trans == "pulse-realitymux" || trans == "pulse-xhttps" || trans == "pulse-xhttpsmux" ||
		trans == "pulse-tls" || trans == "pulse-tlsmux" || trans == "pulse-grpc" || trans == "pulse-ws"

	label := strings.ToUpper(eng)
	if isEphemDirect || eng == "paqet" || eng == "gost" || eng == "mpulse" || eng == "backpack" || eng == "eztunnel" || eng == "wattun" {
		label += " " + strings.ToUpper(trans)
	}
	label += " (" + strings.ToUpper(ipMode) + ")"

	// Probe live global IPv6 when IPv6 / dual / mixed is requested
	modeEff := ipMode
	if (modeEff == "v6" || modeEff == "v64" || modeEff == "v46" || modeEff == "6to6" || modeEff == "dual" || eng == "ip6gre") && modeEff != "6to4" {
		var wg6 sync.WaitGroup
		var v6I, v6F string
		wg6.Add(2)
		go func() { defer wg6.Done(); v6I = h.probeServerGlobalIPv6(iran) }()
		go func() { defer wg6.Done(); v6F = h.probeServerGlobalIPv6(foreign) }()
		wg6.Wait()
		if v6I != "" {
			iran.IPv6 = v6I
		}
		if v6F != "" {
			foreign.IPv6 = v6F
		}
		irHasV6 := strings.Contains(iran.IPv6, ":") && iran.IPv6 != "N/A"
		frHasV6 := strings.Contains(foreign.IPv6, ":") && foreign.IPv6 != "N/A"
		if modeEff == "v6" || modeEff == "6to6" || eng == "ip6gre" {
			if !irHasV6 && !frHasV6 {
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "passed": false, "label": label, "error": "Neither Iran nor Foreign server has a routable IPv6 address"})
				return
			}
			if !irHasV6 || !frHasV6 {
				if isEphemDirect {
					if irHasV6 {
						modeEff = "v64"
					} else {
						modeEff = "v46"
					}
				} else if isKernelCand {
					missingSide := "Foreign"
					if !irHasV6 {
						missingSide = "Iran"
					}
					writeJSON(w, http.StatusOK, map[string]any{"ok": true, "passed": false, "label": label, "error": missingSide + " server has no routable IPv6"})
					return
				}
			}
		}
	}

	// Bidirectional TCP preflight for TCP userspace transports.
	// If the requested control port is already bound on either node (e.g. testing while
	// editing an active tunnel or using default :3080), fall back to a free ephemeral port.
	fixedCtrl := 0
	if req.TunnelPort >= 1 && req.TunnelPort <= 65535 {
		var bi, bf map[int]bool
		var bwg sync.WaitGroup
		bwg.Add(2)
		go func() { defer bwg.Done(); bi = h.benchBusyPorts(iran, req.TunnelPort) }()
		go func() { defer bwg.Done(); bf = h.benchBusyPorts(foreign, req.TunnelPort) }()
		bwg.Wait()
		if !bi[req.TunnelPort] && !bf[req.TunnelPort] {
			fixedCtrl = req.TunnelPort
		}
	}
	effCtrlPort := fixedCtrl
	useRevDial := false
	if isEphemDirect && !isUDPCarrier {
		ep := benchResolveEndpoint(iran, foreign, modeEff)
		pth := h.benchPreflight(iran, foreign, ep, fixedCtrl)
		if pth.state == benchPathFail && fixedCtrl == 0 {
			stdPorts := []int{443, 8443, 2053, 5201, 3080, 8080}
			busyIran := h.benchBusyPorts(iran, stdPorts...)
			for _, sp := range stdPorts {
				if busyIran[sp] {
					continue
				}
				if fb := h.benchPreflight(iran, foreign, ep, sp); fb.state == benchPathOK {
					pth = fb
					break
				}
			}
		}
		if pth.state == benchPathFail {
			revMode := modeEff
			if revMode == "v64" {
				revMode = "v46"
			} else if revMode == "v46" {
				revMode = "v64"
			}
			revEp := benchResolveEndpoint(foreign, iran, revMode)
			rpf := h.benchPreflight(foreign, iran, revEp, fixedCtrl)
			if rpf.state == benchPathOK {
				pth = benchPath{state: benchPathOK, port: rpf.port, revDial: true}
			}
		}
		if pth.state == benchPathFail {
			reason := pth.reason
			if reason == "" {
				reason = "TCP control path blocked between Iran and Foreign"
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "passed": false, "label": label, "error": reason})
			return
		}
		if pth.revDial {
			useRevDial = true
		}
		if pth.port > 0 {
			effCtrlPort = pth.port
		}
	}

	srvNode, cliNode := iran, foreign
	srvLabel, cliLabel := "Iran", "Foreign"
	effModeExec := modeEff
	if isEphemDirect && useRevDial {
		srvNode, cliNode = foreign, iran
		srvLabel, cliLabel = "Foreign", "Iran"
		if effModeExec == "v64" {
			effModeExec = "v46"
		} else if effModeExec == "v46" {
			effModeExec = "v64"
		}
	}

	usedPorts := map[int]bool{}
	needIranCtrl := !isEphemDirect || !useRevDial
	needForCtrl := !isEphemDirect || useRevDial
	candCtrlPort, candDataPort, perr := h.benchPickPorts(iran, foreign, usedPorts, effCtrlPort, needIranCtrl, needForCtrl)
	if perr != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "passed": false, "label": label, "error": perr.Error()})
		return
	}

	ephemTag := benchRandHex(3)
	ephemID := int64(benchIDBase + benchRandInt(1, 65000))
	ephemSub := fmt.Sprintf("10.%d.%d", benchRandInt(241, 249), benchRandInt(10, 240))
	ephemTok := "mt_" + benchRandHex(6)
	dir := "/tmp/mc-bench-" + ephemTag
	fwTag := "mc_bench_" + ephemTag
	mpIface := ""
	if eng == "mpulse" && mpulseIsKernelTransport(trans) {
		mpIface = mpulseIfaceName(ephemTok, ephemID, trans)
	}

	teardownCand := fmt.Sprintf(`for _pf in %[1]s/sink.pid %[1]s/tun.pid; do
  if [ -f "$_pf" ]; then
    _p=$(cat "$_pf" 2>/dev/null | tr -dc '0-9')
    if [ -n "$_p" ] && [ "$_p" -gt 1 ] && tr '\0' ' ' < "/proc/$_p/cmdline" 2>/dev/null | grep -qiE 'python|mpulse|backpack|eztunnel|wattun|bh|backhaul|rathole|gost|paqet'; then
      kill -9 "$_p" 2>/dev/null || true
    fi
  fi
done
rm -rf %[1]s 2>/dev/null || true
systemctl disable --now mcontrol-tun-%[2]d.service 2>/dev/null || true
[ -x /etc/mcontrol/tunnels/mcontrol-tun-%[2]d-stop.sh ] && /etc/mcontrol/tunnels/mcontrol-tun-%[2]d-stop.sh 2>/dev/null || true
rm -f /etc/systemd/system/mcontrol-tun-%[2]d.service /etc/mcontrol/tunnels/mcontrol-tun-%[2]d[.-]* /run/backpack/mcontrol-tun-%[2]d.bp.sock /run/mcontrol-ez-%[2]d.sock 2>/dev/null || true
ip link del mctun%[2]d 2>/dev/null || true
ip link del mcvip%[2]d 2>/dev/null || true
ip link del bp%[2]d 2>/dev/null || true
ip link del bpawg%[2]d 2>/dev/null || true
ip link del bpk%[2]d 2>/dev/null || true
ip link del ez%[2]d 2>/dev/null || true
ip tunnel del mctun%[2]d 2>/dev/null || true
ip link del sit_mctun%[2]d 2>/dev/null || true
ip tunnel del sit_mctun%[2]d 2>/dev/null || true
if [ -n "%[3]s" ]; then
  ip link del "%[3]s" 2>/dev/null || true
  ip tunnel del "%[3]s" 2>/dev/null || true
  ip -6 tunnel del "%[3]s" 2>/dev/null || true
  for tbl in nat mangle filter; do
    for ipt in iptables ip6tables; do
      command -v "$ipt" >/dev/null 2>&1 || continue
      if "$ipt"-save -t "$tbl" 2>/dev/null | grep -q "mpulse_%[3]s"; then
        "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -v "mpulse_%[3]s" | "$ipt"-restore -c -w 5 -T "$tbl" 2>/dev/null || "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -v "mpulse_%[3]s" | "$ipt"-restore -c -w 5 2>/dev/null || true
      fi
    done
  done
fi
(
  flock -w 3 200 2>/dev/null || true
  for tbl in nat raw mangle filter; do
    for ipt in iptables ip6tables; do
      command -v "$ipt" >/dev/null 2>&1 || continue
      if "$ipt"-save -t "$tbl" 2>/dev/null | grep -qE 'mc_tun_%[2]d([^0-9]|$)'; then
        "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE 'mc_tun_%[2]d([^0-9]|$)' | "$ipt"-restore -c -w 2 -T "$tbl" 2>/dev/null || "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE 'mc_tun_%[2]d([^0-9]|$)' | "$ipt"-restore -c -w 2 2>/dev/null || true
      fi
    done
  done
) 200>/run/mc-pt-ipt.lock
`, dir, ephemID, mpIface) + benchFwCloseScript(fwTag)

	doTeardown := func() {
		var cwg sync.WaitGroup
		cwg.Add(2)
		go func() { defer cwg.Done(); _ = h.runOnServer(iran, teardownCand, 25*time.Second) }()
		go func() { defer cwg.Done(); _ = h.runOnServer(foreign, teardownCand, 25*time.Second) }()
		cwg.Wait()
	}
	keepWarmForSpeed := false
	defer func() {
		if !keepWarmForSpeed {
			go doTeardown()
		}
	}()

	// STEP A: Start MSmart dual TCP+UDP benchSinkPy on cliNode FIRST
	srvSink := fmt.Sprintf(`command -v python3 >/dev/null 2>&1 || { echo "SINK_ERR=python3 missing on %[4]s"; exit 0; }
rm -rf %[1]s && mkdir -p %[1]s
cat <<'PYEOF' > %[1]s/sink.py
%[2]sPYEOF
setsid python3 %[1]s/sink.py %[3]d 65 %[1]s </dev/null >%[1]s/sink.log 2>&1 &
echo $! > %[1]s/sink.pid
sleep 0.25
echo "SINK_OK"`, dir, benchSinkPy, candDataPort, cliLabel)

	sinkRes := h.runOnServer(cliNode, srvSink, 10*time.Second)
	if strings.Contains(sinkRes.Output, "SINK_ERR=") || sinkRes.Err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "passed": false, "label": label, "error": "python3 missing or sink failed on " + cliLabel})
		return
	}

	// STEP B: Start ephemeral tunnel (userspace OR kernel/paqet)
	var rI, rF sshclient.Result
	if isEphemDirect {
		srvStart, cliStart := buildEphemeralUserspaceBench(ephemTag, eng, trans, effModeExec, ephemTok, candCtrlPort, candDataPort, srvNode, cliNode)
		rI = h.runOnServer(srvNode, srvStart, 18*time.Second)
		if rI.Err == nil {
			rF = h.runOnServer(cliNode, cliStart, 18*time.Second)
		}
	} else {
		transMode := trans
		if modeEff != "" && modeEff != "v4" {
			transMode = trans + "@" + modeEff
		}
		tun := &db.Tunnel{
			ID:         ephemID,
			Name:       "mtest-" + ephemTag,
			Engine:     eng,
			Transport:  transMode,
			TunnelPort: candCtrlPort,
			Token:      ephemTok,
			Forwarder:  "iptables",
			Subnet:     ephemSub,
		}
		iranDeploy, forDeploy := buildTunnelDeployScripts(tun, iran, foreign, []int{candDataPort}, h.panelInstanceID())
		uTmp := fmt.Sprintf("mcontrol-tun-%d.service", ephemID)
		for _, sp := range []*string{&iranDeploy, &forDeploy} {
			*sp = strings.ReplaceAll(*sp, "systemctl enable "+uTmp, "true")
			*sp = strings.ReplaceAll(*sp, tunnelKernelSysctlTuning, "true")
			*sp = strings.ReplaceAll(*sp, "sleep 1.4", "sleep 0.45")
			*sp = strings.ReplaceAll(*sp, "sleep 1.6", "sleep 0.6")
			*sp = strings.ReplaceAll(*sp, "flock -w 10 200", "flock -w 3 200")
			*sp = strings.ReplaceAll(*sp, "200>/run/mc-ipt.lock", "200>/run/mc-pt-ipt.lock")
		}
		fwOpen := benchFwOpenScript(candCtrlPort, fwTag, true)
		if tunnelBaseNeedsForeignFirst(eng, trans) {
			// Start Foreign direct listener FIRST so Iran entry forwarder connects cleanly
			rF = h.runOnServer(foreign, benchBasePrep+fwOpen+forDeploy, 16*time.Second)
			if rF.Err == nil {
				rI = h.runOnServer(iran, benchBasePrep+fwOpen+iranDeploy, 16*time.Second)
			}
		} else if tunnelBaseNeedsIranFirst(eng, trans) {
			rI = h.runOnServer(iran, benchBasePrep+fwOpen+iranDeploy, 16*time.Second)
			if rI.Err == nil {
				rF = h.runOnServer(foreign, benchBasePrep+fwOpen+forDeploy, 16*time.Second)
			}
		} else {
			var kwg sync.WaitGroup
			kwg.Add(2)
			go func() { defer kwg.Done(); rI = h.runOnServer(iran, benchBasePrep+fwOpen+iranDeploy, 16*time.Second) }()
			go func() { defer kwg.Done(); rF = h.runOnServer(foreign, benchBasePrep+fwOpen+forDeploy, 16*time.Second) }()
			kwg.Wait()
		}
	}

	if rI.Err != nil || rF.Err != nil {
		var errs []string
		if rI.Err != nil {
			errs = append(errs, cleanSmartSideErr(srvLabel, rI))
		}
		if rF.Err != nil {
			errs = append(errs, cleanSmartSideErr(cliLabel, rF))
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "passed": false, "label": label, "error": strings.Join(errs, " | ")})
		return
	}

	// STEP C: Wait for forwarded port + verify client didn't crash on handshake
	if isEphemDirect {
		ssFlag := "-tln"
		if isRawUDP {
			ssFlag = "-uln"
		}
		settle := "0.35"
		waitIters := "1 2 3 4 5 6 7 8"
		waitTimeout := 9 * time.Second
		if isTLSBased {
			settle = "0.8"
			waitIters = "1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16"
			waitTimeout = 13 * time.Second
		}
		waitEst := fmt.Sprintf(`if command -v ss >/dev/null 2>&1; then
  for _ in %[5]s; do
    if [ -f %[1]s/tun.pid ] && ! kill -0 "$(cat %[1]s/tun.pid 2>/dev/null)" 2>/dev/null; then break; fi
    ss %[2]s 2>/dev/null | awk 'NR>1{print $4}' | grep -Eq '(:|\.)%[3]d$' && break
    sleep 0.4
  done
fi
sleep %[4]s`, dir, ssFlag, candDataPort, settle, waitIters)
		_ = h.runOnServer(srvNode, waitEst, waitTimeout)

		chkCli := h.runOnServer(cliNode, fmt.Sprintf(`if [ -f %[1]s/tun.pid ] && ! kill -0 "$(cat %[1]s/tun.pid 2>/dev/null)" 2>/dev/null; then
  cat %[1]s/run.log 2>/dev/null || true
  exit 1
fi`, dir), 5*time.Second)
		if chkCli.Err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "passed": false, "label": label, "error": cleanSmartSideErr(cliLabel, chkCli)})
			return
		}
	} else {
		time.Sleep(1200 * time.Millisecond)
	}

	// STEP D: Run MSmart TCP or Raw UDP probe & throughput test
	targetHost := "127.0.0.1"
	if isKernelCand {
		targetHost = ephemSub + ".2"
	} else if eng == "mpulse" && mpulseIsKernelTransport(trans) {
		targetHost = mpulseFirstExitVIP(ephemTok, ephemID)
	} else if eng == "backpack" && normalizeBackPackTransport(trans).HasIface {
		_, targetHost = backpackTunnelIPs(ephemID, normalizeBackPackTransport(trans).Mode)
	} else if eng == "eztunnel" && normalizeEZTunnelTransport(trans).IsTun {
		_, targetHost = eztunnelTunIPs(ephemID)
	}
	var cliTest string
	if isRawUDP {
		cliTest = "command -v python3 >/dev/null 2>&1 || { echo 'WORK_ERR=python3 not installed'; exit 0; }\n" +
			"python3 - " + sshclient.ShQuote(targetHost) + " " + strconv.Itoa(candDataPort) + " <<'PYEOF' 2>&1\n" +
			benchClientUdpPy + "PYEOF\n"
	} else if phase == "ping" {
		cliTest = "command -v python3 >/dev/null 2>&1 || { echo 'WORK_ERR=python3 not installed'; exit 0; }\n" +
			"python3 - " + sshclient.ShQuote(targetHost) + " " + strconv.Itoa(candDataPort) + " <<'PYEOF' 2>&1\n" +
			smartPingOnlyTcpPy + "PYEOF\n"
	} else {
		workers := 5
		if strings.HasPrefix(trans, "xhttp") || strings.HasPrefix(trans, "quic") {
			workers = 3
		}
		cliTest = "command -v python3 >/dev/null 2>&1 || { echo 'WORK_ERR=python3 not installed'; exit 0; }\n" +
			"python3 - " + sshclient.ShQuote(targetHost) + " " + strconv.Itoa(candDataPort) + " " + strconv.Itoa(workers) + " <<'PYEOF' 2>&1\n" +
			smartClientTcpPy + "PYEOF\n"
	}

	tOut := h.runOnServer(srvNode, cliTest, 16*time.Second)
	mbps := parseIperfMbps(tOut.Output)
	pingMs, jitterMs, lossPct := 0.0, 0.0, 100.0
	if m := tcpPingRe.FindStringSubmatch(tOut.Output); len(m) == 2 {
		pingMs, _ = strconv.ParseFloat(m[1], 64)
	}
	if m := tcpJitterRe.FindStringSubmatch(tOut.Output); len(m) == 2 {
		jitterMs, _ = strconv.ParseFloat(m[1], 64)
	}
	if m := tcpLossRe.FindStringSubmatch(tOut.Output); len(m) == 2 {
		lossPct, _ = strconv.ParseFloat(m[1], 64)
	}

	if isRawUDP || (mbps == 0 && phase != "ping") {
		stRes := h.runOnServer(cliNode, fmt.Sprintf("sleep 0.2; cat %s/sink_stats.txt 2>/dev/null || true", dir), 5*time.Second)
		if isRawUDP {
			udpDur := 3.2
			if m := udpDurRe.FindStringSubmatch(tOut.Output); len(m) == 2 {
				if v, e := strconv.ParseFloat(m[1], 64); e == nil && v >= 0.5 {
					udpDur = v
				}
			}
			if m := sinkUdpRxRe.FindStringSubmatch(stRes.Output); len(m) == 2 {
				if rx, e := strconv.ParseInt(m[1], 10, 64); e == nil && rx > 0 {
					mbps = math.Round(((float64(rx)*8.0)/(udpDur*1e6))*10) / 10
				}
			}
		} else if mbps == 0 {
			if m := sinkTcpRxRe.FindStringSubmatch(stRes.Output); len(m) == 2 {
				if rx, e := strconv.ParseInt(m[1], 10, 64); e == nil && rx > 0 {
					mbps = math.Round(((float64(rx)*8.0)/(2.0*1e6))*10) / 10
				}
			}
		}
	}

	passed := mbps > 0 || (pingMs > 0 && lossPct < 100)
	if !passed {
		errMsg := "No end-to-end response"
		for _, ln := range strings.Split(tOut.Output, "\n") {
			if strings.HasPrefix(strings.TrimSpace(ln), "WORK_ERR=") {
				errMsg = strings.TrimPrefix(strings.TrimSpace(ln), "WORK_ERR=")
				break
			}
		}
		if isEphemDirect {
			clLog := h.runOnServer(cliNode, fmt.Sprintf("grep -iE 'error|fatal|panic|fail|refused|reset|eof|invalid|denied|handshake' %s/run.log 2>/dev/null | grep -vi 'established successfully' | tail -n 3 || true", dir), 4*time.Second)
			srLog := h.runOnServer(srvNode, fmt.Sprintf("grep -iE 'error|fatal|panic|fail|refused|reset|eof|invalid|denied|handshake' %s/run.log 2>/dev/null | grep -vi 'established successfully' | tail -n 2 || true", dir), 4*time.Second)
			var errParts []string
			if strings.TrimSpace(clLog.Output) != "" {
				errParts = append(errParts, cleanSmartSideErr(cliLabel, sshclient.Result{Output: clLog.Output}))
			}
			if strings.TrimSpace(srLog.Output) != "" {
				errParts = append(errParts, cleanSmartSideErr(srvLabel, sshclient.Result{Output: srLog.Output}))
			}
			if len(errParts) > 0 {
				errMsg = strings.Join(errParts, " | ")
			}
		} else if eng == "gost" || eng == "mpulse" || eng == "backpack" || eng == "eztunnel" || eng == "wattun" {
			uName := fmt.Sprintf("mcontrol-tun-%d.service", ephemID)
			sp := mpulseStatsPort(ephemID)
			var jIr, jFr, stIr, stFr sshclient.Result
			var dwg sync.WaitGroup
			dwg.Add(2)
			go func() {
				defer dwg.Done()
				jIr = h.runOnServer(iran, fmt.Sprintf("journalctl -u %s -n 6 --no-pager -o cat 2>/dev/null || true", uName), 3*time.Second)
				if eng == "mpulse" {
					stIr = h.runOnServer(iran, fmt.Sprintf("curl -fsS --max-time 1.5 http://127.0.0.1:%d/stats 2>/dev/null || true", sp), 3*time.Second)
				}
			}()
			go func() {
				defer dwg.Done()
				jFr = h.runOnServer(foreign, fmt.Sprintf("journalctl -u %s -n 6 --no-pager -o cat 2>/dev/null || true", uName), 3*time.Second)
				if eng == "mpulse" {
					stFr = h.runOnServer(foreign, fmt.Sprintf("curl -fsS --max-time 1.5 http://127.0.0.1:%d/stats 2>/dev/null || true", sp), 3*time.Second)
				}
			}()
			dwg.Wait()
			extractLastErr := func(raw string) string {
				var m struct {
					LastError string `json:"last_error"`
				}
				if json.Unmarshal([]byte(strings.TrimSpace(raw)), &m) == nil {
					return strings.TrimSpace(m.LastError)
				}
				return ""
			}
			hasRealErr := func(s string) bool {
				l := strings.ToLower(s)
				return strings.Contains(l, "error") || strings.Contains(l, "failed") || strings.Contains(l, "refused") || strings.Contains(l, "denied") || strings.Contains(l, "unauthorized") || strings.Contains(l, "invalid") || strings.Contains(l, "panic") || strings.Contains(l, "timeout")
			}
			if leFr := extractLastErr(stFr.Output); leFr != "" {
				errMsg = "Foreign MPulse: " + leFr
			} else if leIr := extractLastErr(stIr.Output); leIr != "" {
				errMsg = "Iran MPulse: " + leIr
			} else if dFr := cleanSmartSideErr("Foreign", jFr); hasRealErr(dFr) {
				errMsg = dFr
			} else if dIr := cleanSmartSideErr("Iran", jIr); hasRealErr(dIr) {
				errMsg = dIr
			} else if eng == "mpulse" && strings.Contains(stIr.Output, `"active_lanes":0`) {
				errMsg = fmt.Sprintf("MPulse started on both nodes, but peer did not connect on port %d (check firewall/ACL, guard key match, or clock skew)", candCtrlPort)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "passed": false, "label": label, "error": errMsg,
		})
		return
	}

	if phase == "ping" {
		h.msmartSingleMu.Lock()
		if h.msmartSingleSess == nil {
			h.msmartSingleSess = map[string]*msmartSingleSession{}
		}
		h.msmartSingleSeq++
		sid := fmt.Sprintf("ms-%d-%d", time.Now().UnixNano(), h.msmartSingleSeq)
		sess := &msmartSingleSession{
			iran:         iran,
			foreign:      foreign,
			srvNode:      srvNode,
			cliNode:      cliNode,
			eng:          eng,
			trans:        trans,
			modeEff:      modeEff,
			label:        label,
			dir:          dir,
			targetHost:   targetHost,
			candDataPort: candDataPort,
			isRawUDP:     isRawUDP,
			pingMs:       math.Round(pingMs*10) / 10,
			jitterMs:     math.Round(jitterMs*10) / 10,
			lossPct:      math.Round(lossPct*10) / 10,
			udpMbps:      mbps,
			teardownCand: teardownCand,
		}
		sess.timer = time.AfterFunc(45*time.Second, func() { h.cleanupMSmartSingleSession(sid, sess) })
		h.msmartSingleSess[sid] = sess
		h.msmartSingleMu.Unlock()
		keepWarmForSpeed = true
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"passed":     true,
			"phase":      "ping",
			"session_id": sid,
			"label":      label,
			"ping_ms":    sess.pingMs,
			"jitter_ms":  sess.jitterMs,
			"loss_pct":   sess.lossPct,
		})
		return
	}

	resList := []BenchResult{{
		Engine:    eng,
		Transport: trans,
		IPMode:    modeEff,
		Label:     label,
		OK:        true,
		Mbps:      mbps,
		PingMs:    math.Round(pingMs*10) / 10,
		JitterMs:  math.Round(jitterMs*10) / 10,
		LossPct:   math.Round(lossPct*10) / 10,
	}}
	rankBenchResults(resList, "balanced")
	r0 := resList[0]

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"passed":    true,
		"label":     r0.Label,
		"ping_ms":   r0.PingMs,
		"jitter_ms": r0.JitterMs,
		"loss_pct":  r0.LossPct,
		"mbps":      r0.Mbps,
		"score":     r0.Score,
	})
}

// quickProbeMSmartCandidate runs a fast, completely isolated MSmart end-to-end probe for ONE candidate
// protocol between iran & foreign (used by the Advanced Auto-Healer to find a working replacement quickly).
func (h *Handler) quickProbeMSmartCandidate(iran, foreign *db.Server, cand BenchCandidate) (bool, float64, float64) {
	if iran == nil || foreign == nil || h.isStopped() {
		return false, 0, 0
	}
	eng, _ := normalizeTunnelEngineAlias(cand.Engine)
	trans := strings.ToLower(strings.TrimSpace(cand.Transport))
	modeEff := strings.ToLower(strings.TrimSpace(cand.IPMode))
	if modeEff == "" {
		modeEff = "v4"
	}
	isKernelCand := eng == "gre" || eng == "ip6gre" || eng == "ipip" || eng == "vxlan"
	isEphemDirect := eng == "backhaul" || eng == "rathole"
	isRawUDP := (eng == "backhaul" && trans == "udp") || (eng == "mpulse" && mpulseIsUDPOnly(trans)) || (eng == "backpack" && backpackIsUDPOnly(trans))
	isTLSBased := trans == "tls" || trans == "tlsmux" || trans == "tls-mux" || trans == "ws" || trans == "wsmux" ||
		trans == "wss" || trans == "wssmux" || trans == "xhttps" || trans == "xhttpsmux" ||
		trans == "reality" || trans == "realitymux" || trans == "grpc" || trans == "grpcmux" ||
		trans == "mwss" || trans == "mtls" || trans == "pulse-mtls" || trans == "pulse-reality" ||
		trans == "pulse-realitymux" || trans == "pulse-xhttps" || trans == "pulse-xhttpsmux" ||
		trans == "pulse-tls" || trans == "pulse-tlsmux" || trans == "pulse-grpc" || trans == "pulse-ws"

	usedPorts := map[int]bool{}
	candCtrlPort, candDataPort, perr := h.benchPickPorts(iran, foreign, usedPorts, 0, true, true)
	if perr != nil {
		return false, 0, 0
	}

	ephemTag := benchRandHex(3)
	ephemID := int64(benchIDBase + benchRandInt(1, 65000))
	ephemSub := fmt.Sprintf("10.%d.%d", benchRandInt(241, 249), benchRandInt(10, 240))
	ephemTok := "mh_" + benchRandHex(6)
	dir := "/tmp/mc-bench-" + ephemTag
	fwTag := "mc_bench_" + ephemTag
	mpIface := ""
	if eng == "mpulse" && mpulseIsKernelTransport(trans) {
		mpIface = mpulseIfaceName(ephemTok, ephemID, trans)
	}

	teardownCand := fmt.Sprintf(`for _pf in %[1]s/sink.pid %[1]s/tun.pid; do
  if [ -f "$_pf" ]; then
    _p=$(cat "$_pf" 2>/dev/null | tr -dc '0-9')
    if [ -n "$_p" ] && [ "$_p" -gt 1 ] && tr '\0' ' ' < "/proc/$_p/cmdline" 2>/dev/null | grep -qiE 'python|mpulse|backpack|eztunnel|wattun|bh|backhaul|rathole|gost|paqet'; then
      kill -9 "$_p" 2>/dev/null || true
    fi
  fi
done
rm -rf %[1]s 2>/dev/null || true
systemctl disable --now mcontrol-tun-%[2]d.service 2>/dev/null || true
[ -x /etc/mcontrol/tunnels/mcontrol-tun-%[2]d-stop.sh ] && /etc/mcontrol/tunnels/mcontrol-tun-%[2]d-stop.sh 2>/dev/null || true
rm -f /etc/systemd/system/mcontrol-tun-%[2]d.service /etc/mcontrol/tunnels/mcontrol-tun-%[2]d[.-]* /run/backpack/mcontrol-tun-%[2]d.bp.sock /run/mcontrol-ez-%[2]d.sock 2>/dev/null || true
ip link del mctun%[2]d 2>/dev/null || true
ip link del mcvip%[2]d 2>/dev/null || true
ip link del bp%[2]d 2>/dev/null || true
ip link del bpawg%[2]d 2>/dev/null || true
ip link del bpk%[2]d 2>/dev/null || true
ip link del ez%[2]d 2>/dev/null || true
ip tunnel del mctun%[2]d 2>/dev/null || true
ip link del sit_mctun%[2]d 2>/dev/null || true
ip tunnel del sit_mctun%[2]d 2>/dev/null || true
if [ -n "%[3]s" ]; then
  ip link del "%[3]s" 2>/dev/null || true
  ip tunnel del "%[3]s" 2>/dev/null || true
  ip -6 tunnel del "%[3]s" 2>/dev/null || true
  for tbl in nat mangle filter; do
    for ipt in iptables ip6tables; do
      command -v "$ipt" >/dev/null 2>&1 || continue
      if "$ipt"-save -t "$tbl" 2>/dev/null | grep -q "mpulse_%[3]s"; then
        "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -v "mpulse_%[3]s" | "$ipt"-restore -c -w 5 -T "$tbl" 2>/dev/null || "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -v "mpulse_%[3]s" | "$ipt"-restore -c -w 5 2>/dev/null || true
      fi
    done
  done
fi
(
  flock -w 3 200 2>/dev/null || true
  for tbl in nat raw mangle filter; do
    for ipt in iptables ip6tables; do
      command -v "$ipt" >/dev/null 2>&1 || continue
      if "$ipt"-save -t "$tbl" 2>/dev/null | grep -qE 'mc_tun_%[2]d([^0-9]|$)'; then
        "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE 'mc_tun_%[2]d([^0-9]|$)' | "$ipt"-restore -c -w 2 -T "$tbl" 2>/dev/null || "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE 'mc_tun_%[2]d([^0-9]|$)' | "$ipt"-restore -c -w 2 2>/dev/null || true
      fi
    done
  done
) 200>/run/mc-pt-ipt.lock
`, dir, ephemID, mpIface) + benchFwCloseScript(fwTag)

	defer func() {
		var cwg sync.WaitGroup
		cwg.Add(2)
		go func() { defer cwg.Done(); _ = h.runOnServer(iran, teardownCand, 25*time.Second) }()
		go func() { defer cwg.Done(); _ = h.runOnServer(foreign, teardownCand, 25*time.Second) }()
		cwg.Wait()
	}()

	// Step A: Start dual-stack sink on Foreign
	srvSink := fmt.Sprintf(`command -v python3 >/dev/null 2>&1 || { echo "SINK_ERR=python3 missing"; exit 0; }
rm -rf %[1]s && mkdir -p %[1]s
cat <<'PYEOF' > %[1]s/sink.py
%[2]sPYEOF
setsid python3 %[1]s/sink.py %[3]d 35 %[1]s </dev/null >%[1]s/sink.log 2>&1 &
echo $! > %[1]s/sink.pid
sleep 0.25
echo "SINK_OK"`, dir, benchSinkPy, candDataPort)
	sinkRes := h.runOnServer(foreign, srvSink, 10*time.Second)
	if strings.Contains(sinkRes.Output, "SINK_ERR=") || sinkRes.Err != nil {
		return false, 0, 0
	}

	// Step B: Start ephemeral tunnel
	var rI, rF sshclient.Result
	if isEphemDirect {
		srvStart, cliStart := buildEphemeralUserspaceBench(ephemTag, eng, trans, modeEff, ephemTok, candCtrlPort, candDataPort, iran, foreign)
		rI = h.runOnServer(iran, srvStart, 18*time.Second)
		if rI.Err == nil {
			rF = h.runOnServer(foreign, cliStart, 18*time.Second)
		}
	} else {
		transMode := trans
		if modeEff != "" && modeEff != "v4" {
			transMode = trans + "@" + modeEff
		}
		tmpTun := &db.Tunnel{
			ID:         ephemID,
			Name:       "heal-" + ephemTag,
			Engine:     eng,
			Transport:  transMode,
			TunnelPort: candCtrlPort,
			Token:      ephemTok,
			Forwarder:  "iptables",
			Subnet:     ephemSub,
		}
		iranDeploy, forDeploy := buildTunnelDeployScripts(tmpTun, iran, foreign, []int{candDataPort}, h.panelInstanceID())
		fwOpen := benchFwOpenScript(candCtrlPort, fwTag, true)
		if tunnelBaseNeedsForeignFirst(eng, cand.Transport) {
			rF = h.runOnServer(foreign, benchBasePrep+fwOpen+forDeploy, 22*time.Second)
			if rF.Err == nil {
				rI = h.runOnServer(iran, benchBasePrep+fwOpen+iranDeploy, 22*time.Second)
			}
		} else if tunnelBaseNeedsIranFirst(eng, cand.Transport) {
			rI = h.runOnServer(iran, benchBasePrep+fwOpen+iranDeploy, 22*time.Second)
			if rI.Err == nil {
				rF = h.runOnServer(foreign, benchBasePrep+fwOpen+forDeploy, 22*time.Second)
			}
		} else {
			var kwg sync.WaitGroup
			kwg.Add(2)
			go func() { defer kwg.Done(); rI = h.runOnServer(iran, benchBasePrep+fwOpen+iranDeploy, 22*time.Second) }()
			go func() { defer kwg.Done(); rF = h.runOnServer(foreign, benchBasePrep+fwOpen+forDeploy, 22*time.Second) }()
			kwg.Wait()
		}
	}
	if rI.Err != nil || rF.Err != nil {
		return false, 0, 0
	}

	// Step C: Brief settle window
	if isEphemDirect {
		settle := "0.35"
		if isTLSBased {
			settle = "1.0"
		}
		waitEst := fmt.Sprintf(`if command -v ss >/dev/null 2>&1; then
  for _ in 1 2 3 4 5 6; do
    if [ -f %[1]s/tun.pid ] && ! kill -0 "$(cat %[1]s/tun.pid 2>/dev/null)" 2>/dev/null; then break; fi
    ss -tln 2>/dev/null | awk 'NR>1{print $4}' | grep -Eq '(:|\.)%[2]d$' && break
    sleep 0.35
  done
fi
sleep %[3]s`, dir, candDataPort, settle)
		_ = h.runOnServer(iran, waitEst, 8*time.Second)
	} else {
		time.Sleep(1100 * time.Millisecond)
	}

	// Step D: End-to-end RTT + throughput test
	targetHost := "127.0.0.1"
	if isKernelCand {
		targetHost = ephemSub + ".2"
	} else if eng == "mpulse" && mpulseIsKernelTransport(trans) {
		targetHost = mpulseFirstExitVIP(ephemTok, ephemID)
	} else if eng == "backpack" && normalizeBackPackTransport(trans).HasIface {
		_, targetHost = backpackTunnelIPs(ephemID, normalizeBackPackTransport(trans).Mode)
	} else if eng == "eztunnel" && normalizeEZTunnelTransport(trans).IsTun {
		_, targetHost = eztunnelTunIPs(ephemID)
	}
	var cliTest string
	if isRawUDP {
		cliTest = "command -v python3 >/dev/null 2>&1 || { echo 'WORK_ERR=python3 not installed'; exit 0; }\n" +
			"python3 - " + sshclient.ShQuote(targetHost) + " " + strconv.Itoa(candDataPort) + " <<'PYEOF' 2>&1\n" +
			benchClientUdpPy + "PYEOF\n"
	} else {
		workers := 3
		if strings.HasPrefix(trans, "xhttp") || strings.HasPrefix(trans, "quic") {
			workers = 2
		}
		cliTest = "command -v python3 >/dev/null 2>&1 || { echo 'WORK_ERR=python3 not installed'; exit 0; }\n" +
			"python3 - " + sshclient.ShQuote(targetHost) + " " + strconv.Itoa(candDataPort) + " " + strconv.Itoa(workers) + " <<'PYEOF' 2>&1\n" +
			smartClientTcpPy + "PYEOF\n"
	}
	tOut := h.runOnServer(iran, cliTest, 22*time.Second)
	mbps := parseIperfMbps(tOut.Output)
	pingMs, lossPct := 0.0, 100.0
	if m := tcpPingRe.FindStringSubmatch(tOut.Output); len(m) == 2 {
		pingMs, _ = strconv.ParseFloat(m[1], 64)
	}
	if m := tcpLossRe.FindStringSubmatch(tOut.Output); len(m) == 2 {
		lossPct, _ = strconv.ParseFloat(m[1], 64)
	}
	if isRawUDP || mbps == 0 {
		stRes := h.runOnServer(foreign, fmt.Sprintf("sleep 0.2; cat %s/sink_stats.txt 2>/dev/null || true", dir), 5*time.Second)
		if isRawUDP {
			udpDur := 3.2
			if m := udpDurRe.FindStringSubmatch(tOut.Output); len(m) == 2 {
				if v, e := strconv.ParseFloat(m[1], 64); e == nil && v >= 0.5 {
					udpDur = v
				}
			}
			if m := sinkUdpRxRe.FindStringSubmatch(stRes.Output); len(m) == 2 {
				if rx, e := strconv.ParseInt(m[1], 10, 64); e == nil && rx > 0 {
					mbps = math.Round(((float64(rx)*8.0)/(udpDur*1e6))*10) / 10
				}
			}
		} else if m := sinkTcpRxRe.FindStringSubmatch(stRes.Output); len(m) == 2 {
			if rx, e := strconv.ParseInt(m[1], 10, 64); e == nil && rx > 0 {
				mbps = math.Round(((float64(rx)*8.0)/(2.0*1e6))*10) / 10
			}
		}
	}
	ok := mbps > 0 || (pingMs > 0 && lossPct < 100)
	return ok, math.Round(mbps*10) / 10, math.Round(pingMs*10) / 10
}
