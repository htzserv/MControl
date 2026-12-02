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
	OK      bool    `json:"ok"`
	IP      string  `json:"ip"`
	Ms      float64 `json:"ms"`
	LossPct float64 `json:"loss_pct"`
	Error   string  `json:"error,omitempty"`
}

type SmartTunnelJob struct {
	Running         bool          `json:"running"`
	Done            bool          `json:"done"`
	Phase           string        `json:"phase"` // ping | test | apply | done | error
	Percent         int           `json:"percent"`
	Message         string        `json:"message"`
	Error           string        `json:"error,omitempty"`
	StartedAt       int64         `json:"started_at"`
	ElapsedSec      int           `json:"elapsed_sec"`
	IranID          int64         `json:"iran_id"`
	IranName        string        `json:"iran_name"`
	ForeignID       int64         `json:"foreign_id"`
	ForeignName     string        `json:"foreign_name"`
	Ports           string        `json:"ports"`
	SelectedStack   string        `json:"selected_stack"` // v4 | v6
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
	smartMu   sync.Mutex
	smartJob  = SmartTunnelJob{Candidates: []string{}, Results: []BenchResult{}}
	smartStop bool
)

var (
	smartPingAvgRe  = regexp.MustCompile(`(?:rtt|round-trip)[^=]+=\s*[0-9.]+/([0-9.]+)/`)
	smartPingTimeRe = regexp.MustCompile(`time=([0-9.]+)\s*ms`)
	smartPingLossRe = regexp.MustCompile(`([0-9.]+)%\s*packet loss`)
)

// Ultra-fast 2.0-second end-to-end TCP probe (5 quick RTT handshakes + 1.5s 2-stream burst)
// so 5 random tunnels complete cleanly in under 45 seconds total.
const smartFastClientTcpPy = `import socket, sys, threading, time

host = sys.argv[1]
port = int(sys.argv[2])

rtts = []
fails = 0
for _ in range(5):
    t0 = time.perf_counter()
    try:
        s = socket.create_connection((host, port), timeout=1.5)
        s.sendall(b"P")
        s.settimeout(1.5)
        r = s.recv(1)
        dt = (time.perf_counter() - t0) * 1000.0
        s.close()
        if r:
            rtts.append(dt)
        else:
            fails += 1
    except Exception:
        fails += 1

if not rtts:
    print("WORK_ERR=handshake failed")
    sys.exit(0)

rtts.sort()
avg_ms = sum(rtts) / len(rtts)
jitter = (max(rtts) - min(rtts)) if len(rtts) > 1 else 0.0
loss = (fails / 5.0) * 100.0

total = [0]
lock = threading.Lock()
payload = b"M" * 32768
stop_at = time.time() + 1.4

def worker():
    try:
        s = socket.create_connection((host, port), timeout=1.5)
        s.settimeout(1.2)
        sent = 0
        while time.time() < stop_at:
            s.sendall(payload)
            sent += len(payload)
        s.close()
        with lock:
            total[0] += sent
    except Exception:
        pass

t_start = time.perf_counter()
ts = [threading.Thread(target=worker) for _ in range(2)]
for t in ts: t.start()
for t in ts: t.join()
dur = max(0.2, time.perf_counter() - t_start)
mbps = round((total[0] * 8.0) / (dur * 1e6), 1)
print(f"TCP_PING_MS={avg_ms:.2f}")
print(f"TCP_JITTER_MS={jitter:.2f}")
print(f"TCP_LOSS_PCT={loss:.1f}")
print(f"FINAL_MBPS={mbps:.1f}")
`

func smartStopped() bool {
	smartMu.Lock()
	defer smartMu.Unlock()
	return smartStop
}

func (h *Handler) handleSmartTunnelStatus(w http.ResponseWriter, r *http.Request) {
	smartMu.Lock()
	cp := smartJob
	if cp.Running && cp.StartedAt > 0 {
		cp.ElapsedSec = int(time.Now().Unix() - cp.StartedAt)
	}
	smartMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": cp})
}

func (h *Handler) handleSmartTunnelStop(w http.ResponseWriter, r *http.Request) {
	smartMu.Lock()
	smartStop = true
	smartMu.Unlock()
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
		IranServerID    int64  `json:"iran_server_id"`
		ForeignServerID int64  `json:"foreign_server_id"`
		Ports           string `json:"ports"`
		Name            string `json:"name"`
		AutoSwitch      *bool  `json:"auto_switch"`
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

	smartMu.Lock()
	if smartJob.Running {
		smartMu.Unlock()
		fail(w, http.StatusConflict, "a Smart Tunnel job is already running")
		return
	}
	smartStop = false
	smartJob = SmartTunnelJob{
		Running:       true,
		Done:          false,
		Phase:         "ping",
		Percent:       4,
		Message:       "Resolving & pinging IPv4 / IPv6 from both sides...",
		StartedAt:     time.Now().Unix(),
		IranID:        iranSrv.ID,
		IranName:      iranSrv.Name,
		ForeignID:     forSrv.ID,
		ForeignName:   forSrv.Name,
		Ports:         normPorts,
		SelectedStack: "v4",
		TotalCount:    5,
		Candidates:    []string{},
		Results:       []BenchResult{},
	}
	smartMu.Unlock()

	autoSw := true
	if req.AutoSwitch != nil {
		autoSw = *req.AutoSwitch
	}
	go h.runSmartTunnelJob(iranSrv, forSrv, strings.TrimSpace(req.Name), normPorts, portList, autoSw)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) smartPingOne(from *db.Server, targetIP string, isV6 bool) SmartPingStat {
	targetIP = strings.TrimSpace(strings.Trim(targetIP, "[]"))
	if targetIP == "" || strings.EqualFold(targetIP, "N/A") {
		return SmartPingStat{OK: false, LossPct: 100, Error: "No IP"}
	}
	if isV6 && !strings.Contains(targetIP, ":") {
		return SmartPingStat{OK: false, LossPct: 100, Error: "No IPv6"}
	}
	flag := "-4"
	if isV6 {
		flag = "-6"
	}
	cmd := fmt.Sprintf("ping %s -c 3 -W 1 -i 0.2 %s 2>&1 || true", flag, sshclient.ShQuote(targetIP))
	res := h.runOnServer(from, cmd, 7*time.Second)
	out := res.Output
	st := SmartPingStat{IP: targetIP, LossPct: 100}
	if m := smartPingLossRe.FindStringSubmatch(out); len(m) == 2 {
		if v, e := strconv.ParseFloat(m[1], 64); e == nil {
			st.LossPct = v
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
	if st.Error == "" {
		st.Error = "Unreachable"
	}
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

func (h *Handler) runSmartTunnelJob(iran, foreign *db.Server, customName, normPorts string, portList []int, autoSwitch bool) {
	started := time.Now()
	finishErr := func(msg string) {
		smartMu.Lock()
		smartJob.Running = false
		smartJob.Done = true
		smartJob.Phase = "error"
		smartJob.Error = msg
		smartJob.Message = msg
		smartJob.ElapsedSec = int(time.Since(started).Seconds())
		smartMu.Unlock()
	}

	// ── PHASE 1: Bidirectional IPv4 & IPv6 Ping Preflight (0% -> 24%) ────────
	irV4 := strings.TrimSpace(iran.IPv4)
	if irV4 == "" || !isValidIPv4Addr(irV4) {
		irV4 = strings.TrimSpace(iran.Host)
	}
	frV4 := strings.TrimSpace(foreign.IPv4)
	if frV4 == "" || !isValidIPv4Addr(frV4) {
		frV4 = strings.TrimSpace(foreign.Host)
	}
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
	if strings.Contains(irV6, ":") {
		iran.IPv6 = irV6
	}
	if strings.Contains(frV6, ":") {
		foreign.IPv6 = frV6
	}

	smartMu.Lock()
	smartJob.Percent = 10
	smartJob.Message = "Pinging IPv4 & IPv6 from both Iran & Foreign servers..."
	smartMu.Unlock()

	var p4IF, p4FI, p6IF, p6FI SmartPingStat
	var pwg sync.WaitGroup
	pwg.Add(4)
	go func() { defer pwg.Done(); p4IF = h.smartPingOne(iran, frV4, false) }()
	go func() { defer pwg.Done(); p4FI = h.smartPingOne(foreign, irV4, false) }()
	go func() { defer pwg.Done(); p6IF = h.smartPingOne(iran, frV6, true) }()
	go func() { defer pwg.Done(); p6FI = h.smartPingOne(foreign, irV6, true) }()
	pwg.Wait()

	if smartStopped() {
		finishErr("Stopped by user")
		return
	}

	// Decide optimal IP stack (v4 vs v6) from bidirectional ping stats
	stack := "v4"
	v4Both := p4IF.OK && p4FI.OK
	v6Both := p6IF.OK && p6FI.OK
	if v6Both && p6IF.LossPct <= 34 && p6FI.LossPct <= 34 {
		v4Avg := (p4IF.Ms + p4FI.Ms) / 2.0
		v6Avg := (p6IF.Ms + p6FI.Ms) / 2.0
		if !v4Both || v6Avg <= v4Avg*1.12 {
			stack = "v6"
		}
	}

	// Build candidate pool and pick 5 random diverse transports
	hasRathole := strings.Contains(strings.ToLower(iran.InstalledTools), "rathole") &&
		strings.Contains(strings.ToLower(foreign.InstalledTools), "rathole")

	stackTag := "IPv4"
	if stack == "v6" {
		stackTag = "IPv6"
	}

	pool := []BenchCandidate{
		{Engine: "backhaul", Transport: "tlsmux", IPMode: stack, Label: "Backhaul TLSMUX (" + stackTag + ")"},
		{Engine: "backhaul", Transport: "tcpmux", IPMode: stack, Label: "Backhaul TCPMUX (" + stackTag + ")"},
		{Engine: "backhaul", Transport: "xhttpsmux", IPMode: stack, Label: "Backhaul XHTTPSMUX (" + stackTag + ")"},
		{Engine: "backhaul", Transport: "wssmux", IPMode: stack, Label: "Backhaul WSSMUX (" + stackTag + ")"},
		{Engine: "backhaul", Transport: "realitymux", IPMode: stack, Label: "Backhaul REALITYMUX (" + stackTag + ")"},
		{Engine: "backhaul", Transport: "grpcmux", IPMode: stack, Label: "Backhaul gRPCMUX (" + stackTag + ")"},
		{Engine: "backhaul", Transport: "obfsmux", IPMode: stack, Label: "Backhaul OBFSMUX (" + stackTag + ")"},
		{Engine: "backhaul", Transport: "tls", IPMode: stack, Label: "Backhaul TLS (" + stackTag + ")"},
		{Engine: "backhaul", Transport: "tcp", IPMode: stack, Label: "Backhaul TCP (" + stackTag + ")"},
		{Engine: "backhaul", Transport: "wsmux", IPMode: stack, Label: "Backhaul WSMUX (" + stackTag + ")"},
	}
	if hasRathole {
		pool = append(pool, BenchCandidate{Engine: "rathole", Transport: "tcp", IPMode: stack, Label: "Rathole TCP (" + stackTag + ")"})
	}
	smartShuffleCandidates(pool)
	cands := pool
	if len(cands) > 5 {
		cands = pool[:5]
	}

	candNames := make([]string, len(cands))
	for i, c := range cands {
		candNames[i] = c.Label
	}

	smartMu.Lock()
	smartJob.PingV4IrToFr = p4IF
	smartJob.PingV4FrToIr = p4FI
	smartJob.PingV6IrToFr = p6IF
	smartJob.PingV6FrToIr = p6FI
	smartJob.SelectedStack = stack
	smartJob.Phase = "test"
	smartJob.Percent = 24
	smartJob.Candidates = candNames
	smartJob.TotalCount = len(cands)
	smartJob.Message = fmt.Sprintf("Dual-stack ping complete (best: %s). Testing 5 random tunnels...", stackTag)
	smartMu.Unlock()

	// ── PHASE 2: Fast Benchmark of 5 Random Tunnels (24% -> 86%) ─────────────
	usedPorts := map[int]bool{}
	var results []BenchResult

	for idx, c := range cands {
		if smartStopped() {
			finishErr("Stopped by user")
			return
		}
		smartMu.Lock()
		smartJob.Percent = 24 + int(float64(idx)/float64(len(cands))*60.0)
		smartJob.Message = fmt.Sprintf("Testing %d/%d: %s...", idx+1, len(cands), c.Label)
		smartJob.ElapsedSec = int(time.Since(started).Seconds())
		smartMu.Unlock()

		res := BenchResult{
			Engine:    c.Engine,
			Transport: c.Transport,
			IPMode:    c.IPMode,
			Underlay:  "ip",
			Label:     c.Label,
			LossPct:   100,
		}

		tag := benchRandHex(4)
		dir := "/tmp/mc-bench-" + tag
		fwTag := "mc_bench_" + tag
		tok := "st_" + benchRandHex(6)

		ctrlPort, dataPort, perr := h.benchPickPorts(iran, foreign, usedPorts, 0, true, false)
		if perr != nil {
			res.Error = "Port allocation failed"
			results = append(results, res)
			rankBenchResults(results, "balanced")
			smartMu.Lock()
			smartJob.Results = append([]BenchResult(nil), results...)
			smartJob.DoneCount = len(results)
			smartMu.Unlock()
			continue
		}

		teardown := fmt.Sprintf(`if [ -f %[1]s/sink.pid ]; then kill -9 "$(cat %[1]s/sink.pid 2>/dev/null)" 2>/dev/null || true; fi
if [ -f %[1]s/tun.pid ]; then kill -9 "$(cat %[1]s/tun.pid 2>/dev/null)" 2>/dev/null || true; fi
rm -rf %[1]s 2>/dev/null || true
%[2]s`, dir, benchFwCloseScript(fwTag))

		doClean := func() {
			var cwg sync.WaitGroup
			cwg.Add(2)
			go func() { defer cwg.Done(); _ = h.runOnServer(iran, teardown, 8*time.Second) }()
			go func() { defer cwg.Done(); _ = h.runOnServer(foreign, teardown, 8*time.Second) }()
			cwg.Wait()
		}

		// Launch sink on Foreign + start listener on Iran concurrently!
		sinkCmd := fmt.Sprintf(`command -v python3 >/dev/null 2>&1 || { echo "SINK_ERR=python3 missing"; exit 1; }
rm -rf %[1]s && mkdir -p %[1]s
cat <<'PYEOF' > %[1]s/sink.py
%[2]sPYEOF
nohup python3 %[1]s/sink.py %[3]d 25 %[1]s </dev/null >%[1]s/sink.log 2>&1 &
echo $! > %[1]s/sink.pid
sleep 0.25`, dir, benchSinkPy, dataPort)

		srvStart, cliStart := buildEphemeralUserspaceBench(tag, c.Engine, c.Transport, c.IPMode, tok, ctrlPort, dataPort, iran, foreign)

		var rSink, rIr sshclient.Result
		var swg sync.WaitGroup
		swg.Add(2)
		go func() { defer swg.Done(); rSink = h.runOnServer(foreign, sinkCmd, 10*time.Second) }()
		go func() { defer swg.Done(); rIr = h.runOnServer(iran, srvStart, 12*time.Second) }()
		swg.Wait()

		if rSink.Err != nil || rIr.Err != nil {
			doClean()
			res.Error = "Tunnel listener failed"
			if rIr.Err != nil {
				res.Error = formatTunnelSideErr("Iran", rIr)
			}
			results = append(results, res)
			rankBenchResults(results, "balanced")
			smartMu.Lock()
			smartJob.Results = append([]BenchResult(nil), results...)
			smartJob.DoneCount = len(results)
			smartMu.Unlock()
			continue
		}

		rFr := h.runOnServer(foreign, cliStart, 12*time.Second)
		if rFr.Err != nil {
			doClean()
			res.Error = formatTunnelSideErr("Foreign", rFr)
			results = append(results, res)
			rankBenchResults(results, "balanced")
			smartMu.Lock()
			smartJob.Results = append([]BenchResult(nil), results...)
			smartJob.DoneCount = len(results)
			smartMu.Unlock()
			continue
		}

		// Brief wait for forwarded port on Iran (max 3.5s) + fast 2.0s TCP probe
		waitAndTest := fmt.Sprintf(`if command -v ss >/dev/null 2>&1; then
  for _ in 1 2 3 4 5 6 7 8; do
    ss -tln 2>/dev/null | awk 'NR>1{print $4}' | grep -Eq '(:|\.)%d$' && break
    sleep 0.35
  done
fi
sleep 0.2
python3 - 127.0.0.1 %d <<'PYEOF' 2>&1
%sPYEOF
`, dataPort, dataPort, smartFastClientTcpPy)

		tOut := h.runOnServer(iran, waitAndTest, 12*time.Second)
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
		if mbps == 0 {
			stRes := h.runOnServer(foreign, fmt.Sprintf("cat %s/sink_stats.txt 2>/dev/null || true", dir), 4*time.Second)
			if m := sinkTcpRxRe.FindStringSubmatch(stRes.Output); len(m) == 2 {
				if rx, e := strconv.ParseInt(m[1], 10, 64); e == nil && rx > 0 {
					mbps = math.Round(((float64(rx)*8.0)/(1.5*1e6))*10) / 10
				}
			}
		}

		doClean()

		if pingMs > 0 || mbps > 0 {
			res.OK = true
			res.PingMs = math.Round(pingMs*10) / 10
			res.JitterMs = math.Round(jitterMs*10) / 10
			res.LossPct = math.Round(lossPct*10) / 10
			res.SpeedMbps = mbps
		} else {
			res.OK = false
			res.Error = "No end-to-end response"
		}

		results = append(results, res)
		rankBenchResults(results, "balanced")
		smartMu.Lock()
		smartJob.Results = append([]BenchResult(nil), results...)
		smartJob.DoneCount = len(results)
		smartJob.Percent = 24 + int(float64(len(results))/float64(len(cands))*62.0)
		smartJob.ElapsedSec = int(time.Since(started).Seconds())
		smartMu.Unlock()
	}

	if smartStopped() {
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
		finishErr("None of the 5 tested tunnels established a connection — check firewall or server prerequisites")
		return
	}

	// ── PHASE 3: Auto-Apply Optimal Winning Tunnel (86% -> 100%) ─────────────
	smartMu.Lock()
	smartJob.Phase = "apply"
	smartJob.Percent = 90
	smartJob.Winner = winner
	smartJob.Message = fmt.Sprintf("Applying optimal tunnel: %s...", winner.Label)
	smartJob.ElapsedSec = int(time.Since(started).Seconds())
	smartMu.Unlock()

	applyPort, _, perr := h.benchPickPorts(iran, foreign, usedPorts, 0, true, false)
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
	if winner.IPMode == "v6" && !strings.Contains(transportVal, "@") {
		transportVal = transportVal + "@v6"
	}
	extraBytes, _ := json.Marshal(backhaulExtraOpts{Preset: "balanced"})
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
		Forwarder:       "internal",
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

	iranCmd, forCmd := buildTunnelDeployScripts(tun, iran, foreign, portList)
	var dwg sync.WaitGroup
	var resIran, resFor sshclient.Result
	dwg.Add(2)
	go func() { defer dwg.Done(); resIran = h.runOnServer(iran, iranCmd, 45*time.Second) }()
	go func() { defer dwg.Done(); resFor = h.runOnServer(foreign, forCmd, 45*time.Second) }()
	dwg.Wait()

	if resIran.Err != nil || resFor.Err != nil {
		var errs []string
		if resIran.Err != nil {
			errs = append(errs, formatTunnelSideErr("Iran", resIran))
		}
		if resFor.Err != nil {
			errs = append(errs, formatTunnelSideErr("Foreign", resFor))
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

	smartMu.Lock()
	smartJob.Running = false
	smartJob.Done = true
	smartJob.Phase = "done"
	smartJob.Percent = 100
	smartJob.AppliedTunnelID = tid
	smartJob.AppliedName = tun.Name
	smartJob.AppliedPort = applyPort
	smartJob.Message = fmt.Sprintf("✔ Optimal tunnel (%s) applied & active!", winner.Label)
	smartJob.ElapsedSec = int(time.Since(started).Seconds())
	smartMu.Unlock()
}

// ── Compact Pair-Ping Handler for New Tunnel Modal ───────────────────────────
// Pings IPv4 from both sides, and ONLY pings IPv6 if BOTH servers have IPv6!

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

	irV4 := strings.TrimSpace(iran.IPv4)
	if irV4 == "" || !isValidIPv4Addr(irV4) {
		irV4 = strings.TrimSpace(iran.Host)
	}
	frV4 := strings.TrimSpace(foreign.IPv4)
	if frV4 == "" || !isValidIPv4Addr(frV4) {
		frV4 = strings.TrimSpace(foreign.Host)
	}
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

	hasIrV6 := strings.Contains(irV6, ":")
	hasFrV6 := strings.Contains(frV6, ":")
	bothV6 := hasIrV6 && hasFrV6

	var p4IF, p4FI, p6IF, p6FI SmartPingStat
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); p4IF = h.smartPingOne(iran, frV4, false) }()
	go func() { defer wg.Done(); p4FI = h.smartPingOne(foreign, irV4, false) }()

	// STRICT RULE: If either server lacks IPv6, do NOT run IPv6 ping on the second server!
	v6Reason := ""
	if bothV6 {
		wg.Add(2)
		go func() { defer wg.Done(); p6IF = h.smartPingOne(iran, frV6, true) }()
		go func() { defer wg.Done(); p6FI = h.smartPingOne(foreign, irV6, true) }()
	} else {
		if !hasIrV6 && !hasFrV6 {
			v6Reason = "Neither server has IPv6"
		} else if !hasIrV6 {
			v6Reason = iran.Name + " has no IPv6 (skipped)"
		} else {
			v6Reason = foreign.Name + " has no IPv6 (skipped)"
		}
	}
	wg.Wait()

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"ipv6_tested":  bothV6,
		"ipv6_reason":  v6Reason,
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

// checkSmartAutoSwitch is called by StartTunnelWatchdog when a tunnel is detected unhealthy or healthy.
func (h *Handler) checkSmartAutoSwitch(t db.Tunnel, iranSrv, forSrv *db.Server, healthy bool) {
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
	shouldSwitch := p.FailStreak >= 2 && (now-p.LastSwitchAt) >= 180
	if !shouldSwitch {
		m[key] = p
		h.saveSmartFailoverMapLocked(m)
		smartFailoverMu.Unlock()
		return
	}
	nextIdx := (p.CurrentIdx + 1) % len(p.Candidates)
	prevLabel := ""
	if p.CurrentIdx >= 0 && p.CurrentIdx < len(p.Candidates) {
		prevLabel = p.Candidates[p.CurrentIdx].Label
	}
	nextCand := p.Candidates[nextIdx]
	p.CurrentIdx = nextIdx
	p.FailStreak = 0
	p.LastSwitchAt = now
	p.SwitchCount++
	m[key] = p
	h.saveSmartFailoverMapLocked(m)
	smartFailoverMu.Unlock()

	if iranSrv == nil || forSrv == nil {
		return
	}
	_, portList, err := normalizePorts(t.Ports)
	if err != nil || len(portList) == 0 {
		return
	}
	newTransport := nextCand.Transport
	if nextCand.IPMode == "v6" && !strings.Contains(newTransport, "@") {
		newTransport += "@v6"
	}
	updated := t
	updated.Engine = nextCand.Engine
	updated.Transport = newTransport
	if err := h.store.UpdateTunnelEngineTransport(updated.ID, updated.Engine, updated.Transport); err != nil {
		return
	}
	iranCmd, forCmd := buildTunnelDeployScripts(&updated, iranSrv, forSrv, portList)
	var wg sync.WaitGroup
	var rIr, rFr sshclient.Result
	wg.Add(2)
	go func() { defer wg.Done(); rIr = h.runOnServer(iranSrv, iranCmd, 45*time.Second) }()
	go func() { defer wg.Done(); rFr = h.runOnServer(forSrv, forCmd, 45*time.Second) }()
	wg.Wait()

	statusTxt := "Active"
	if rIr.Err != nil || rFr.Err != nil {
		statusTxt = "Deploy Warning"
	}
	log.Printf("[smart-autofailover] tunnel #%d (%s) auto-switched %s -> %s (%s)",
		t.ID, t.Name, prevLabel, nextCand.Label, statusTxt)

	// Send Telegram alert if bot & tunnel alerts are enabled
	cfg := h.loadTelegramCfg()
	if cfg.Enabled && cfg.AlertTunnels && strings.TrimSpace(cfg.BotToken) != "" {
		msg := fmt.Sprintf(
			"🔄 <b>Smart Tunnel Auto-Switch</b>\n\nTunnel: <code>%s</code> (#%d)\nRoute: %s ⇄ %s\nFrom: <code>%s</code>\nTo: <b><code>%s</code></b>\nStatus: %s",
			tgEsc(t.Name), t.ID, tgEsc(iranSrv.Name), tgEsc(forSrv.Name),
			tgEsc(prevLabel), tgEsc(nextCand.Label), tgEsc(statusTxt),
		)
		for cid := range parseAdminIDs(cfg.AdminIDs) {
			_ = h.tgSendMessage(cfg.BotToken, cid, msg, nil)
		}
	}
}
