package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/htzserv/MControl/internal/db"
	"github.com/htzserv/MControl/internal/sshclient"
)

// ═════════════════════════════════════════════════════════════════════════════
// MSmart v2 — Clean-Room Ephemeral Tunnel Benchmark Engine
//   • Sink-first launch (TCP + UDP echo/drain + server-side byte verification)
//   • Smart multi-attempt readiness probe (high-RTT / uTLS / H2 / gRPC safe)
//   • Isolated 6-digit sandbox IDs (900001..965000) & ports below ephemeral range
//   • Universal firewall open/close across iptables, ip6tables, ufw, firewalld,
//     and ALL nftables hook-input chains
//   • Bidirectional non-blocking preflight with auto standard-port fallback &
//     auto IR->FR reverse-dial mode when Foreign->Iran ingress is firewalled
//   • Truthful error diagnostics (WORK_ERR always surfaced; [INFO] never masks it)
// ═════════════════════════════════════════════════════════════════════════════

type BenchCandidate struct {
	Engine    string `json:"engine"`
	Transport string `json:"transport"`
	IPMode    string `json:"ip_mode"`
	Underlay  string `json:"underlay"` // always "ip"
	Label     string `json:"label"`
}

type BenchResult struct {
	Rank      int     `json:"rank"`
	Engine    string  `json:"engine"`
	Transport string  `json:"transport"`
	IPMode    string  `json:"ip_mode"`
	Underlay  string  `json:"underlay"`
	Label     string  `json:"label"`
	OK        bool    `json:"ok"`
	Mbps      float64 `json:"mbps"`
	PingMs    float64 `json:"ping_ms"`
	JitterMs  float64 `json:"jitter_ms"`
	LossPct   float64 `json:"loss_pct"`
	Score     int     `json:"score"`
	Details   string  `json:"details"`
	Error     string  `json:"error,omitempty"`
}

type BenchJob struct {
	Running         bool          `json:"running"`
	Done            bool          `json:"done"`
	Stopped         bool          `json:"stopped"`
	IranServerID    int64         `json:"iran_server_id"`
	ForeignServerID int64         `json:"foreign_server_id"`
	IranName        string        `json:"iran_name"`
	ForeignName     string        `json:"foreign_name"`
	Profile         string        `json:"profile"`
	Current         string        `json:"current"`
	Percent         int           `json:"percent"`
	DoneCount       int           `json:"done_count"`
	TotalCount      int           `json:"total_count"`
	Logs            []string      `json:"logs"`
	Results         []BenchResult `json:"results"`
}

const (
	benchIDBase = 900000 // 900001..965000 (never overlaps real tunnel IDs; sit_mctun965000 = 15 chars <= IFNAMSIZ)
	benchCtrlLo = 20000
	benchCtrlHi = 27999
	benchDataLo = 28000
	benchDataHi = 32500
)

const (
	benchPathUnknown = 0
	benchPathOK      = 1
	benchPathFail    = 2
)

type benchPath struct {
	state   int
	port    int
	revDial bool // true when Foreign->Iran is blocked by provider/NAT, but Iran->Foreign IS open
	reason  string
}

type benchEndpoint struct {
	addr string // target address dialer connects to
	bind string // wildcard address listener binds ("0.0.0.0" or "[::]")
	prep string // sysctl prep (always enables dual-stack bindv6only=0)
	wire string // "IPv4" or "IPv6"
}

// Always set bindv6only=0 so Go's net.Listen("tcp", ":port") dual-stack sockets accept 127.0.0.1 cleanly.
const benchBasePrep = "sysctl -w net.ipv6.bindv6only=0 >/dev/null 2>&1 || true\n"
const benchDualStackPrep = "sysctl -w net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv6.bindv6only=0 >/dev/null 2>&1 || true\n"

var (
	iperfMbpsRe  = regexp.MustCompile(`([0-9]+(?:\.[0-9]+)?)\s+(G|M|K)bits/sec`)
	tcpPingRe    = regexp.MustCompile(`RTT_MS=([0-9]+(?:\.[0-9]+)?)`)
	tcpJitterRe  = regexp.MustCompile(`JITTER_MS=([0-9]+(?:\.[0-9]+)?)`)
	tcpLossRe    = regexp.MustCompile(`LOSS_PCT=([0-9]+(?:\.[0-9]+)?)`)
	udpDurRe     = regexp.MustCompile(`UDP_DUR=([0-9]+(?:\.[0-9]+)?)`)
	sinkTcpRxRe  = regexp.MustCompile(`TCP_RX=([0-9]+)`)
	sinkUdpRxRe  = regexp.MustCompile(`UDP_RX=([0-9]+)`)
	ansiEscapeRe = regexp.MustCompile("\x1b\\[[0-9;]*[A-Za-z]")
)

func stripANSI(s string) string {
	return strings.TrimSpace(ansiEscapeRe.ReplaceAllString(s, ""))
}

func benchRandHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func benchRandInt(minV, maxV int) int {
	if maxV <= minV {
		return minV
	}
	b := make([]byte, 2)
	_, _ = rand.Read(b)
	v := int(b[0])<<8 | int(b[1])
	return minV + (v % (maxV - minV + 1))
}

func parseIperfMbps(out string) float64 {
	var best float64
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "receiver") || strings.Contains(line, "SUM") {
			if m := iperfMbpsRe.FindStringSubmatch(line); len(m) == 3 {
				v, _ := strconv.ParseFloat(m[1], 64)
				switch m[2] {
				case "G":
					v *= 1000
				case "K":
					v /= 1000
				}
				if v > best {
					best = v
				}
			}
		}
	}
	if best == 0 {
		for _, m := range iperfMbpsRe.FindAllStringSubmatch(out, -1) {
			v, _ := strconv.ParseFloat(m[1], 64)
			if m[2] == "G" {
				v *= 1000
			} else if m[2] == "K" {
				v /= 1000
			}
			if v > best {
				best = v
			}
		}
	}
	return math.Round(best*10) / 10
}

// ── Sandbox Wipe & Universal Firewall Management ─────────────────────────────

const deepWipeBenchScript = `for pf in /run/mc_bench_sink.pid /tmp/mc-bench-*/*.pid; do
  [ -f "$pf" ] || continue
  _p=$(cat "$pf" 2>/dev/null | tr -dc '0-9')
  if [ -n "$_p" ] && [ "$_p" -gt 1 ] && tr '\0' ' ' < "/proc/$_p/cmdline" 2>/dev/null | grep -qiE 'python|mpulse|backpack|eztunnel|wattun|bh|backhaul|rathole|gost|paqet'; then
    kill -9 "$_p" 2>/dev/null || true
  fi
done
rm -rf /tmp/mc-bench-* /tmp/mc_bench_sink.py /run/mc_bench_sink.pid 2>/dev/null || true
for u in /etc/systemd/system/mcontrol-tun-9[0-9][0-9][0-9][0-9][0-9].service; do
  [ -f "$u" ] || continue
  bn=$(basename "$u")
  systemctl disable --now "$bn" 2>/dev/null || true
  rm -f "$u" "/etc/mcontrol/tunnels/${bn%.service}"[.-]* 2>/dev/null || true
done
for dev in $(ip -o link show 2>/dev/null | awk -F': ' '{sub(/@.*/,"",$2); if($2 ~ /^(mctun9[0-9][0-9][0-9][0-9][0-9]|sit_mctun9[0-9][0-9][0-9][0-9][0-9]|mcb[a-z0-9]+|sit_mcb[a-z0-9]+)$/) print $2}'); do
  ip link del "$dev" 2>/dev/null || true
  ip tunnel del "$dev" 2>/dev/null || true
done
for ipt in iptables ip6tables; do
  command -v "$ipt" >/dev/null 2>&1 || continue
  "$ipt" -w 5 -S INPUT 2>/dev/null | grep -F -- 'mc_bench_' | sed 's/^-A /-D /' | while IFS= read -r rule; do
    eval "$ipt -w 5 $rule" 2>/dev/null || true
  done
done
if command -v nft >/dev/null 2>&1; then
  nft -a list ruleset 2>/dev/null | awk '
    /^table / { fam=$2; tbl=$3 }
    /^[[:space:]]+chain / { ch=$2 }
    /mc_bench_/ && /# handle [0-9]+/ {
      for(i=1;i<=NF;i++) if($i=="handle") { print fam, tbl, ch, $(i+1); break }
    }
  ' | while read -r fam tbl ch hdl; do
    [ -n "$hdl" ] && nft delete rule "$fam" "$tbl" "$ch" handle "$hdl" 2>/dev/null || true
  done
fi
if [ -f /run/mc_bench_fw.list ]; then
  while read -r kind spec _; do
    case "$kind" in
      ufw) ufw --force delete allow "$spec" >/dev/null 2>&1 || true ;;
      fwd) firewall-cmd --remove-port="$spec" >/dev/null 2>&1 || true ;;
    esac
  done < /run/mc_bench_fw.list
  rm -f /run/mc_bench_fw.list /run/mc_bench_fw.list.tmp 2>/dev/null || true
fi
(
  flock -w 10 200 2>/dev/null || true
  for tbl in nat raw mangle filter; do
    for ipt in iptables ip6tables; do
      command -v "$ipt" >/dev/null 2>&1 || continue
      if "$ipt"-save -t "$tbl" 2>/dev/null | grep -qE 'mc_tun_9[0-9][0-9][0-9][0-9][0-9]([^0-9]|$)'; then
        "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE 'mc_tun_9[0-9][0-9][0-9][0-9][0-9]([^0-9]|$)' | "$ipt"-restore -c -w 5 -T "$tbl" 2>/dev/null || "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE 'mc_tun_9[0-9][0-9][0-9][0-9][0-9]([^0-9]|$)' | "$ipt"-restore -c -w 5 2>/dev/null || true
      fi
    done
  done
) 200>/run/mc-ipt.lock
ip route flush cache 2>/dev/null || true
systemctl daemon-reload 2>/dev/null || true`

func benchFwOpenScript(port int, tag string, kernel bool) string {
	s := fmt.Sprintf(`for ipt in iptables ip6tables; do
  command -v "$ipt" >/dev/null 2>&1 || continue
  "$ipt" -w 5 -I INPUT 1 -p tcp --dport %[1]d -m comment --comment %[2]s -j ACCEPT 2>/dev/null || true
  "$ipt" -w 5 -I INPUT 1 -p udp --dport %[1]d -m comment --comment %[2]s -j ACCEPT 2>/dev/null || true
done
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi '^Status: active'; then
  for pr in tcp udp; do
    if ! ufw status 2>/dev/null | grep -qE "^%[1]d/$pr[[:space:]]+ALLOW"; then
      ufw allow %[1]d/$pr >/dev/null 2>&1 && echo "ufw %[1]d/$pr %[2]s" >> /run/mc_bench_fw.list || true
    fi
  done
fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  for pr in tcp udp; do
    if ! firewall-cmd --query-port=%[1]d/$pr >/dev/null 2>&1; then
      firewall-cmd --add-port=%[1]d/$pr >/dev/null 2>&1 && echo "fwd %[1]d/$pr %[2]s" >> /run/mc_bench_fw.list || true
    fi
  done
fi
if command -v nft >/dev/null 2>&1; then
  nft list ruleset 2>/dev/null | awk '
    /^table / { fam=$2; tbl=$3 }
    /^[[:space:]]+chain / { ch=$2 }
    /hook input/ && fam!="" && tbl!="" && ch!="" { print fam, tbl, ch }
  ' | sort -u | while read -r fam tbl ch; do
    nft insert rule "$fam" "$tbl" "$ch" tcp dport %[1]d accept comment "%[2]s" 2>/dev/null || true
    nft insert rule "$fam" "$tbl" "$ch" udp dport %[1]d accept comment "%[2]s" 2>/dev/null || true
  done
fi
`, port, tag)
	if kernel {
		s += fmt.Sprintf(`for ipt in iptables ip6tables; do
  command -v "$ipt" >/dev/null 2>&1 || continue
  for pr in 47 4 41; do
    "$ipt" -w 5 -I INPUT 1 -p "$pr" -m comment --comment %[1]s -j ACCEPT 2>/dev/null || true
  done
done
if command -v nft >/dev/null 2>&1; then
  nft list ruleset 2>/dev/null | awk '
    /^table / { fam=$2; tbl=$3 }
    /^[[:space:]]+chain / { ch=$2 }
    /hook input/ && fam!="" && tbl!="" && ch!="" { print fam, tbl, ch }
  ' | sort -u | while read -r fam tbl ch; do
    nft insert rule "$fam" "$tbl" "$ch" ip protocol { 47, 4, 41 } accept comment "%[1]s" 2>/dev/null || true
    nft insert rule "$fam" "$tbl" "$ch" ip6 nexthdr { 47, 4, 41 } accept comment "%[1]s" 2>/dev/null || true
  done
fi
`, tag)
	}
	return s
}

func benchFwCloseScript(tag string) string {
	return fmt.Sprintf(`for ipt in iptables ip6tables; do
  command -v "$ipt" >/dev/null 2>&1 || continue
  "$ipt" -w 5 -S INPUT 2>/dev/null | grep -F -- '%[1]s' | sed 's/^-A /-D /' | while IFS= read -r rule; do
    eval "$ipt -w 5 $rule" 2>/dev/null || true
  done
done
if command -v nft >/dev/null 2>&1; then
  nft -a list ruleset 2>/dev/null | awk -v pat='%[1]s' '
    /^table / { fam=$2; tbl=$3 }
    /^[[:space:]]+chain / { ch=$2 }
    index($0, pat) && /# handle [0-9]+/ {
      for(i=1;i<=NF;i++) if($i=="handle") { print fam, tbl, ch, $(i+1); break }
    }
  ' | while read -r fam tbl ch hdl; do
    [ -n "$hdl" ] && nft delete rule "$fam" "$tbl" "$ch" handle "$hdl" 2>/dev/null || true
  done
fi
if [ -f /run/mc_bench_fw.list ]; then
  grep -F -- ' %[1]s' /run/mc_bench_fw.list 2>/dev/null | while read -r kind spec _; do
    case "$kind" in
      ufw) ufw --force delete allow "$spec" >/dev/null 2>&1 || true ;;
      fwd) firewall-cmd --remove-port="$spec" >/dev/null 2>&1 || true ;;
    esac
  done
  grep -v -F -- ' %[1]s' /run/mc_bench_fw.list > /run/mc_bench_fw.list.tmp 2>/dev/null; mv -f /run/mc_bench_fw.list.tmp /run/mc_bench_fw.list 2>/dev/null || true
fi
`, tag)
}

const benchWaitListenFmt = `if command -v ss >/dev/null 2>&1; then
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    ss -tuln 2>/dev/null | awk 'NR>1{print $5}' | grep -Eq '(:|\.)%[1]d$' && break
    sleep 0.2
  done
  if ! ss -tuln 2>/dev/null | awk 'NR>1{print $5}' | grep -Eq '(:|\.)%[1]d$'; then
    echo "listener did not come up on :%[1]d" >&2
    tail -n 6 %[2]s/run.log >&2 || true
    exit 1
  fi
fi
`

// ── Python Benchmark Harness (Dual-Protocol Sink + Resilient TCP/UDP Clients) ─

// benchSinkPy listens on BOTH TCP & UDP (IPv4 + IPv6) on the target side:
//   - TCP 'P' -> replies 'P', then echoes every byte (real end-to-end RTT/jitter)
//   - TCP 'D' -> replies 'A' (ack), then drains at full speed & records TCP_RX
//   - UDP 'P' -> echoes datagram back (real UDP RTT/jitter/loss)
//   - UDP 'D' -> counts UDP_RX bytes & UDP_PKTS
const benchSinkPy = `import os, socket, sys, threading, time

port = int(sys.argv[1])
life = int(sys.argv[2])
stats_dir = sys.argv[3] if len(sys.argv) > 3 else "/tmp"
end = time.time() + life

rx_lock = threading.Lock()
tcp_rx = [0]
udp_rx = [0]
udp_pkts = [0]

def flush_stats():
    try:
        with rx_lock:
            tr, ur, up = tcp_rx[0], udp_rx[0], udp_pkts[0]
        with open(os.path.join(stats_dir, "sink_stats.txt"), "w") as f:
            f.write(f"TCP_RX={tr}\nUDP_RX={ur}\nUDP_PKTS={up}\n")
    except Exception:
        pass

def handle_tcp(c):
    try:
        c.settimeout(12.0)
        try:
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            pass
        first = c.recv(1)
        if first == b'P':
            c.sendall(b'P')
            while True:
                d = c.recv(64)
                if not d:
                    break
                c.sendall(d)
        elif first == b'D':
            c.sendall(b'A')
            local_rx = 0
            last_flush = time.time()
            while True:
                d = c.recv(262144)
                if not d:
                    break
                local_rx += len(d)
                now = time.time()
                if now - last_flush >= 0.25:
                    with rx_lock:
                        tcp_rx[0] += local_rx
                    local_rx = 0
                    last_flush = now
                    flush_stats()
            if local_rx:
                with rx_lock:
                    tcp_rx[0] += local_rx
                flush_stats()
    except Exception:
        pass
    finally:
        try:
            c.close()
        except Exception:
            pass

def serve_tcp(s):
    s.listen(128)
    s.settimeout(1.0)
    while time.time() < end:
        try:
            c, _ = s.accept()
            threading.Thread(target=handle_tcp, args=(c,), daemon=True).start()
        except socket.timeout:
            continue
        except Exception:
            break
    try:
        s.close()
    except Exception:
        pass

def serve_udp(s):
    s.settimeout(1.0)
    last_flush = time.time()
    while time.time() < end:
        try:
            data, addr = s.recvfrom(65535)
            if not data:
                continue
            if data[:1] == b'P':
                s.sendto(data, addr)
            elif data[:1] == b'D':
                with rx_lock:
                    udp_rx[0] += len(data)
                    udp_pkts[0] += 1
                now = time.time()
                if now - last_flush >= 0.25:
                    last_flush = now
                    flush_stats()
        except socket.timeout:
            continue
        except Exception:
            break
    flush_stats()
    try:
        s.close()
    except Exception:
        pass

threads = []
s4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s4.bind(('0.0.0.0', port))
threads.append(threading.Thread(target=serve_tcp, args=(s4,), daemon=True))

try:
    s6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s6.bind(('::', port))
    threads.append(threading.Thread(target=serve_tcp, args=(s6,), daemon=True))
except Exception:
    pass

try:
    u4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    u4.bind(('0.0.0.0', port))
    threads.append(threading.Thread(target=serve_udp, args=(u4,), daemon=True))
except Exception:
    pass

try:
    u6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    u6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    u6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    u6.bind(('::', port))
    threads.append(threading.Thread(target=serve_udp, args=(u6,), daemon=True))
except Exception:
    pass

flush_stats()
for t in threads:
    t.start()
for t in threads:
    t.join()
`

// benchClientTcpPy runs on the listening node:
//   Phase 1: 8-attempt readiness loop (waits cleanly for pool warm-up / high-RTT handshakes)
//   Phase 2: 8 real end-to-end 1-byte echoes -> RTT_MS, JITTER_MS, LOSS_PCT
//   Phase 3: Multi-stream drain with 'A' end-to-end ack + 8s high-RTT timeout + steady/fallback math
const benchClientTcpPy = `import socket, sys, threading, time

host, port = sys.argv[1], int(sys.argv[2])
n_workers = int(sys.argv[3]) if len(sys.argv) > 3 else 4

def dial(tmo):
    try:
        return socket.create_connection((host, port), tmo)
    except Exception:
        if host == '127.0.0.1':
            return socket.create_connection(('::1', port), tmo)
        raise

ready_sock = None
last_err = ''
for attempt in range(8):
    s = None
    try:
        s = dial(4.0)
        s.settimeout(3.5)
        try:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            pass
        s.sendall(b'P')
        ack = s.recv(1)
        if ack == b'P':
            ready_sock = s
            break
        last_err = 'echo closed (EOF before reply — tunnel pool/forwarding stalled)'
        try:
            s.close()
        except Exception:
            pass
    except Exception as e:
        last_err = str(e)[:140]
        if s is not None:
            try:
                s.close()
            except Exception:
                pass
    time.sleep(0.55)

if ready_sock is None:
    print('LOSS_PCT=100.0')
    print('WORK_ERR=data plane not ready after 8 probes: ' + (last_err or 'timeout'))
    print('0.0 Mbits/sec receiver')
    sys.exit(0)

tries = 8
rtts = []
try:
    ready_sock.settimeout(4.0)
    for _ in range(tries):
        try:
            t0 = time.time()
            ready_sock.sendall(b'x')
            if not ready_sock.recv(1):
                break
            rtts.append((time.time() - t0) * 1000.0)
        except Exception:
            break
        time.sleep(0.04)
finally:
    try:
        ready_sock.close()
    except Exception:
        pass

loss = round(((tries - len(rtts)) / float(tries)) * 100.0, 1)
print(f'LOSS_PCT={loss:.1f}')
if rtts:
    avg_r = sum(rtts) / len(rtts)
    jit = sum(abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))) / max(1, len(rtts) - 1) if len(rtts) > 1 else 0.0
    print(f'RTT_MS={avg_r:.1f}')
    print(f'JITTER_MS={jit:.1f}')

# Accurate Post-Handshake Steady Speedtest (v1.0.8.6):
# Starts warm-up & steady timers ONLY AFTER TCP/TLS/Mux handshake & sink 'A' ack succeed,
# giving BBR / TCP Slow-Start 1.5s to ramp up before measuring 4.5s of true steady throughput.
total_steady = [0]
total_all = [0]
errs = []
lock = threading.Lock()
buf = b'x' * 65536
t_go = [0.0]
t_warm = [0.0]
t_end = [0.0]
ready_ev = threading.Event()

def worker():
    sent_steady = 0
    sent_all = 0
    c = None
    try:
        c = dial(6.0)
        c.settimeout(6.0)
        try:
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            c.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1048576)
        except Exception:
            pass
        c.sendall(b'D')
        if c.recv(1) != b'A':
            raise Exception('drain ack failed (sink closed)')
        with lock:
            if t_go[0] == 0.0:
                now0 = time.time()
                t_go[0] = now0
                t_warm[0] = now0 + 1.5
                t_end[0] = now0 + 6.0
                ready_ev.set()
        c.settimeout(10.0)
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
            errs.append(str(e)[:140])
    finally:
        if c is not None:
            try:
                c.close()
            except Exception:
                pass
        with lock:
            total_steady[0] += sent_steady
            total_all[0] += sent_all

ts = [threading.Thread(target=worker) for _ in range(max(1, n_workers))]
for t in ts:
    t.start()
for t in ts:
    t.join()

now_end = time.time()
if total_steady[0] > 0 and t_warm[0] > 0:
    dt = max(0.8, min(now_end, t_end[0]) - t_warm[0])
    mbps = (total_steady[0] * 8.0) / (dt * 1e6)
elif total_all[0] > 0 and t_go[0] > 0:
    dt = max(0.5, min(now_end, t_end[0]) - t_go[0])
    mbps = (total_all[0] * 8.0) / (dt * 1e6)
else:
    mbps = 0.0

if mbps == 0.0 and errs:
    print('WORK_ERR=' + errs[0])
print(f'SENT_BYTES={total_all[0]}')
print(f'{mbps:.1f} Mbits/sec receiver')
`

// benchClientUdpPy benchmarks pure UDP tunnels (Backhaul raw UDP) with real echo RTT/loss + sink-verified RX.
const benchClientUdpPy = `import socket, sys, time

host, port = sys.argv[1], int(sys.argv[2])
fam = socket.AF_INET6 if ':' in host else socket.AF_INET
s = socket.socket(fam, socket.SOCK_DGRAM)
s.settimeout(1.5)

ready = False
last_err = ''
for _ in range(6):
    try:
        s.sendto(b'P' + b'0' * 31, (host, port))
        d, _ = s.recvfrom(1024)
        if d[:1] == b'P':
            ready = True
            break
    except Exception as e:
        last_err = str(e)[:140]
    time.sleep(0.45)

if not ready:
    print('LOSS_PCT=100.0')
    print('WORK_ERR=UDP data plane not ready: ' + (last_err or 'timeout'))
    print('0.0 Mbits/sec receiver')
    sys.exit(0)

tries = 10
rtts = []
s.settimeout(1.2)
for i in range(tries):
    try:
        t0 = time.time()
        s.sendto(b'P' + f'{i:04d}'.encode(), (host, port))
        d, _ = s.recvfrom(1024)
        if d[:1] == b'P':
            rtts.append((time.time() - t0) * 1000.0)
    except Exception:
        pass
    time.sleep(0.05)

loss = round(((tries - len(rtts)) / float(tries)) * 100.0, 1)
print(f'LOSS_PCT={loss:.1f}')
if rtts:
    avg_r = sum(rtts) / len(rtts)
    jit = sum(abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))) / max(1, len(rtts) - 1) if len(rtts) > 1 else 0.0
    print(f'RTT_MS={avg_r:.1f}')
    print(f'JITTER_MS={jit:.1f}')

payload = b'D' + (b'x' * 1199)
t0 = time.time()
t_end = t0 + 3.2
sent = 0
while time.time() < t_end:
    try:
        sent += s.sendto(payload, (host, port))
    except Exception:
        time.sleep(0.002)
dt = max(0.5, time.time() - t0)
mbps = (sent * 8.0) / (dt * 1e6)
print(f'UDP_DUR={dt:.2f}')
print(f'SENT_BYTES={sent}')
print(f'{mbps:.1f} Mbits/sec receiver')
`

const benchPreflightListenPy = `import socket, sys, time
host, port = sys.argv[1], int(sys.argv[2])
fam = socket.AF_INET6 if ':' in host else socket.AF_INET
s = socket.socket(fam, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
if fam == socket.AF_INET6:
    try:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    except Exception:
        pass
s.bind((host, port))
s.listen(16)
s.settimeout(1.0)
end = time.time() + 25
while time.time() < end:
    try:
        c, _ = s.accept()
        c.close()
    except socket.timeout:
        continue
    except Exception:
        break
`

const benchPreflightDialPy = `import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
try:
    s = socket.create_connection((host, port), 3)
    s.close()
    print('PF_OK')
except Exception as e:
    print('PF_ERR=' + type(e).__name__ + ':' + str(e)[:100])
`

// ── Endpoint, Port Selection & Bidirectional Preflight ───────────────────────

func benchResolveEndpoint(listener, dialer *db.Server, mode string) benchEndpoint {
	lnHasV6 := listener != nil && strings.Contains(listener.IPv6, ":") && listener.IPv6 != "N/A"
	dlHasV6 := dialer != nil && strings.Contains(dialer.IPv6, ":") && dialer.IPv6 != "N/A"
	lnV4 := strings.TrimSpace(listener.Host)
	if !isValidIPv4Addr(lnV4) && isPublicIPv4Addr(listener.IPv4) {
		lnV4 = strings.TrimSpace(listener.IPv4)
	}
	ep := benchEndpoint{addr: lnV4, bind: "0.0.0.0", prep: benchBasePrep}
	switch mode {
	case "dual":
		ep.bind = "[::]"
		ep.prep = benchDualStackPrep
		if lnHasV6 && dlHasV6 {
			ep.addr = strings.TrimSpace(listener.IPv6)
		}
	case "v6", "6to6":
		if lnHasV6 {
			ep.bind = "[::]"
			ep.prep = benchDualStackPrep
		}
		if lnHasV6 && dlHasV6 {
			ep.addr = strings.TrimSpace(listener.IPv6)
		}
	case "v64", "v46":
		ep.bind = "0.0.0.0"
		ep.prep = benchDualStackPrep
	}
	ep.wire = "IPv4"
	if strings.Contains(ep.addr, ":") {
		ep.wire = "IPv6"
	}
	return ep
}

func (h *Handler) benchBusyPorts(srv *db.Server, ports ...int) map[int]bool {
	busy := map[int]bool{}
	var sb strings.Builder
	sb.WriteString("LST=$(ss -tuln 2>/dev/null | awk 'NR>1{print $5}')\n")
	for _, p := range ports {
		fmt.Fprintf(&sb, "echo \"$LST\" | grep -Eq '(:|\\.)%d$' && echo BUSY:%d\n", p, p)
	}
	sb.WriteString("true\n")
	res := h.runOnServer(srv, sb.String(), 10*time.Second)
	for _, ln := range strings.Split(res.Output, "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "BUSY:") {
			if p, err := strconv.Atoi(strings.TrimPrefix(ln, "BUSY:")); err == nil {
				busy[p] = true
			}
		}
	}
	return busy
}

func (h *Handler) benchPickPorts(iran, foreign *db.Server, used map[int]bool, fixedCtrl int, needIranCtrl, needForCtrl bool) (int, int, error) {
	for try := 0; try < 8; try++ {
		c := fixedCtrl
		if c == 0 {
			c = benchRandInt(benchCtrlLo, benchCtrlHi)
			if used[c] {
				continue
			}
		}
		d := benchRandInt(benchDataLo, benchDataHi)
		if used[d] || d == c {
			continue
		}
		var bi, bf map[int]bool
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); bi = h.benchBusyPorts(iran, c, d) }()
		go func() { defer wg.Done(); bf = h.benchBusyPorts(foreign, c, d) }()
		wg.Wait()
		irCtrlBusy := needIranCtrl && bi[c]
		forCtrlBusy := needForCtrl && bf[c]
		if fixedCtrl != 0 && (irCtrlBusy || forCtrlBusy) {
			side := "Iran"
			if !irCtrlBusy {
				side = "Foreign"
			}
			return 0, 0, fmt.Errorf("control port :%d is already in use on the %s server", c, side)
		}
		if irCtrlBusy || forCtrlBusy || bi[d] || bf[d] {
			continue
		}
		if fixedCtrl == 0 {
			used[c] = true
		}
		used[d] = true
		return c, d, nil
	}
	return 0, 0, fmt.Errorf("could not find a free control/data port pair on both servers")
}

func benchClassifyDialErr(addr string, port int, raw string) string {
	l := strings.ToLower(raw)
	where := formatHostPort(addr, port)
	switch {
	case strings.Contains(l, "refused"):
		return fmt.Sprintf("Connection REFUSED on %s (rejected by firewall or service)", where)
	case strings.Contains(l, "timed out") || strings.Contains(l, "timeout"):
		return fmt.Sprintf("TIMEOUT on %s (dropped by provider firewall / NAT)", where)
	case strings.Contains(l, "unreachable") || strings.Contains(l, "no route"):
		fam := "IPv4"
		if strings.Contains(addr, ":") {
			fam = "IPv6"
		}
		return fmt.Sprintf("NO ROUTE on %s (%s path unreachable)", where, fam)
	}
	return fmt.Sprintf("Cannot reach %s: %s", where, strings.TrimSpace(raw))
}

func (h *Handler) benchPreflight(listener, dialer *db.Server, ep benchEndpoint, fixedCtrl int) benchPath {
	for try := 0; try < 2; try++ {
		tag := benchRandHex(3)
		dir := "/tmp/mc-bench-pf" + tag
		fwTag := "mc_bench_pf" + tag
		port := fixedCtrl
		if port == 0 {
			port = benchRandInt(benchCtrlLo, benchCtrlHi)
		}
		bindHost := "0.0.0.0"
		if strings.HasPrefix(ep.bind, "[") {
			bindHost = "::"
		}
		listen := ep.prep + benchFwOpenScript(port, fwTag, false) + fmt.Sprintf(`rm -rf %[1]s && mkdir -p %[1]s
command -v python3 >/dev/null 2>&1 || { echo "PF_ERR=python3 not installed"; exit 0; }
cat <<'PYEOF' > %[1]s/pf.py
%[2]sPYEOF
setsid python3 %[1]s/pf.py %[3]s %[4]d </dev/null >%[1]s/pf.log 2>&1 &
echo $! > %[1]s/tun.pid
command -v ss >/dev/null 2>&1 || { sleep 0.8; echo PF_LISTEN; exit 0; }
for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
  if ss -tuln 2>/dev/null | awk 'NR>1{print $5}' | grep -Eq '(:|\.)%[4]d$'; then echo PF_LISTEN; exit 0; fi
  sleep 0.2
done
echo "PF_ERR=$(tail -n 2 %[1]s/pf.log 2>/dev/null | tr '\n' ' ')"
`, dir, benchPreflightListenPy, bindHost, port)
		closeScript := fmt.Sprintf(`if [ -f %[1]s/tun.pid ]; then kill -9 "$(cat %[1]s/tun.pid 2>/dev/null)" 2>/dev/null || true; fi
rm -rf %[1]s 2>/dev/null || true
`, dir) + benchFwCloseScript(fwTag)

		rl := h.runOnServer(listener, listen, 20*time.Second)
		if rl.Err != nil || !strings.Contains(rl.Output, "PF_LISTEN") {
			_ = h.runOnServer(listener, closeScript, 12*time.Second)
			if try == 0 && fixedCtrl == 0 {
				continue
			}
			msg := strings.TrimSpace(strings.ReplaceAll(stripANSI(rl.Output), "\n", " "))
			if len(msg) > 160 {
				msg = msg[:157] + "..."
			}
			return benchPath{state: benchPathUnknown, reason: "preflight listener failed: " + msg}
		}
		dial := fmt.Sprintf(`command -v python3 >/dev/null 2>&1 || { echo "PF_ERR=python3 not installed"; exit 0; }
python3 - %s %d <<'PYEOF' 2>&1
%sPYEOF
`, sshclient.ShQuote(ep.addr), port, benchPreflightDialPy)
		rd := h.runOnServer(dialer, dial, 16*time.Second)
		_ = h.runOnServer(listener, closeScript, 12*time.Second)

		out := strings.TrimSpace(rd.Output)
		if strings.Contains(out, "PF_OK") {
			return benchPath{state: benchPathOK, port: port}
		}
		if i := strings.Index(out, "PF_ERR="); i >= 0 {
			raw := strings.TrimSpace(strings.SplitN(out[i+len("PF_ERR="):], "\n", 2)[0])
			if strings.Contains(raw, "python3 not installed") {
				return benchPath{state: benchPathUnknown, reason: raw}
			}
			return benchPath{state: benchPathFail, reason: benchClassifyDialErr(ep.addr, port, raw)}
		}
		return benchPath{state: benchPathUnknown, reason: "preflight inconclusive"}
	}
	return benchPath{state: benchPathUnknown, reason: "preflight inconclusive"}
}

// ── Ephemeral Userspace Config Builder (Backhaul v1.3.2 + Rathole) ───────────

func buildEphemeralUserspaceBench(tag, engine, transport, modeEff, token string, ctrlPort, dataPort int, srvNode, cliNode *db.Server) (srvStart, cliStart string) {
	dir := "/tmp/mc-bench-" + tag
	fwTag := "mc_bench_" + tag
	ep := benchResolveEndpoint(srvNode, cliNode, modeEff)
	fwOpen := benchFwOpenScript(ctrlPort, fwTag, false)

	mk := func(binLookup, notFound, runArgs, toml string, waitListen bool) string {
		var sb strings.Builder
		sb.WriteString("set -e\n")
		sb.WriteString(binLookup + "\n")
		fmt.Fprintf(&sb, "[ -n \"$BIN\" ] || { echo %s >&2; exit 1; }\n", sshclient.ShQuote(notFound))
		sb.WriteString(ep.prep)
		if waitListen {
			sb.WriteString(fwOpen)
		}
		fmt.Fprintf(&sb, "mkdir -p %[1]s\ncat <<'EOF' > %[1]s/cfg.toml\n%[2]sEOF\n", dir, toml)
		fmt.Fprintf(&sb, "setsid \"$BIN\" %s </dev/null >%s/run.log 2>&1 &\nPID=$!\necho \"$PID\" > %s/tun.pid\nsleep 0.6\n", runArgs, dir, dir)
		fmt.Fprintf(&sb, "if ! kill -0 \"$PID\" 2>/dev/null; then\n  cat %s/run.log >&2 || true\n  exit 1\nfi\n", dir)
		if waitListen {
			fmt.Fprintf(&sb, benchWaitListenFmt, ctrlPort, dir)
		}
		sb.WriteString("echo \"EPHEM_OK\"\n")
		return sb.String()
	}

	if engine == "rathole" {
		srvToml := fmt.Sprintf(`[server]
bind_addr = "%s:%d"
default_token = "%s"
heartbeat_interval = 15

[server.transport]
type = "tcp"

[server.transport.tcp]
nodelay = true

[server.services.tcp_%d]
type = "tcp"
bind_addr = "%s:%d"
`, ep.bind, ctrlPort, token, dataPort, ep.bind, dataPort)

		cliToml := fmt.Sprintf(`[client]
remote_addr = "%s"
default_token = "%s"
heartbeat_timeout = 45
retry_interval = 1

[client.transport]
type = "tcp"

[client.transport.tcp]
nodelay = true

[client.services.tcp_%d]
type = "tcp"
local_addr = "127.0.0.1:%d"
`, formatHostPort(ep.addr, ctrlPort), token, dataPort, dataPort)

		lookup := `BIN=$(command -v rathole 2>/dev/null || ([ -x /usr/local/bin/rathole ] && echo /usr/local/bin/rathole) || true)`
		nf := "Rathole binary not installed"
		args := dir + "/cfg.toml"
		return mk(lookup, nf, args, srvToml, true), mk(lookup, nf, args, cliToml, false)
	}

	baseTrans := strings.ToLower(strings.TrimSpace(transport))
	if baseTrans == "tcp+tls" {
		baseTrans = "tls"
	}
	isMux := strings.HasSuffix(baseTrans, "mux")
	isTLS := baseTrans == "tls" || baseTrans == "tlsmux" ||
		baseTrans == "wss" || baseTrans == "wssmux" ||
		baseTrans == "xhttps" || baseTrans == "xhttpsmux" ||
		baseTrans == "reality" || baseTrans == "realitymux" ||
		baseTrans == "grpc" || baseTrans == "grpcmux" ||
		baseTrans == "quic" || baseTrans == "quicmux"
	isXHTTP := strings.HasPrefix(baseTrans, "xhttp")
	isQUIC := baseTrans == "quic" || baseTrans == "quicmux"

	isWS := baseTrans == "ws" || baseTrans == "wsmux"
	var srvExtra, cliExtra strings.Builder
	connPool := 12
	aggrPool := true
	if isWS {
		connPool = 4
		aggrPool = false
	}

	if isMux {
		if isWS {
			connPool = 4
			aggrPool = false
			srvExtra.WriteString("mux_con = 4\nmux_version = 1\nmux_framesize = 32768\nmux_recievebuffer = 4194304\nmux_streambuffer = 65536\n")
			cliExtra.WriteString("mux_version = 1\nmux_framesize = 32768\nmux_recievebuffer = 4194304\nmux_streambuffer = 65536\n")
		} else {
			connPool = 8
			aggrPool = false
			srvExtra.WriteString("mux_con = 8\nmux_version = 1\nmux_framesize = 32768\nmux_recievebuffer = 4194304\nmux_streambuffer = 65536\n")
			cliExtra.WriteString("mux_version = 1\nmux_framesize = 32768\nmux_recievebuffer = 4194304\nmux_streambuffer = 65536\n")
		}
	}
	if isTLS {
		srvExtra.WriteString("sni = \"updates.cdn-apple.com\"\n")
		cliExtra.WriteString("sni = \"updates.cdn-apple.com\"\nutls_fingerprint = \"chrome\"\n")
	}
	if isXHTTP {
		srvExtra.WriteString("xhttp_path = \"/api/v1/stream\"\nxhttp_mode = \"stream-up\"\n")
		cliExtra.WriteString("xhttp_path = \"/api/v1/stream\"\nxhttp_mode = \"stream-up\"\n")
		aggrPool = false
		if isMux {
			connPool = 2
		} else {
			connPool = 4
		}
	}
	if isQUIC {
		aggrPool = false
		if !isMux {
			connPool = 4
		}
	}
	if baseTrans == "kcp" || baseTrans == "kcpmux" {
		srvExtra.WriteString("kcp_mode = \"fast2\"\nkcp_crypt = \"aes\"\nkcp_nofec = false\n")
		cliExtra.WriteString("kcp_mode = \"fast2\"\nkcp_crypt = \"aes\"\nkcp_nofec = false\n")
	}
	if baseTrans == "obfs" || baseTrans == "obfsmux" {
		srvExtra.WriteString("obfs_pad_max = 48\n")
		cliExtra.WriteString("obfs_pad_max = 48\n")
	}
	if baseTrans == "reality" || baseTrans == "realitymux" {
		fmt.Fprintf(&srvExtra, "reality_dest = \"updates.cdn-apple.com:443\"\nreality_secret = %q\n", token)
		fmt.Fprintf(&cliExtra, "reality_secret = %q\n", token)
	}
	if baseTrans == "grpc" || baseTrans == "grpcmux" {
		srvExtra.WriteString("grpc_service_name = \"backhaul.v1.Tunnel\"\n")
		cliExtra.WriteString("grpc_service_name = \"backhaul.v1.Tunnel\"\ngrpc_authority = \"updates.cdn-apple.com\"\n")
	}
	if baseTrans == "failover" {
		aggrPool = false
		connPool = 4
		srvExtra.WriteString("failover_transports = [\"tlsmux\", \"xhttpsmux\"]\nfailover_probe_sec = 15\nfailover_restore_sec = 300\nsni = \"updates.cdn-apple.com\"\nxhttp_path = \"/api/v1/stream\"\nxhttp_mode = \"stream-up\"\n")
		cliExtra.WriteString("failover_transports = [\"tlsmux\", \"xhttpsmux\"]\nsni = \"updates.cdn-apple.com\"\nutls_fingerprint = \"chrome\"\ntls_fragment = true\nxhttp_path = \"/api/v1/stream\"\nxhttp_mode = \"stream-up\"\n")
	}

	srvToml := fmt.Sprintf(`[server]
bind_addr = "%s:%d"
transport = "%s"
token = "%s"
nodelay = true
keepalive_period = 75
heartbeat = 40
channel_size = 4096
sniffer = false
web_port = 0
%sports = ["%d=127.0.0.1:%d"]
`, ep.bind, ctrlPort, baseTrans, token, srvExtra.String(), dataPort, dataPort)

	cliToml := fmt.Sprintf(`[client]
remote_addr = "%s"
transport = "%s"
token = "%s"
connection_pool = %d
aggressive_pool = %v
retry_interval = 1
dial_timeout = 8
nodelay = true
keepalive_period = 75
%s`, formatHostPort(ep.addr, ctrlPort), baseTrans, token, connPool, aggrPool, cliExtra.String())

	lookup := `BIN=$(command -v bh 2>/dev/null || command -v backhaul 2>/dev/null || ([ -x /usr/local/bin/bh ] && echo /usr/local/bin/bh) || true)`
	nf := "Backhaul binary (bh) not installed"
	args := "-c " + dir + "/cfg.toml"
	return mk(lookup, nf, args, srvToml, true), mk(lookup, nf, args, cliToml, false)
}

// ── HTTP Handlers ────────────────────────────────────────────────────────────

func (h *Handler) isBenchAborted() bool {
	if h.isStopped() {
		return true
	}
	h.benchMu.Lock()
	abort := h.benchStop
	h.benchMu.Unlock()
	return abort
}

func (h *Handler) benchLog(line string) {
	h.benchMu.Lock()
	defer h.benchMu.Unlock()
	h.benchJob.Logs = append(h.benchJob.Logs, fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), line))
	if len(h.benchJob.Logs) > 250 {
		h.benchJob.Logs = h.benchJob.Logs[len(h.benchJob.Logs)-250:]
	}
}

func (h *Handler) handleBenchmarkStop(w http.ResponseWriter, r *http.Request) {
	h.benchMu.Lock()
	if !h.benchJob.Running {
		h.benchMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "No active benchmark running."})
		return
	}
	h.benchStop = true
	h.benchJob.Current = "Stopping benchmark & wiping ephemeral sandboxes..."
	h.benchMu.Unlock()
	h.benchLog("Stop requested by user — halting & wiping all temporary files...")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Stopping benchmark..."})
}

func (h *Handler) handleBenchmarkClear(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IranServerID    int64 `json:"iran_server_id"`
		ForeignServerID int64 `json:"foreign_server_id"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)

	h.benchMu.Lock()
	if h.benchJob.Running {
		h.benchMu.Unlock()
		fail(w, http.StatusConflict, "stop the active benchmark before clearing cache")
		return
	}
	h.benchStop = false
	h.benchJob = BenchJob{Logs: []string{}, Results: []BenchResult{}}
	h.benchMu.Unlock()

	_ = h.store.ClearBenchmarkRuns()

	var wg sync.WaitGroup
	for _, sid := range []int64{req.IranServerID, req.ForeignServerID} {
		if sid <= 0 {
			continue
		}
		if srv, err := h.store.GetServerWithSecret(sid); err == nil && srv != nil {
			wg.Add(1)
			go func(s *db.Server) {
				defer wg.Done()
				_ = h.runOnServer(s, deepWipeBenchScript, 20*time.Second)
			}(srv)
		}
	}
	wg.Wait()

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "Benchmark history & all temporary server caches cleared cleanly!",
	})
}

func (h *Handler) handleBenchmarkStatus(w http.ResponseWriter, r *http.Request) {
	h.benchMu.Lock()
	cp := h.benchJob
	cp.Logs = append([]string(nil), h.benchJob.Logs...)
	cp.Results = append([]BenchResult(nil), h.benchJob.Results...)
	h.benchMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": cp})
}

func (h *Handler) handleBenchmarkHistory(w http.ResponseWriter, r *http.Request) {
	list, err := h.store.ListBenchmarkRuns(15)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "runs": list})
}

func (h *Handler) handleBenchmarkStart(w http.ResponseWriter, r *http.Request) {
	if err := h.checkLicenseFeature("msmart"); err != nil {
		fail(w, http.StatusPaymentRequired, err.Error())
		return
	}
	var req struct {
		IranServerID    int64            `json:"iran_server_id"`
		ForeignServerID int64            `json:"foreign_server_id"`
		Profile         string           `json:"profile"`
		CtrlPort        int              `json:"ctrl_port"`
		Candidates      []BenchCandidate `json:"candidates"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.IranServerID <= 0 || req.ForeignServerID <= 0 || req.IranServerID == req.ForeignServerID {
		fail(w, http.StatusBadRequest, "select two distinct servers (Iran & Foreign)")
		return
	}
	if req.Profile != "speed" && req.Profile != "ping" {
		req.Profile = "balanced"
	}
	if len(req.Candidates) == 0 {
		req.Candidates = []BenchCandidate{
			{Engine: "wattun", Transport: "tcp", IPMode: "v4", Underlay: "ip", Label: "WatTunnel TCP Pool (8-Conn)"},
			{Engine: "wattun", Transport: "tls", IPMode: "v4", Underlay: "ip", Label: "WatTunnel TLS Stealth"},
			{Engine: "wattun", Transport: "wss", IPMode: "v4", Underlay: "ip", Label: "WatTunnel WSS"},
			{Engine: "wattun", Transport: "tcp-rev", IPMode: "v4", Underlay: "ip", Label: "WatTunnel TCP-Rev"},
			{Engine: "wattun", Transport: "udp-hop", IPMode: "v4", Underlay: "ip", Label: "WatTunnel UDP-Hop"},
			{Engine: "backpack", Transport: "stealth", IPMode: "v4", Underlay: "ip", Label: "BackPack Stealth (Reverse)"},
			{Engine: "backpack", Transport: "tcpmux-stealth+", IPMode: "v4", Underlay: "ip", Label: "BackPack TCPMUX Stealth+ (Reverse)"},
			{Engine: "backpack", Transport: "l3-pck", IPMode: "v4", Underlay: "ip", Label: "BackPack L3-PCK (Direct)"},
			{Engine: "backpack", Transport: "kcp", IPMode: "v4", Underlay: "ip", Label: "BackPack KCP+FEC (Reverse)"},
			{Engine: "eztunnel", Transport: "reality", IPMode: "v4", Underlay: "ip", Label: "EZTunnel REALITY (Reverse)"},
			{Engine: "eztunnel", Transport: "reality-dir", IPMode: "v4", Underlay: "ip", Label: "EZTunnel REALITY (Direct)"},
			{Engine: "eztunnel", Transport: "xhttps", IPMode: "v4", Underlay: "ip", Label: "EZTunnel XHTTPS (Reverse)"},
			{Engine: "eztunnel", Transport: "grpc-dir", IPMode: "v4", Underlay: "ip", Label: "EZTunnel gRPC (Direct)"},
			{Engine: "mpulse", Transport: "pulse-mtls", IPMode: "v4", Underlay: "ip", Label: "MTLS Direct (Zero-Copy BBR)"},
			{Engine: "mpulse", Transport: "pulse-reality", IPMode: "v4", Underlay: "ip", Label: "MReality Reverse (Zero-Copy BBR)"},
			{Engine: "mpulse", Transport: "pulse-realitymux", IPMode: "v4", Underlay: "ip", Label: "MPulse REALITYMUX (BBR)"},
			{Engine: "mpulse", Transport: "pulse-xhttps", IPMode: "v4", Underlay: "ip", Label: "MPulse XHTTPS (Zero-Copy BBR)"},
			{Engine: "mpulse", Transport: "pulse-xhttpsmux", IPMode: "v4", Underlay: "ip", Label: "MPulse XHTTPSMUX (BBR)"},
			{Engine: "mpulse", Transport: "pulse-xhttp", IPMode: "v4", Underlay: "ip", Label: "MPulse XHTTP (Zero-Copy BBR)"},
			{Engine: "mpulse", Transport: "pulse-xhttpmux", IPMode: "v4", Underlay: "ip", Label: "MPulse XHTTPMUX (BBR)"},
			{Engine: "mpulse", Transport: "pulse-tls", IPMode: "v4", Underlay: "ip", Label: "MPulse TLS (Zero-Copy BBR)"},
			{Engine: "mpulse", Transport: "pulse-tlsmux", IPMode: "v4", Underlay: "ip", Label: "MPulse TLSMUX (BBR)"},
			{Engine: "mpulse", Transport: "pulse-kcp", IPMode: "v4", Underlay: "ip", Label: "MKCP (FEC + BBR)"},
			{Engine: "mpulse", Transport: "pulse-kcpmux", IPMode: "v4", Underlay: "ip", Label: "MKCP-MUX (6-Lane FEC)"},
			{Engine: "mpulse", Transport: "udpmux", IPMode: "v4", Underlay: "ip", Label: "MUDPMux (KCP + smux)"},
			{Engine: "mpulse", Transport: "udpsmux", IPMode: "v4", Underlay: "ip", Label: "MUDPSMux (KCP + FEC)"},
			{Engine: "mpulse", Transport: "hybrid", IPMode: "v4", Underlay: "ip", Label: "MHybrid (Gaming)"},
			{Engine: "mpulse", Transport: "pulse-ipip", IPMode: "v4", Underlay: "ip", Label: "MIPIP (Direct 8-vIP Kernel)"},
			{Engine: "mpulse", Transport: "pulse-l3", IPMode: "v4", Underlay: "ip", Label: "MGRE (Direct 8-vIP)"},
			{Engine: "mpulse", Transport: "pulse-mesh", IPMode: "v4", Underlay: "ip", Label: "MXLAN (Direct 8-vIP)"},
			{Engine: "mpulse", Transport: "pulse-grpc", IPMode: "v4", Underlay: "ip", Label: "MGRPC (HTTP/2 uTLS)"},
			{Engine: "mpulse", Transport: "pulse-ws", IPMode: "v4", Underlay: "ip", Label: "MWS (WebSocket uTLS)"},
			{Engine: "mpulse", Transport: "pulse-stealth", IPMode: "v4", Underlay: "ip", Label: "MStealth (X25519 AEAD)"},
			{Engine: "backhaul", Transport: "tcp", IPMode: "v4", Underlay: "ip", Label: "Backhaul TCP"},
			{Engine: "backhaul", Transport: "tcpmux", IPMode: "v4", Underlay: "ip", Label: "Backhaul TCPMUX"},
			{Engine: "backhaul", Transport: "ws", IPMode: "v4", Underlay: "ip", Label: "Backhaul WS"},
			{Engine: "backhaul", Transport: "wsmux", IPMode: "v4", Underlay: "ip", Label: "Backhaul WSMUX"},
			{Engine: "backhaul", Transport: "wss", IPMode: "v4", Underlay: "ip", Label: "Backhaul WSS"},
			{Engine: "backhaul", Transport: "wssmux", IPMode: "v4", Underlay: "ip", Label: "Backhaul WSSMUX"},
			{Engine: "rathole", Transport: "tcp", IPMode: "v4", Underlay: "ip", Label: "Rathole TCP"},
		}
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

	h.benchMu.Lock()
	if h.benchJob.Running {
		h.benchMu.Unlock()
		fail(w, http.StatusConflict, "a benchmark is already running")
		return
	}
	h.benchStop = false
	h.benchJob = BenchJob{
		Running:         true,
		Done:            false,
		Stopped:         false,
		IranServerID:    req.IranServerID,
		ForeignServerID: req.ForeignServerID,
		IranName:        iranSrv.Name,
		ForeignName:     forSrv.Name,
		Profile:         req.Profile,
		Current:         "Wiping old caches & initializing MSmart v2 lab...",
		Percent:         2,
		DoneCount:       0,
		TotalCount:      len(req.Candidates),
		Logs:            []string{fmt.Sprintf("[%s] Starting MSmart v2 Ephemeral Lab (%s -> %s, profile=%s, %d candidates)", time.Now().Format("15:04:05"), iranSrv.Name, forSrv.Name, req.Profile, len(req.Candidates))},
		Results:         []BenchResult{},
	}
	h.benchMu.Unlock()

	fixedCtrlPort := 0
	if req.CtrlPort >= 1 && req.CtrlPort <= 65535 {
		fixedCtrlPort = req.CtrlPort
	}
	go h.runBenchmarkJob(iranSrv, forSrv, req.Profile, fixedCtrlPort, req.Candidates)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ── Main Benchmark Runner (MSmart v2 Sink-First Pipeline) ────────────────────

func (h *Handler) runBenchmarkJob(iran, foreign *db.Server, profile string, fixedCtrlPort int, cands []BenchCandidate) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[msmart] benchmark panic recovered: %v", r)
			h.benchMu.Lock()
			h.benchStop = false
			h.benchJob.Running = false
			h.benchJob.Done = true
			h.benchJob.Stopped = true
			h.benchJob.Current = fmt.Sprintf("Aborted due to internal error: %v", r)
			h.benchMu.Unlock()
		}
	}()
	aborted := false
	var results []BenchResult

	// Step 0: Deep-wipe previous benchmark leftovers on both servers
	h.benchLog("Deep-wiping leftover sandboxes, temporary rules & sinks on Iran & Foreign...")
	var preWg sync.WaitGroup
	preWg.Add(2)
	go func() { defer preWg.Done(); _ = h.runOnServer(iran, deepWipeBenchScript, 25*time.Second) }()
	go func() { defer preWg.Done(); _ = h.runOnServer(foreign, deepWipeBenchScript, 25*time.Second) }()
	preWg.Wait()

	// Step 1: Probe live IPv6 only if any candidate requests IPv6
	needV6 := false
	for _, c := range cands {
		if (c.IPMode == "v6" || c.IPMode == "v64" || c.IPMode == "v46" || c.IPMode == "6to6" || c.Engine == "ip6gre") && c.IPMode != "6to4" {
			needV6 = true
			break
		}
	}
	iranHasV6 := strings.Contains(iran.IPv6, ":") && iran.IPv6 != "N/A"
	forHasV6 := strings.Contains(foreign.IPv6, ":") && foreign.IPv6 != "N/A"
	if needV6 {
		h.benchLog("Checking live routable IPv6 on Iran & Foreign...")
		var v6I, v6F string
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); v6I = h.probeServerGlobalIPv6(iran) }()
		go func() { defer wg.Done(); v6F = h.probeServerGlobalIPv6(foreign) }()
		wg.Wait()
		iran.IPv6 = v6I
		foreign.IPv6 = v6F
		iranHasV6 = v6I != ""
		forHasV6 = v6F != ""
		h.benchLog(fmt.Sprintf("Live IPv6 Route -> Iran: %s | Foreign: %s",
			func() string { if iranHasV6 { return iran.IPv6 }; return "None" }(),
			func() string { if forHasV6 { return foreign.IPv6 }; return "None" }()))
	}

	var irBenchTools, frBenchTools map[string]bool
	var twg sync.WaitGroup
	twg.Add(2)
	go func() { defer twg.Done(); irBenchTools = h.smartProbeInstalledTools(iran) }()
	go func() { defer twg.Done(); frBenchTools = h.smartProbeInstalledTools(foreign) }()
	twg.Wait()

	usedPorts := map[int]bool{}
	paths := map[string]benchPath{}

	pushResult := func(r BenchResult) {
		results = append(results, r)
		rankBenchResults(results, profile)
		h.benchMu.Lock()
		h.benchJob.Results = append([]BenchResult(nil), results...)
		h.benchJob.DoneCount = len(results)
		h.benchJob.Percent = int(float64(len(results)) / float64(len(cands)) * 100)
		h.benchMu.Unlock()
	}
	failCand := func(r BenchResult, msg string) {
		r.OK = false
		r.Error = msg
		h.benchLog(fmt.Sprintf("%s: %s", r.Label, msg))
		pushResult(r)
	}

	for idx, c := range cands {
		if h.isBenchAborted() {
			aborted = true
			break
		}
		c.Engine, _ = normalizeTunnelEngineAlias(c.Engine)
		if c.Underlay == "" {
			c.Underlay = "ip"
		}
		if c.IPMode == "" {
			c.IPMode = "v4"
		}
		if c.Label == "" {
			c.Label = strings.ToUpper(c.Engine) + " " + strings.ToUpper(c.Transport)
		}

		h.benchMu.Lock()
		h.benchJob.Current = fmt.Sprintf("Testing %s (%d/%d)...", c.Label, idx+1, len(cands))
		h.benchJob.Percent = int(float64(idx) / float64(len(cands)) * 100)
		h.benchMu.Unlock()

		res := BenchResult{
			Engine:    c.Engine,
			Transport: c.Transport,
			IPMode:    c.IPMode,
			Underlay:  c.Underlay,
			Label:     c.Label,
			LossPct:   100,
		}

		modeEff := c.IPMode
		skipReason := ""
		needBin := map[string]string{"mpulse": "mpulse", "backpack": "backpack", "eztunnel": "eztunnel", "wattun": "wattun", "backhaul": "bh", "rathole": "rathole", "paqet": "paqet", "gost": "gost"}[c.Engine]
		if needBin != "" && (!irBenchTools[needBin] || !frBenchTools[needBin]) {
			miss := "both servers"
			if irBenchTools[needBin] && !frBenchTools[needBin] {
				miss = "Foreign server"
			} else if !irBenchTools[needBin] && frBenchTools[needBin] {
				miss = "Iran server"
			}
			failCand(res, fmt.Sprintf("%s binary (%s) not installed on %s — install via Setup", strings.ToUpper(c.Engine), needBin, miss))
			continue
		}
		isKernelCand := c.Engine == "gre" || c.Engine == "ip6gre" || c.Engine == "ipip" || c.Engine == "vxlan"
		isEphemDirect := c.Engine == "backhaul" || c.Engine == "rathole"
		isRawUDP := (c.Engine == "backhaul" && strings.EqualFold(c.Transport, "udp")) || (c.Engine == "mpulse" && mpulseIsUDPOnly(c.Transport)) || (c.Engine == "backpack" && backpackIsUDPOnly(c.Transport))
		isUDPCarrier := isRawUDP || strings.EqualFold(c.Transport, "kcp") || strings.EqualFold(c.Transport, "kcpmux") || strings.EqualFold(c.Transport, "quic") || strings.EqualFold(c.Transport, "quicmux") ||
			(c.Engine == "mpulse" && normalizeMPulseTransport(c.Transport).UDPBased) ||
			(c.Engine == "backpack" && backpackIsUDPBased(c.Transport)) ||
			(c.Engine == "eztunnel" && eztunnelIsUDPBased(c.Transport))

		// IPv6 availability & dual-stack adaptation (GRE 6-to-4 runs over IPv4 SIT and never requires IPv6!)
		if (modeEff == "v6" || modeEff == "6to6" || c.Engine == "ip6gre") && modeEff != "6to4" {
			if !iranHasV6 && !forHasV6 {
				skipReason = "Neither Iran nor Foreign server has a routable IPv6 address"
			} else if !iranHasV6 || !forHasV6 {
				if isEphemDirect {
					if iranHasV6 && !forHasV6 {
						modeEff = "v64"
						res.IPMode = "v64"
						res.Label = strings.Replace(c.Label, "(IPv6)", "(IR v6 ⇄ FR v4)", 1)
						h.benchLog(fmt.Sprintf("Adapting %s -> Dual-stack listener on Iran, IPv4 wire (Foreign has no IPv6)", c.Label))
					} else {
						modeEff = "v46"
						res.IPMode = "v46"
						res.Label = strings.Replace(c.Label, "(IPv6)", "(IR v4 ⇄ FR v6)", 1)
						h.benchLog(fmt.Sprintf("Adapting %s -> IPv4 wire (Iran has no IPv6)", c.Label))
					}
				} else if isKernelCand {
					missingSide := "Foreign"
					if !iranHasV6 {
						missingSide = "Iran"
					}
					skipReason = fmt.Sprintf("%s server has no routable IPv6 (use GRE 6to4 or Mixed 6⇄4)", missingSide)
				}
			}
		}
		if skipReason != "" {
			failCand(res, skipReason)
			continue
		}

		// Bidirectional non-blocking network preflight (once per target address)
		effCtrlPort := fixedCtrlPort
		useRevDial := false
		if isEphemDirect {
			ep := benchResolveEndpoint(iran, foreign, modeEff)
			pth, seen := paths[ep.addr]
			if !seen && !isUDPCarrier {
				h.benchMu.Lock()
				h.benchJob.Current = fmt.Sprintf("Preflight Foreign → Iran (%s)...", ep.wire)
				h.benchMu.Unlock()
				h.benchLog(fmt.Sprintf("Preflight: checking Foreign → Iran %s (port=%s)...", ep.addr, func() string {
					if fixedCtrlPort > 0 {
						return strconv.Itoa(fixedCtrlPort)
					}
					return "auto"
				}()))
				pth = h.benchPreflight(iran, foreign, ep, fixedCtrlPort)
				if pth.state == benchPathFail && fixedCtrlPort == 0 && !h.isBenchAborted() {
					stdPorts := []int{443, 8443, 2053, 5201, 3080, 8080}
					busyIran := h.benchBusyPorts(iran, stdPorts...)
					for _, sp := range stdPorts {
						if busyIran[sp] || h.isBenchAborted() {
							continue
						}
						h.benchLog(fmt.Sprintf("Random port blocked on Iran — trying standard free port :%d...", sp))
						if fb := h.benchPreflight(iran, foreign, ep, sp); fb.state == benchPathOK {
							pth = fb
							h.benchLog(fmt.Sprintf("Auto-fallback found open port :%d on Iran (%s)!", sp, ep.wire))
							break
						}
					}
				}
				if pth.state == benchPathFail && !h.isBenchAborted() {
					revMode := modeEff
					if revMode == "v64" {
						revMode = "v46"
					} else if revMode == "v46" {
						revMode = "v64"
					}
					revEp := benchResolveEndpoint(foreign, iran, revMode)
					h.benchLog(fmt.Sprintf("Foreign → Iran blocked — probing reverse direction: Iran → Foreign %s...", revEp.addr))
					rpf := h.benchPreflight(foreign, iran, revEp, fixedCtrlPort)
					if rpf.state == benchPathFail && fixedCtrlPort == 0 && !h.isBenchAborted() {
						stdPorts := []int{443, 8443, 2053, 5201, 3080, 8080}
						busyFor := h.benchBusyPorts(foreign, stdPorts...)
						for _, sp := range stdPorts {
							if busyFor[sp] || h.isBenchAborted() {
								continue
							}
							if fb := h.benchPreflight(foreign, iran, revEp, sp); fb.state == benchPathOK {
								rpf = fb
								break
							}
						}
					}
					if rpf.state == benchPathOK {
						pth = benchPath{state: benchPathOK, port: rpf.port, revDial: true}
						h.benchLog(fmt.Sprintf("Iran → Foreign (%s :%d) IS OPEN! Switching benchmark to IR→FR Dial mode.", revEp.wire, rpf.port))
					} else {
						pth.reason = "BOTH Foreign→Iran & Iran→Foreign TCP timed out (" + pth.reason + ")"
					}
				}
				paths[ep.addr] = pth
				switch pth.state {
				case benchPathOK:
					if !pth.revDial {
						h.benchLog(fmt.Sprintf("Preflight OK: Foreign → Iran over %s works (:%d)", ep.wire, pth.port))
					}
				case benchPathFail:
					h.benchLog("Preflight warning: " + pth.reason + " — running real protocol test anyway")
				default:
					h.benchLog("Preflight inconclusive (" + pth.reason + ") — continuing")
				}
				if h.isBenchAborted() {
					aborted = true
					break
				}
			}
			if pth.revDial {
				useRevDial = true
			}
			if fixedCtrlPort == 0 && pth.state == benchPathOK && pth.port > 0 && pth.port < benchCtrlLo {
				effCtrlPort = pth.port
			}
		}

		// Determine listener & dialer nodes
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

		needIranCtrl := !isEphemDirect || !useRevDial
		needForCtrl := !isEphemDirect || useRevDial
		candCtrlPort, candDataPort, perr := h.benchPickPorts(iran, foreign, usedPorts, effCtrlPort, needIranCtrl, needForCtrl)
		if perr != nil {
			failCand(res, perr.Error())
			continue
		}

		ephemTag := benchRandHex(3)
		ephemID := int64(benchIDBase + benchRandInt(1, 65000))
		ephemSub := fmt.Sprintf("10.%d.%d", benchRandInt(241, 249), benchRandInt(10, 240))
		ephemTok := "mcb_" + benchRandHex(6)
		dir := "/tmp/mc-bench-" + ephemTag
		fwTag := "mc_bench_" + ephemTag
		mpIface := ""
		if c.Engine == "mpulse" && mpulseIsKernelTransport(c.Transport) {
			mpIface = mpulseIfaceName(ephemTok, ephemID, c.Transport)
		}

		h.benchLog(fmt.Sprintf("Testing %s [tag=%s ctrl=:%d data=:%d]...", res.Label, ephemTag, candCtrlPort, candDataPort))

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
			go func() { defer cwg.Done(); _ = h.runOnServer(iran, teardownCand, 20*time.Second) }()
			go func() { defer cwg.Done(); _ = h.runOnServer(foreign, teardownCand, 20*time.Second) }()
			cwg.Wait()
		}

		// STEP A (SINK-FIRST): Launch dual TCP+UDP sink on cliNode BEFORE starting the tunnel!
		// Eliminates the Backhaul 3s localChannel race condition completely.
		srvSink := fmt.Sprintf(`command -v python3 >/dev/null 2>&1 || { echo "SINK_ERR=python3 not installed on %[4]s"; exit 0; }
rm -rf %[1]s && mkdir -p %[1]s
cat <<'PYEOF' > %[1]s/sink.py
%[2]sPYEOF
setsid python3 %[1]s/sink.py %[3]d 80 %[1]s </dev/null >%[1]s/sink.log 2>&1 &
echo $! > %[1]s/sink.pid
command -v ss >/dev/null 2>&1 || { sleep 0.5; echo SINK_OK; exit 0; }
for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
  if ss -tln 2>/dev/null | awk 'NR>1{print $4}' | grep -Eq '(:|\.)%[3]d$'; then echo SINK_OK; exit 0; fi
  sleep 0.15
done
echo "SINK_ERR=$(tail -n 2 %[1]s/sink.log 2>/dev/null | tr '\n' ' ')"
`, dir, benchSinkPy, candDataPort, cliLabel)

		sinkOut := h.runOnServer(cliNode, srvSink, 14*time.Second)
		if !strings.Contains(sinkOut.Output, "SINK_OK") {
			msg := strings.TrimSpace(strings.ReplaceAll(stripANSI(sinkOut.Output), "\n", " "))
			if msg == "" && sinkOut.Err != nil {
				msg = sinkOut.Err.Error()
			}
			if len(msg) > 200 {
				msg = msg[:197] + "..."
			}
			doTeardown()
			failCand(res, "Sink failed to start on "+cliLabel+": "+msg)
			continue
		}

		// STEP B: Start ephemeral tunnel (listener first, then dialer for userspace; parallel for kernel/paqet)
		var rI, rF sshclient.Result
		if isEphemDirect {
			srvStart, cliStart := buildEphemeralUserspaceBench(ephemTag, c.Engine, c.Transport, effModeExec, ephemTok, candCtrlPort, candDataPort, srvNode, cliNode)
			rI = h.runOnServer(srvNode, srvStart, 30*time.Second)
			if rI.Err == nil {
				rF = h.runOnServer(cliNode, cliStart, 30*time.Second)
			}
		} else {
			transMode := c.Transport + "@" + modeEff
			tun := &db.Tunnel{
				ID:         ephemID,
				Name:       "bench-" + ephemTag,
				Engine:     c.Engine,
				Transport:  transMode,
				TunnelPort: candCtrlPort,
				Token:      ephemTok,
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
				rF = h.runOnServer(foreign, benchBasePrep+fwOpen+forDeploy, 22*time.Second)
				if rF.Err == nil {
					rI = h.runOnServer(iran, benchBasePrep+fwOpen+iranDeploy, 22*time.Second)
				}
			} else if tunnelBaseNeedsIranFirst(c.Engine, c.Transport) {
				rI = h.runOnServer(iran, benchBasePrep+fwOpen+iranDeploy, 22*time.Second)
				if rI.Err == nil {
					rF = h.runOnServer(foreign, benchBasePrep+fwOpen+forDeploy, 22*time.Second)
				}
			} else {
				var wg sync.WaitGroup
				wg.Add(2)
				go func() { defer wg.Done(); rI = h.runOnServer(iran, benchBasePrep+fwOpen+iranDeploy, 35*time.Second) }()
				go func() { defer wg.Done(); rF = h.runOnServer(foreign, benchBasePrep+fwOpen+forDeploy, 35*time.Second) }()
				wg.Wait()
			}
		}

		if rI.Err != nil || rF.Err != nil {
			cleanTail := func(side string, r sshclient.Result) string {
				raw := stripANSI(r.Output)
				var lines []string
				for _, ln := range strings.Split(raw, "\n") {
					t := strings.TrimSpace(ln)
					if t == "" || strings.Contains(t, "Applying TCP optimizations") || strings.Contains(t, "Successfully set ") {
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
					return side + ": " + detail
				}
				return stripANSI(formatTunnelSideErr(side, r))
			}
			var errs []string
			if rI.Err != nil {
				errs = append(errs, cleanTail(srvLabel, rI))
			}
			if rF.Err != nil {
				errs = append(errs, cleanTail(cliLabel, rF))
			}
			errMsg := strings.Join(errs, " | ")
			if errMsg == "" {
				errMsg = "Start failed"
			}
			doTeardown()
			failCand(res, strings.TrimSpace(errMsg))
			continue
		}

		if h.isBenchAborted() {
			aborted = true
			doTeardown()
			break
		}

		// STEP C: Wait for forwarded data port to appear on srvNode (TCP or UDP depending on transport)
		if isEphemDirect {
			ssFlag := "-tln"
			ssCol := "$4"
			if isRawUDP {
				ssFlag = "-uln"
				ssCol = "$4"
			}
			waitEst := fmt.Sprintf(`if command -v ss >/dev/null 2>&1; then
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do
    if [ -f %[1]s/tun.pid ] && ! kill -0 "$(cat %[1]s/tun.pid 2>/dev/null)" 2>/dev/null; then
      echo "PROC_DIED"
      break
    fi
    ss %[2]s 2>/dev/null | awk 'NR>1{print %[3]s}' | grep -Eq '(:|\.)%[4]d$' && { echo "PORT_READY"; break; }
    sleep 0.5
  done
fi
sleep 0.6`, dir, ssFlag, ssCol, candDataPort)
			_ = h.runOnServer(srvNode, waitEst, 12*time.Second)
		} else {
			time.Sleep(1800 * time.Millisecond)
		}

		if h.isBenchAborted() {
			aborted = true
			doTeardown()
			break
		}

		// STEP D: Run resilient end-to-end probe & throughput benchmark on srvNode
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

		workers := 6
		if strings.HasPrefix(strings.ToLower(c.Transport), "xhttp") || strings.HasPrefix(strings.ToLower(c.Transport), "quic") {
			workers = 3
		}

		var cliTest string
		if isRawUDP {
			cliTest = "command -v python3 >/dev/null 2>&1 || { echo 'WORK_ERR=python3 not installed'; exit 0; }\n" +
				"python3 - " + sshclient.ShQuote(targetHost) + " " + strconv.Itoa(candDataPort) + " <<'PYEOF' 2>&1\n" +
				benchClientUdpPy + "PYEOF\n"
		} else {
			cliTest = "command -v python3 >/dev/null 2>&1 || { echo 'WORK_ERR=python3 not installed'; exit 0; }\n" +
				"python3 - " + sshclient.ShQuote(targetHost) + " " + strconv.Itoa(candDataPort) + " " + strconv.Itoa(workers) + " <<'PYEOF' 2>&1\n" +
				benchClientTcpPy + "PYEOF\n"
		}

		testOut := h.runOnServer(srvNode, cliTest, 45*time.Second)
		cliMbps := parseIperfMbps(testOut.Output)
		pingMs, jitterMs, lossPct := 0.0, 0.0, 100.0
		if m := tcpPingRe.FindStringSubmatch(testOut.Output); len(m) == 2 {
			pingMs, _ = strconv.ParseFloat(m[1], 64)
		}
		if m := tcpJitterRe.FindStringSubmatch(testOut.Output); len(m) == 2 {
			jitterMs, _ = strconv.ParseFloat(m[1], 64)
		}
		if m := tcpLossRe.FindStringSubmatch(testOut.Output); len(m) == 2 {
			lossPct, _ = strconv.ParseFloat(m[1], 64)
		}

		// STEP E: Verify true server-side received bytes from sink_stats.txt on cliNode
		var sinkTcpRx, sinkUdpRx int64
		stRes := h.runOnServer(cliNode, fmt.Sprintf("sleep 0.25; cat %s/sink_stats.txt 2>/dev/null || true", dir), 6*time.Second)
		if m := sinkTcpRxRe.FindStringSubmatch(stRes.Output); len(m) == 2 {
			sinkTcpRx, _ = strconv.ParseInt(m[1], 10, 64)
		}
		if m := sinkUdpRxRe.FindStringSubmatch(stRes.Output); len(m) == 2 {
			sinkUdpRx, _ = strconv.ParseInt(m[1], 10, 64)
		}

		mbps := cliMbps
		if isRawUDP {
			udpDur := 3.2
			if m := udpDurRe.FindStringSubmatch(testOut.Output); len(m) == 2 {
				if v, err := strconv.ParseFloat(m[1], 64); err == nil && v >= 0.5 {
					udpDur = v
				}
			}
			if sinkUdpRx > 0 {
				mbps = math.Round(((float64(sinkUdpRx)*8.0)/(udpDur*1e6))*10) / 10
			} else {
				mbps = 0
			}
		} else if mbps == 0 && sinkTcpRx > 0 {
			mbps = math.Round(((float64(sinkTcpRx)*8.0)/(4.5*1e6))*10) / 10
		}

		if mbps > 0 {
			res.OK = true
			res.Mbps = mbps
			res.PingMs = math.Round(pingMs*10) / 10
			res.JitterMs = math.Round(jitterMs*10) / 10
			res.LossPct = lossPct
			carrierLbl := "Direct " + strings.ToUpper(modeEff)
			if isEphemDirect {
				ep := benchResolveEndpoint(srvNode, cliNode, effModeExec)
				switch modeEff {
				case "v64":
					carrierLbl = "Dual-stack (IR v6) • " + ep.wire + " wire"
				case "v46":
					carrierLbl = "IR v4 • " + ep.wire + " wire"
				default:
					carrierLbl = "Direct " + ep.wire
				}
				if useRevDial {
					carrierLbl += " (IR→FR Dial)"
				}
			}
			res.Details = fmt.Sprintf("%s • %s • Jitter %.1fms • Loss %.0f%%", strings.ToUpper(c.Engine), carrierLbl, res.JitterMs, res.LossPct)
			h.benchLog(fmt.Sprintf("%s -> %.1f Mbps | RTT %.1f ms | Loss %.0f%%", res.Label, mbps, res.PingMs, lossPct))
		} else {
			// Truthful diagnostics: NEVER hide WORK_ERR behind [INFO] lines!
			workErr := ""
			for _, ln := range strings.Split(testOut.Output, "\n") {
				tr := strings.TrimSpace(ln)
				if strings.HasPrefix(tr, "WORK_ERR=") {
					workErr = strings.TrimSpace(strings.TrimPrefix(tr, "WORK_ERR="))
				}
			}
			if workErr == "" && testOut.Err != nil {
				workErr = testOut.Err.Error()
			}
			if workErr == "" && isRawUDP && sinkUdpRx == 0 {
				workErr = "UDP packets sent from Iran did not reach Foreign sink (UDP blocked on path)"
			}

			var diagCmd string
			if isEphemDirect {
				// Strictly extract ONLY genuine WARN / ERROR / FATAL lines (never [INFO]!)
				diagCmd = fmt.Sprintf(`cat %s/run.log 2>/dev/null | sed -r 's/\x1B\[[0-9;]*[mK]//g' | grep -viE '\[INFO\]|Applying TCP optimizations|Successfully set |sniffer service' | grep -iE '\[ERRO|\[FATA|\[WARN|err|fail|refused|timeout|denied|closed|unreachable|unable|invalid|reset|eof|deadline|panic' | tail -n 2`, dir)
			} else {
				diagCmd = fmt.Sprintf(`journalctl -u mcontrol-tun-%d.service -n 12 --no-pager -o cat 2>/dev/null | sed -r 's/\x1B\[[0-9;]*[mK]//g' | grep -iE 'err|fail|refused|timeout|denied|closed|unreachable|unable|invalid|warn' | tail -n 2`, ephemID)
			}
			var dS, dC, stIr, stFr sshclient.Result
			var dwg sync.WaitGroup
			dwg.Add(2)
			go func() {
				defer dwg.Done()
				dS = h.runOnServer(srvNode, diagCmd, 5*time.Second)
				if c.Engine == "mpulse" {
					stIr = h.runOnServer(iran, fmt.Sprintf("curl -fsS --max-time 1.5 http://127.0.0.1:%d/stats 2>/dev/null || true", mpulseStatsPort(ephemID)), 3*time.Second)
				}
			}()
			go func() {
				defer dwg.Done()
				dC = h.runOnServer(cliNode, diagCmd, 5*time.Second)
				if c.Engine == "mpulse" {
					stFr = h.runOnServer(foreign, fmt.Sprintf("curl -fsS --max-time 1.5 http://127.0.0.1:%d/stats 2>/dev/null || true", mpulseStatsPort(ephemID)), 3*time.Second)
				}
			}()
			dwg.Wait()

			var reasons []string
			if c.Engine == "mpulse" {
				extractLE := func(raw string) string {
					var m struct { LastError string `json:"last_error"` }
					if json.Unmarshal([]byte(strings.TrimSpace(raw)), &m) == nil { return strings.TrimSpace(m.LastError) }
					return ""
				}
				if le := extractLE(stFr.Output); le != "" {
					reasons = append(reasons, "Foreign MPulse: "+le)
				} else if le := extractLE(stIr.Output); le != "" {
					reasons = append(reasons, "Iran MPulse: "+le)
				}
			}
			if workErr != "" {
				reasons = append(reasons, workErr)
			}
			if s := stripANSI(strings.ReplaceAll(dC.Output, "\n", " | ")); s != "" {
				reasons = append(reasons, cliLabel+": "+s)
			}
			if s := stripANSI(strings.ReplaceAll(dS.Output, "\n", " | ")); s != "" {
				reasons = append(reasons, srvLabel+": "+s)
			}
			shortErr := fmt.Sprintf("No throughput on :%d (0 Mbps)", candCtrlPort)
			if len(reasons) > 0 {
				joined := strings.Join(reasons, " • ")
				if len(joined) > 260 {
					joined = joined[:257] + "..."
				}
				shortErr = joined
			}
			res.OK = false
			res.LossPct = lossPct
			res.Error = shortErr
			h.benchLog(fmt.Sprintf("%s [:%d] -> 0 Mbps (%s)", res.Label, candCtrlPort, shortErr))
		}

		doTeardown()
		pushResult(res)
	}

	rankBenchResults(results, profile)
	if aborted {
		h.benchLog("Benchmark stopped by user. Ephemeral sandboxes destroyed.")
	} else {
		h.benchLog("All candidates tested from scratch & ephemeral sandboxes destroyed.")
	}
	h.benchMu.Lock()
	h.benchStop = false
	h.benchJob.Results = results
	h.benchJob.Running = false
	h.benchJob.Done = true
	h.benchJob.Stopped = aborted
	h.benchJob.DoneCount = len(results)
	if !aborted {
		h.benchJob.Percent = 100
		h.benchJob.Current = "Benchmark Complete!"
	} else {
		h.benchJob.Current = fmt.Sprintf("Stopped (%d / %d tested)", len(results), len(cands))
	}
	logsCopy := strings.Join(h.benchJob.Logs, "\n")
	h.benchMu.Unlock()

	if resBytes, err := json.Marshal(results); err == nil {
		_, _ = h.store.AddBenchmarkRun(&db.BenchmarkRun{
			IranName:    iran.Name,
			ForeignName: foreign.Name,
			Profile:     profile,
			ResultsJSON: string(resBytes),
			LogsText:    logsCopy,
		})
	}
}

func rankBenchResults(results []BenchResult, profile string) {
	maxMbps := 1.0
	minPing := 9999.0
	for _, r := range results {
		if r.OK && r.Mbps > maxMbps {
			maxMbps = r.Mbps
		}
		if r.OK && r.PingMs > 0 && r.PingMs < minPing {
			minPing = r.PingMs
		}
	}
	wSpeed, wPing, wStab := 0.45, 0.30, 0.25
	if profile == "speed" {
		wSpeed, wPing, wStab = 0.65, 0.15, 0.20
	} else if profile == "ping" {
		wSpeed, wPing, wStab = 0.20, 0.60, 0.20
	}
	for i := range results {
		if !results[i].OK {
			results[i].Score = 0
			continue
		}
		sNorm := results[i].Mbps / maxMbps
		pNorm := 0.7
		if results[i].PingMs > 0 && minPing < 9999 {
			pNorm = math.Min(1.0, minPing/results[i].PingMs)
		}
		stabNorm := math.Max(0.0, 1.0-(results[i].LossPct/100.0))
		sc := int(math.Round((sNorm*wSpeed + pNorm*wPing + stabNorm*wStab) * 100))
		if profile == "balanced" {
			trLow := strings.ToLower(strings.TrimSpace(results[i].Transport))
			engLow := strings.ToLower(strings.TrimSpace(results[i].Engine))
			switch trLow {
			case "reality", "realitymux", "xhttps", "xhttpsmux", "tlsmux", "tls-mux", "pulse-mtls", "pulse-reality", "pulse-realitymux", "pulse-xhttps", "pulse-xhttpsmux", "pulse-xhttp", "pulse-xhttpmux", "pulse-tls", "pulse-tlsmux", "pulse-kcp", "pulse-kcpmux", "pulse-udp", "pulse-splice", "tls-rev", "wss-rev", "hybrid", "wssmux", "tls", "wss", "mtls", "mwss", "grpc", "grpcmux", "pulse-grpc", "pulse-ws", "pulse-stealth":
				sc += 6
			}
			if engLow == "gre" || engLow == "ip6gre" || engLow == "ipip" || (engLow == "backhaul" && (trLow == "tcp" || trLow == "tcpmux")) || (engLow == "rathole" && trLow == "tcp") {
				sc -= 4
			}
		}
		if sc < 1 {
			sc = 1
		} else if sc > 100 {
			sc = 100
		}
		results[i].Score = sc
	}
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Score != results[j].Score {
			return results[i].Score > results[j].Score
		}
		return results[i].Mbps > results[j].Mbps
	})
	for i := range results {
		results[i].Rank = i + 1
	}
}
