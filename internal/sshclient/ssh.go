package sshclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"errors"
	"net/http"
	"os/exec"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

// ErrHostKeyChanged is returned when a server presents a different host key than the pinned one.
var ErrHostKeyChanged = errors.New("HOST KEY CHANGED: possible man-in-the-middle, or the server was reinstalled (reset the pinned key to trust the new one)")

// ErrInternalAddress is returned when a PublicOnly dial attempts to reach a private, loopback, or host-local IP.
var ErrInternalAddress = errors.New("internal or local addresses are not allowed for this account")

// RemoteExitError represents a non-zero exit status from Peer Agent /exec or detached SSH commands.
type RemoteExitError struct {
	Code int
}

func (e *RemoteExitError) Error() string {
	return fmt.Sprintf("exit status %d", e.Code)
}

var sshCGNATNet = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

func isInternalDialIP(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || sshCGNATNet.Contains(ip) {
		return true
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
				return true
			}
		}
	}
	return false
}

func dialTCPDirect(addr string, timeout time.Duration, publicOnly bool) (net.Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	if publicOnly {
		d.Control = func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil || isInternalDialIP(net.ParseIP(host)) {
				return ErrInternalAddress
			}
			return nil
		}
	}
	return d.Dial("tcp", addr)
}

// Target describes one SSH endpoint.
type Target struct {
	Host       string
	Port       int
	User       string
	Secret     string // password, or an unencrypted PEM private key when AuthType == "key"
	AuthType   string // "password" or "key"
	KnownKey   string // pinned SHA256 host-key fingerprint; "" means trust on first use
	SocksProxy string // optional local SOCKS5 proxy e.g. 127.0.0.1:10808
	PublicOnly bool   // if true, block loopback/private/CGNAT/local-interface targets at dial time
}

type ProbeResult struct {
	Online         bool   `json:"online"`
	CPU            string `json:"cpu"`
	RAM            string `json:"ram"`
	Uptime         string `json:"uptime"`
	IPv4           string `json:"ipv4"`
	IPv6           string `json:"ipv6"`
	NetRx          string `json:"net_rx"`
	NetTx          string `json:"net_tx"`
	InstalledTools string `json:"installed_tools"`
	CoreInstalled  bool   `json:"core_installed"`
	CoreVersion    string `json:"core_version"`
	HostKey        string `json:"host_key"`
	AgentCertFP    string `json:"agent_cert_fp,omitempty"`
	PingMs         string `json:"ping_ms,omitempty"`
	HostKeyChanged bool   `json:"host_key_changed"`
	Error          string `json:"error,omitempty"`
}

type Result struct {
	Output  string
	HostKey string
	Err     error
}

const maxOutput = 256 * 1024

type limitedBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *limitedBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if room := maxOutput - b.buf.Len(); room > 0 {
		if len(p) > room {
			b.buf.Write(p[:room])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *limitedBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// ValidateKey checks that a PEM private key can be parsed (passphrase-protected keys are rejected).
func ValidateKey(pem string) error {
	_, err := ssh.ParsePrivateKey([]byte(pem))
	return err
}

// ShQuote wraps a string in single quotes for safe use inside a POSIX shell command.
func ShQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func authMethods(t Target) ([]ssh.AuthMethod, error) {
	if t.AuthType == "key" {
		signer, err := ssh.ParsePrivateKey([]byte(t.Secret))
		if err != nil {
			return nil, err
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	}
	return []ssh.AuthMethod{
		ssh.Password(t.Secret),
		ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range answers {
				answers[i] = t.Secret
			}
			return answers, nil
		}),
	}, nil
}

// dial connects with a hard deadline covering TCP connect + SSH handshake and enforces host-key pinning.

func DialViaSOCKS5(proxyAddr, targetAddr string, timeout time.Duration) (net.Conn, error) {
	return dialViaSOCKS5(proxyAddr, targetAddr, timeout)
}

func dialViaSOCKS5(proxyAddr, targetAddr string, timeout time.Duration) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port: %s", portStr)
	}
	conn, err := net.DialTimeout("tcp", proxyAddr, timeout)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		conn.Close()
		return nil, err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil || resp[0] != 0x05 || resp[1] != 0x00 {
		conn.Close()
		return nil, errors.New("socks5 handshake failed")
	}
	if len(host) > 255 {
		conn.Close()
		return nil, errors.New("hostname too long")
	}
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
	req = append(req, host...)
	var pbuf [2]byte
	binary.BigEndian.PutUint16(pbuf[:], uint16(port))
	req = append(req, pbuf[0], pbuf[1])
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != 0x05 || hdr[1] != 0x00 {
		conn.Close()
		return nil, fmt.Errorf("socks5 connect failed (rep=%d)", hdr[1])
	}
	var skip int
	switch hdr[3] {
	case 0x01:
		skip = 6
	case 0x04:
		skip = 18
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			conn.Close()
			return nil, err
		}
		skip = int(lb[0]) + 2
	}
	if skip > 0 {
		if _, err := io.ReadFull(conn, make([]byte, skip)); err != nil {
			conn.Close()
			return nil, err
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// Dial opens a raw SSH client connection (supporting SOCKS5 proxy and host-key pinning).
// FetchHostKey connects to an SSH endpoint and captures its live SHA256 host-key fingerprint
// during the initial handshake without requiring valid login credentials.
func FetchHostKey(host string, port int, socksProxy string, timeout time.Duration) (string, error) {
	if port <= 0 {
		port = 22
	}
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	seen := ""
	errStop := errors.New("hostkey_captured")
	cfg := &ssh.ClientConfig{
		User: "root",
		Auth: []ssh.AuthMethod{},
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			seen = ssh.FingerprintSHA256(key)
			return errStop
		},
		Timeout: timeout,
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	var (
		conn net.Conn
		err  error
	)
	if socksProxy != "" {
		conn, err = dialViaSOCKS5(socksProxy, addr, timeout)
	} else {
		conn, err = net.DialTimeout("tcp", addr, timeout)
	}
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	_, _, _, err = ssh.NewClientConn(conn, addr, cfg)
	if seen != "" {
		return seen, nil
	}
	return "", err
}

func Dial(t Target, timeout time.Duration) (*ssh.Client, string, error) {
	return dial(t, timeout)
}

func dial(t Target, timeout time.Duration) (*ssh.Client, string, error) {
	auth, err := authMethods(t)
	if err != nil {
		return nil, "", err
	}
	seen := ""
	cfg := &ssh.ClientConfig{
		User: t.User,
		Auth: auth,
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			fp := ssh.FingerprintSHA256(key)
			seen = fp
			if t.KnownKey != "" && t.KnownKey != fp {
				return ErrHostKeyChanged
			}
			return nil
		},
		Timeout: timeout,
	}
	addr := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	var conn net.Conn
	if t.SocksProxy != "" && !t.PublicOnly {
		conn, err = dialViaSOCKS5(t.SocksProxy, addr, timeout)
	} else {
		conn, err = dialTCPDirect(addr, timeout, t.PublicOnly)
	}
	if err != nil {
		return nil, "", err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	sc, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		conn.Close()
		return nil, seen, err
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(sc, chans, reqs), seen, nil
}

// Run executes one command and returns its combined output.
func isSSHTransportDrop(err error) bool {
	if err == nil || IsExitError(err) {
		return false
	}
	var exitMissing *ssh.ExitMissingError
	if errors.As(err, &exitMissing) {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "eof") || strings.Contains(s, "broken pipe") ||
		strings.Contains(s, "connection reset") || strings.Contains(s, "use of closed")
}

func isSafeForDetachedRetry(cmd string) bool {
	// Never transparently replay non-idempotent append/chunked transfer commands on SSH drops.
	if strings.Contains(cmd, ">>") || strings.Contains(cmd, "base64 -d") {
		return false
	}
	return true
}

func runOnceDirect(t Target, cmd string, dialTimeout, runTimeout time.Duration) Result {
	client, fp, err := dial(t, dialTimeout)
	if err != nil {
		return Result{HostKey: fp, Err: err}
	}
	defer client.Close()

	out := &limitedBuf{}
	done := make(chan error, 1)
	var sessMu sync.Mutex
	var activeSess *ssh.Session
	go func() {
		sess, serr := client.NewSession()
		if serr != nil {
			done <- serr
			return
		}
		sessMu.Lock()
		activeSess = sess
		sessMu.Unlock()
		defer sess.Close()
		sess.Stdout = out
		sess.Stderr = out
		done <- sess.Run(cmd)
	}()
	timer := time.NewTimer(runTimeout)
	defer timer.Stop()
	select {
	case err = <-done:
	case <-timer.C:
		err = errors.New("command timed out")
		sessMu.Lock()
		s := activeSess
		sessMu.Unlock()
		if s != nil {
			_ = s.Signal(ssh.SIGKILL)
		}
		_ = client.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
	return Result{Output: strings.TrimSpace(out.String()), HostKey: fp, Err: err}
}

var detachedJobSeq atomic.Uint64

func runDetachedSSH(t Target, cmd string, dialTimeout, runTimeout time.Duration) Result {
	jobID := fmt.Sprintf("mcjob_%d_%d_%d", time.Now().UnixNano(), os.Getpid(), detachedJobSeq.Add(1))
	jobDir := "/tmp/" + jobID
	b64 := base64.StdEncoding.EncodeToString([]byte(cmd))
	startSh := fmt.Sprintf(`mkdir -p %[1]s && chmod 700 %[1]s && printf '%%s' %[2]s | base64 -d > %[1]s/run.sh && chmod 700 %[1]s/run.sh && ( setsid bash -c 'bash %[1]s/run.sh > %[1]s/out.log 2>&1; ec=$?; printf "%%s\n" "$ec" > %[1]s/rc.tmp && mv -f %[1]s/rc.tmp %[1]s/rc' </dev/null >/dev/null 2>&1 & echo $! > %[1]s/pid ) && echo MC_JOB_STARTED`, jobDir, ShQuote(b64))
	startRes := runOnceDirect(t, startSh, dialTimeout, 12*time.Second)
	if startRes.Err != nil || !strings.Contains(startRes.Output, "MC_JOB_STARTED") {
		_ = runOnceDirect(t, "rm -rf "+jobDir, dialTimeout, 5*time.Second)
		return startRes
	}
	const doneMarker = "MC_JOB_DONE:"
	deadline := time.Now().Add(runTimeout)
	for time.Now().Before(deadline) {
		time.Sleep(1500 * time.Millisecond)
		// Stream output directly without command substitution so NUL bytes or profile banners never break parsing.
		pollSh := fmt.Sprintf(`if [ -f %[1]s/rc ]; then rc=$(tr -dc '0-9-' < %[1]s/rc 2>/dev/null); printf '\nMC_JOB_DONE:%%s\n' "$rc"; tail -c 245760 %[1]s/out.log 2>/dev/null || true; else echo MC_JOB_RUN; fi`, jobDir)
		pr := runOnceDirect(t, pollSh, dialTimeout, 10*time.Second)
		if pr.Err != nil {
			continue
		}
		if idx := strings.Index(pr.Output, doneMarker); idx >= 0 {
			_ = runOnceDirect(t, "rm -rf "+jobDir, dialTimeout, 5*time.Second)
			rest := pr.Output[idx+len(doneMarker):]
			rcLine, body, _ := strings.Cut(rest, "\n")
			rcNum, perr := strconv.Atoi(strings.TrimSpace(rcLine))
			if perr != nil {
				return Result{Output: strings.TrimSpace(body), HostKey: pr.HostKey, Err: errors.New("detached command returned invalid exit status")}
			}
			if rcNum != 0 {
				return Result{Output: strings.TrimSpace(body), HostKey: pr.HostKey, Err: &RemoteExitError{Code: rcNum}}
			}
			return Result{Output: strings.TrimSpace(body), HostKey: pr.HostKey, Err: nil}
		}
	}
	killSh := fmt.Sprintf(`if [ -f %[1]s/pid ]; then p=$(tr -dc '0-9' < %[1]s/pid 2>/dev/null); [ -n "$p" ] && kill -KILL -- -"$p" "$p" 2>/dev/null || true; fi; rm -rf %[1]s`, jobDir)
	_ = runOnceDirect(t, killSh, dialTimeout, 6*time.Second)
	return Result{HostKey: startRes.HostKey, Err: errors.New("detached command timed out")}
}

// Run executes cmd via fast direct SSH first, automatically falling back to short-connection
// detached job polling if a long idempotent command is cut mid-flight by an unstable SSH link.
func Run(t Target, cmd string, dialTimeout, runTimeout time.Duration) Result {
	res := runOnceDirect(t, cmd, dialTimeout, runTimeout)
	if res.Err != nil && runTimeout >= 20*time.Second && isSSHTransportDrop(res.Err) && isSafeForDetachedRetry(cmd) {
		return runDetachedSSH(t, cmd, dialTimeout, runTimeout)
	}
	return res
}

const probeScript = `
s1=$(head -n1 /proc/stat 2>/dev/null)
n1=$(awk '/:/ && !/^[[:space:]]*(lo|docker|veth|br-|virbr|mctun|sit|mpl3_|mpmsh_|mpip_|mcvip|gre|ip6gre|ip6tnl|ipip|tunl|vxlan|wg|tun|tap|tailscale|ifb|dummy|erspan)/{sub(/^[^:]*:/," "); rx+=$1; tx+=$9} END{printf "%.0f %.0f", rx, tx}' /proc/net/dev 2>/dev/null)
sleep 0.6
s2=$(head -n1 /proc/stat 2>/dev/null)
n2=$(awk '/:/ && !/^[[:space:]]*(lo|docker|veth|br-|virbr|mctun|sit|mpl3_|mpmsh_|mpip_|mcvip|gre|ip6gre|ip6tnl|ipip|tunl|vxlan|wg|tun|tap|tailscale|ifb|dummy|erspan)/{sub(/^[^:]*:/," "); rx+=$1; tx+=$9} END{printf "%.0f %.0f", rx, tx}' /proc/net/dev 2>/dev/null)
cpu=$(printf '%s\n%s\n' "$s1" "$s2" | awk 'NR==1{for(i=2;i<=8;i++)t1+=$i; i1=$5+$6} NR==2{for(i=2;i<=8;i++)t2+=$i; i2=$5+$6; d=t2-t1; if(d>0) printf "%.0f%%", (d-(i2-i1))*100/d}')
[ -z "$cpu" ] && cpu="0%"
ram=$(awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} END{if(t>0) printf "%.0f%%", (t-a)*100/t}' /proc/meminfo 2>/dev/null)
[ -z "$ram" ] && ram="0%"
up=$(awk '{d=int($1/86400); h=int(($1%86400)/3600); m=int(($1%3600)/60); if(d>0) printf "%dd %dh %dm", d, h, m; else if(h>0) printf "%dh %dm", h, m; else printf "%dm", m}' /proc/uptime 2>/dev/null)
[ -z "$up" ] && up="---"
is_priv_v4() {
  case "$1" in
    10.*|127.*|169.254.*|192.168.*|0.*) return 0 ;;
    172.1[6-9].*|172.2[0-9].*|172.3[0-1].*) return 0 ;;
    100.6[4-9].*|100.[7-9][0-9].*|100.1[0-1][0-9].*|100.12[0-7].*) return 0 ;;
    *) return 1 ;;
  esac
}
ip4=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}')
if [ -z "$ip4" ] || is_priv_v4 "$ip4"; then
  pub4=$(ip -4 -o addr show scope global 2>/dev/null | awk '{split($4,a,"/"); print a[1]}' | while read -r _c; do is_priv_v4 "$_c" || { echo "$_c"; break; }; done)
  [ -n "$pub4" ] && ip4="$pub4"
fi
[ -z "$ip4" ] && ip4="N/A"
ip6=$(ip -6 route get 2606:4700:4700::1111 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}')
[ -z "$ip6" ] && ip6="N/A"
rx_bps=$(awk -v a="$n1" -v b="$n2" 'BEGIN{split(a,x); split(b,y); d=(y[1]-x[1])/0.6; if(d<0)d=0; if(d>=1048576) printf "%.1f MB/s", d/1048576; else if(d>=1024) printf "%.1f KB/s", d/1024; else printf "%.0f B/s", d}')
tx_bps=$(awk -v a="$n1" -v b="$n2" 'BEGIN{split(a,x); split(b,y); d=(y[2]-x[2])/0.6; if(d<0)d=0; if(d>=1048576) printf "%.1f MB/s", d/1048576; else if(d>=1024) printf "%.1f KB/s", d/1024; else printf "%.0f B/s", d}')
inst=0; ver=""; tools=""
is_valid_bin() {
  local p="$1" mg=""
  [ -f "$p" ] && [ -s "$p" ] && [ -x "$p" ] || return 1
  if command -v od >/dev/null 2>&1; then
    mg=$(od -An -tx1 -N4 "$p" 2>/dev/null | tr -d ' \n\r')
    case "$mg" in 7f454c46*|2321*) ;; *) return 1 ;; esac
  fi
  return 0
}
find_bin() {
  local b="$1" d="" p=""
  for d in /usr/local/bin /usr/bin /bin "/opt/$b"; do
    p="$d/$b"; is_valid_bin "$p" && { echo "$p"; return 0; }
  done
  p=$(command -v "$b" 2>/dev/null || true)
  [ -n "$p" ] && is_valid_bin "$p" && { echo "$p"; return 0; }
  return 1
}
extract_semver() {
  printf '%s\n' "$1" | head -n 6 | sed -E 's/\x1B\[[0-9;]*[mK]//g' | grep -oE 'v?[0-9]+\.[0-9]+(\.[0-9]+)?([-._][A-Za-z0-9]+)*' | head -n 1
}
ver_of() {
  local b="$1" p="$2" raw="" rv="" v=""
  [ -n "$p" ] || p=$(find_bin "$b" || true)
  [ -n "$p" ] || return 0
  case "$b" in
    mpulse)
      raw=$(timeout 2 "$p" --version 2>&1 || timeout 2 "$p" -version 2>&1 || true)
      extract_semver "$raw"
      ;;
    bh|backhaul)
      raw=$(timeout 2 "$p" -v 2>&1 || true)
      v=$(extract_semver "$raw")
      [ -z "$v" ] && { raw=$(timeout 2 "$p" --version 2>&1 || true); v=$(extract_semver "$raw"); }
      printf '%s\n' "$v"
      ;;
    xray)
      raw=$(timeout 2 "$p" version 2>&1 | head -n 2 || true)
      extract_semver "$raw"
      ;;
    rathole)
      raw=$(timeout 2 "$p" --version 2>&1 || timeout 2 "$p" -V 2>&1 || true)
      rv=$(printf '%s\n' "$raw" | grep -iE 'Build[[:space:]]+Version|Package[[:space:]]+Version|Semver' | head -n 1 || true)
      [ -z "$rv" ] && rv=$(printf '%s\n' "$raw" | grep -iE '^rathole[[:space:]]+v?[0-9]+\.[0-9]+' | head -n 1 || true)
      [ -z "$rv" ] && rv=$(printf '%s\n' "$raw" | grep -ivE 'timestamp|commit|rustc|cargo|target|profile|features|date' | grep -E 'v?[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1 || true)
      extract_semver "$rv"
      ;;
    wattun)
      raw=$(timeout 2 "$p" -version 2>&1 || timeout 2 "$p" --version 2>&1 || true)
      extract_semver "$raw"
      ;;
    *)
      for flag in --version -v -V version; do
        raw=$(timeout 2 "$p" "$flag" 2>&1 || true)
        v=$(extract_semver "$raw")
        if [ -n "$v" ]; then printf '%s\n' "$v"; return 0; fi
      done
      ;;
  esac
}
for t in mpulse wattun bh backhaul rathole paqet xray iperf3; do
  tp=$(find_bin "$t" || true)
  if [ -n "$tp" ]; then
    [ "$t" = "backhaul" ] && find_bin bh >/dev/null 2>&1 && continue
    v_str=$(ver_of "$t" "$tp")
    if [ -n "$v_str" ]; then
      tools="${tools:+$tools,}$t($v_str)"
    else
      tools="${tools:+$tools,}$t"
    fi
    if [ "$t" = "bh" ] || [ "$t" = "backhaul" ]; then
      inst=1
      [ -n "$v_str" ] && ver="$v_str"
    fi
  fi
done
if [ "$inst" = "0" ] && systemctl list-units --type=service --state=active 'mcontrol-agent*.service' --no-legend 2>/dev/null | grep -q 'mcontrol-agent'; then
  inst=1
  ver="agent-v4.1"
fi
printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' "$cpu" "$ram" "$up" "$inst" "$ver" "$ip4" "$ip6" "$rx_bps" "$tx_bps" "$tools"
`

// ToolsVersionProbeScript extracts installed tunnel engines & their clean versions for Peer Agent nodes.
const ToolsVersionProbeScript = `is_valid_bin() {
  local p="$1" mg=""
  [ -f "$p" ] && [ -s "$p" ] && [ -x "$p" ] || return 1
  if command -v od >/dev/null 2>&1; then
    mg=$(od -An -tx1 -N4 "$p" 2>/dev/null | tr -d ' \n\r')
    case "$mg" in 7f454c46*|2321*) ;; *) return 1 ;; esac
  fi
  return 0
}
find_bin() {
  local b="$1" d="" p=""
  for d in /usr/local/bin /usr/bin /bin "/opt/$b"; do
    p="$d/$b"; is_valid_bin "$p" && { echo "$p"; return 0; }
  done
  p=$(command -v "$b" 2>/dev/null || true)
  [ -n "$p" ] && is_valid_bin "$p" && { echo "$p"; return 0; }
  return 1
}
extract_semver() {
  printf '%s\n' "$1" | head -n 6 | sed -E 's/\x1B\[[0-9;]*[mK]//g' | grep -oE 'v?[0-9]+\.[0-9]+(\.[0-9]+)?([-._][A-Za-z0-9]+)*' | head -n 1
}
ver_of() {
  local b="$1" p="$2" raw="" rv="" v=""
  [ -n "$p" ] || p=$(find_bin "$b" || true)
  [ -n "$p" ] || return 0
  case "$b" in
    mpulse)
      raw=$(timeout 2 "$p" --version 2>&1 || timeout 2 "$p" -version 2>&1 || true)
      extract_semver "$raw"
      ;;
    bh|backhaul)
      raw=$(timeout 2 "$p" -v 2>&1 || true)
      v=$(extract_semver "$raw")
      [ -z "$v" ] && { raw=$(timeout 2 "$p" --version 2>&1 || true); v=$(extract_semver "$raw"); }
      printf '%s\n' "$v"
      ;;
    xray)
      raw=$(timeout 2 "$p" version 2>&1 | head -n 2 || true)
      extract_semver "$raw"
      ;;
    rathole)
      raw=$(timeout 2 "$p" --version 2>&1 || timeout 2 "$p" -V 2>&1 || true)
      rv=$(printf '%s\n' "$raw" | grep -iE 'Build[[:space:]]+Version|Package[[:space:]]+Version|Semver' | head -n 1 || true)
      [ -z "$rv" ] && rv=$(printf '%s\n' "$raw" | grep -iE '^rathole[[:space:]]+v?[0-9]+\.[0-9]+' | head -n 1 || true)
      [ -z "$rv" ] && rv=$(printf '%s\n' "$raw" | grep -ivE 'timestamp|commit|rustc|cargo|target|profile|features|date' | grep -E 'v?[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1 || true)
      extract_semver "$rv"
      ;;
    wattun)
      raw=$(timeout 2 "$p" -version 2>&1 || timeout 2 "$p" --version 2>&1 || true)
      extract_semver "$raw"
      ;;
    *)
      for flag in --version -v -V version; do
        raw=$(timeout 2 "$p" "$flag" 2>&1 || true)
        v=$(extract_semver "$raw")
        if [ -n "$v" ]; then printf '%s\n' "$v"; return 0; fi
      done
      ;;
  esac
}
tools=""; bhv=""
for t in mpulse wattun bh backhaul rathole paqet xray iperf3; do
  tp=$(find_bin "$t" || true)
  if [ -n "$tp" ]; then
    [ "$t" = "backhaul" ] && find_bin bh >/dev/null 2>&1 && continue
    v_str=$(ver_of "$t" "$tp")
    if [ -n "$v_str" ]; then tools="${tools:+$tools,}$t($v_str)"; else tools="${tools:+$tools,}$t"; fi
    if [ "$t" = "bh" ] || [ "$t" = "backhaul" ]; then [ -n "$v_str" ] && bhv="$v_str"; fi
  fi
done
printf 'TOOLS|%s|%s\n' "$tools" "$bhv"
`

func Probe(t Target) ProbeResult {
	res := Run(t, probeScript, 8*time.Second, 20*time.Second)
	if res.Err != nil {
		p := ProbeResult{CPU: "---", RAM: "---", Uptime: "---", HostKey: res.HostKey, Error: res.Err.Error()}
		if strings.Contains(p.Error, "HOST KEY CHANGED") {
			p.HostKeyChanged = true
		}
		return p
	}
	lines := strings.Split(res.Output, "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	parts := strings.Split(last, "|")
	if len(parts) < 5 {
		return ProbeResult{Online: true, CPU: "0%", RAM: "0%", Uptime: "---", HostKey: res.HostKey, Error: "unexpected probe output"}
	}
	pr := ProbeResult{
		Online:        true,
		CPU:           parts[0],
		RAM:           parts[1],
		Uptime:        parts[2],
		CoreInstalled: parts[3] == "1",
		CoreVersion:   strings.TrimSpace(parts[4]),
		HostKey:       res.HostKey,
	}
	if len(parts) >= 10 {
		pr.IPv4 = parts[5]
		pr.IPv6 = parts[6]
		pr.NetRx = parts[7]
		pr.NetTx = parts[8]
		pr.InstalledTools = parts[9]
	}
	return pr
}

// ServiceAction controls the core's systemd service. action must be pre-validated by the caller.
func ServiceAction(t Target, action, service string) Result {
	svc := ShQuote(service)
	var cmd string
	switch action {
	case "logs":
		cmd = "journalctl -u " + svc + " -n 120 --no-pager 2>&1"
	case "status":
		cmd = "systemctl status " + svc + " --no-pager -l 2>&1 | head -n 40"
	default: // start | stop | restart
		cmd = "systemctl " + action + " " + svc + " 2>&1; echo; systemctl is-active " + svc + " 2>&1"
	}
	return Run(t, cmd, 10*time.Second, 40*time.Second)
}

// IsExitError reports whether err means "the command ran but exited non-zero" (as opposed to a connection failure).
func IsExitError(err error) bool {
	var e *ssh.ExitError
	if errors.As(err, &e) {
		return true
	}
	var re *RemoteExitError
	return errors.As(err, &re)
}

type SpeedResult struct {
	Target     string `json:"target,omitempty"`
	PingMs     string `json:"ping_ms"`
	DownloadMB string `json:"download_mbps"`
	UploadMB   string `json:"upload_mbps"`
	Server     string `json:"server,omitempty"`
	Error      string `json:"error,omitempty"`
}

const SpeedtestCmd = `
export HOME="${HOME:-/root}"
export XDG_CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}"
mkdir -p "$XDG_CONFIG_HOME/ookla" 2>/dev/null || true
_spd_tmp="/tmp/.mc_spd_$$"
if command -v speedtest >/dev/null 2>&1 && speedtest --accept-license --accept-gdpr -f csv >"$_spd_tmp" 2>/dev/null; then
  awk -F',' '{gsub(/"/,""); printf "%.1f|%.1f|%.1f\n", $3, ($6*8)/1000000, ($7*8)/1000000}' "$_spd_tmp"
  rm -f "$_spd_tmp"
  exit 0
fi
rm -f "$_spd_tmp"
if command -v speedtest-cli >/dev/null 2>&1; then
  out=$(speedtest-cli --simple 2>/dev/null || true)
  p=$(echo "$out" | awk '/Ping:/{printf "%.1f", $2}')
  d=$(echo "$out" | awk '/Download:/{printf "%.1f", $2}')
  u=$(echo "$out" | awk '/Upload:/{printf "%.1f", $2}')
  if [ -n "$d" ] && [ -n "$u" ]; then
    printf '%s|%s|%s\n' "${p:-N/A}" "$d" "$u"
    exit 0
  fi
fi
ping_ms=$(ping -c 2 -W 2 1.1.1.1 2>/dev/null | awk -F'/' 'END{if(NF>=5) printf "%.1f", $5; else print "N/A"}')
[ -z "$ping_ms" ] && ping_ms="N/A"
dl_bps=$(curl -4 -s -o /dev/null --max-time 8 -w '%{speed_download}' https://speed.cloudflare.com/__down?bytes=10000000 2>/dev/null || echo 0)
dl_mbps=$(awk -v b="$dl_bps" 'BEGIN{printf "%.1f", (b*8)/1000000}')
ul_bps=$(dd if=/dev/zero bs=1M count=4 2>/dev/null | curl -4 -s -o /dev/null --max-time 8 -X POST --data-binary @- -w '%{speed_upload}' https://speed.cloudflare.com/__up 2>/dev/null || echo 0)
ul_mbps=$(awk -v b="$ul_bps" 'BEGIN{printf "%.1f", (b*8)/1000000}')
printf '%s|%s|%s\n' "$ping_ms" "$dl_mbps" "$ul_mbps"
`

// MeasurePingFromMaster measures latency from the Master server to a target host (ICMP with TCP RTT fallback).
func MeasurePingFromMaster(host string, port int) string {
	return MeasurePingSmart(host, port, 0, "")
}

// MeasurePingSmart always measures real direct RTT from the Master server itself (e.g. Iran -> Foreign)
// via ICMP ping first, then direct TCP connect (SSH / Agent port), even when management traffic uses Outbound.
// It deliberately avoids timing local Xray SOCKS5 CONNECT replies (which return in ~0.5ms on loopback).
func MeasurePingSmart(host string, sshPort, agentPort int, _ string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return "N/A"
	}
	if sshPort <= 0 {
		sshPort = 22
	}
	// 1) Direct ICMP ping from Master (true Iran -> Target latency)
	pCtx, pCancel := context.WithTimeout(context.Background(), 4*time.Second)
	out, err := exec.CommandContext(pCtx, "ping", "-c", "1", "-W", "2", "--", host).CombinedOutput()
	pCancel()
	if err == nil {
		s := string(out)
		if idx := strings.Index(s, "time="); idx >= 0 {
			rest := s[idx+5:]
			if sp := strings.IndexAny(rest, " \n"); sp > 0 {
				return strings.TrimSpace(rest[:sp]) + " ms"
			}
		}
	}
	// 2) Direct TCP connect RTT from Master (if ICMP is filtered)
	for _, p := range []int{sshPort, agentPort, 443, 80} {
		if p <= 0 {
			continue
		}
		start := time.Now()
		c, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(p)), 2200*time.Millisecond)
		if err == nil {
			c.Close()
			ms := float64(time.Since(start).Microseconds()) / 1000.0
			if ms < 0.1 {
				ms = 0.1
			}
			return fmt.Sprintf("%.1f ms", ms)
		}
	}
	return "N/A"
}

// MeasureOutboundPing measures TRUE end-to-end RTT from Master through Xray SOCKS5 Outbound
// to the target server (avoiding fake loopback CONNECT timing by waiting for remote TLS/HTTP
// or SSH banner bytes).
func MeasureOutboundPing(host string, sshPort, agentPort int, peerCode, socksProxy string) string {
	host = strings.TrimSpace(host)
	if host == "" || socksProxy == "" {
		return ""
	}
	if peerCode != "" {
		if pr := ProbePeer(host, agentPort, peerCode, socksProxy); pr.Online && pr.PingMs != "" {
			return pr.PingMs
		}
	}
	if sshPort <= 0 {
		sshPort = 22
	}
	start := time.Now()
	c, err := dialViaSOCKS5(socksProxy, net.JoinHostPort(host, strconv.Itoa(sshPort)), 4*time.Second)
	if err != nil {
		return "N/A"
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
	buf := make([]byte, 16)
	if n, err := c.Read(buf); err != nil || n == 0 {
		return "N/A"
	}
	return fmt.Sprintf("%.1f ms", float64(time.Since(start).Microseconds())/1000.0)
}

func ParseSpeedOutput(out string) SpeedResult {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		ln := strings.TrimSpace(lines[i])
		if strings.HasPrefix(ln, "MC_SPD_ERR|") {
			return SpeedResult{PingMs: "N/A", DownloadMB: "0.0", UploadMB: "0.0", Error: strings.TrimPrefix(ln, "MC_SPD_ERR|")}
		}
		if strings.HasPrefix(ln, "MC_SPD_OK|") {
			parts := strings.Split(strings.TrimPrefix(ln, "MC_SPD_OK|"), "|")
			if len(parts) >= 3 {
				sr := SpeedResult{PingMs: strings.TrimSpace(parts[0]), DownloadMB: strings.TrimSpace(parts[1]), UploadMB: strings.TrimSpace(parts[2])}
				if len(parts) >= 4 {
					sr.Server = strings.TrimSpace(parts[3])
				}
				return sr
			}
		}
	}
	last := strings.TrimSpace(lines[len(lines)-1])
	parts := strings.Split(last, "|")
	if len(parts) < 3 {
		return SpeedResult{PingMs: "N/A", DownloadMB: "0.0", UploadMB: "0.0", Error: "speedtest failed"}
	}
	sr := SpeedResult{PingMs: strings.TrimSpace(parts[0]), DownloadMB: strings.TrimSpace(parts[1]), UploadMB: strings.TrimSpace(parts[2])}
	if len(parts) >= 4 {
		sr.Server = strings.TrimSpace(parts[3])
	}
	return sr
}

type OoklaCandidate struct {
	ID   string
	Host string
}

var (
	ooklaDirMu    sync.Mutex
	ooklaDirCache = map[string]struct {
		at   time.Time
		list []OoklaCandidate
	}{}
)

// DiscoverOoklaServers queries Ookla's live server directory from Master (using SOCKS5 proxy if configured,
// with fast 3s timeout and 30-min cache) and stops immediately once >=5 active servers are found.
func DiscoverOoklaServers(target, socksProxy string) []OoklaCandidate {
	t := strings.ToLower(strings.TrimSpace(target))
	if t != "iran" && t != "foreign" {
		return nil
	}
	ooklaDirMu.Lock()
	if ent, ok := ooklaDirCache[t]; ok && time.Since(ent.at) < 30*time.Minute && len(ent.list) > 0 {
		out := append([]OoklaCandidate(nil), ent.list...)
		ooklaDirMu.Unlock()
		return out
	}
	ooklaDirMu.Unlock()

	queries := []string{"Frankfurt", "Amsterdam"}
	if t == "iran" {
		queries = []string{"Tehran", "Iran"}
	}

	var transportsToClose []*http.Transport
	defer func() {
		for _, tr := range transportsToClose {
			tr.CloseIdleConnections()
		}
	}()
	makeClient := func(px string) *http.Client {
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		}
		if px != "" {
			tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialViaSOCKS5(px, addr, 2500*time.Millisecond)
			}
		} else {
			d := &net.Dialer{Timeout: 2500 * time.Millisecond}
			tr.DialContext = d.DialContext
		}
		transportsToClose = append(transportsToClose, tr)
		return &http.Client{Transport: tr, Timeout: 3 * time.Second}
	}

	clients := []*http.Client{}
	if strings.TrimSpace(socksProxy) != "" {
		clients = append(clients, makeClient(strings.TrimSpace(socksProxy)))
	}
	clients = append(clients, makeClient(""))

	seen := map[string]bool{}
	var res []OoklaCandidate

	for _, cl := range clients {
		for _, q := range queries {
			u := "https://www.speedtest.net/api/js/servers?engine=js&https_functional=true&search=" + q + "&limit=8"
			req, err := http.NewRequest("GET", u, nil)
			if err != nil {
				continue
			}
			req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36")
			req.Header.Set("Accept", "application/json")
			resp, err := cl.Do(req)
			if err != nil {
				continue
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || len(body) == 0 {
				continue
			}
			var items []struct {
				ID      json.RawMessage `json:"id"`
				Host    string          `json:"host"`
				Country string          `json:"country"`
			}
			if json.Unmarshal(body, &items) != nil {
				continue
			}
			for _, it := range items {
				idStr := strings.Trim(strings.TrimSpace(string(it.ID)), `"`)
				if idStr == "" || seen[idStr] {
					continue
				}
				isAllDigits := true
				for _, ch := range idStr {
					if ch < '0' || ch > '9' {
						isAllDigits = false
						break
					}
				}
				if !isAllDigits {
					continue
				}
				cLow := strings.ToLower(strings.TrimSpace(it.Country))
				isIr := strings.Contains(cLow, "iran")
				if (t == "iran" && !isIr) || (t == "foreign" && isIr) {
					continue
				}
				rawHost := strings.TrimSpace(it.Host)
				var hb strings.Builder
				for _, ch := range rawHost {
					if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '-' || ch == ':' {
						hb.WriteRune(ch)
					}
				}
				hostClean := hb.String()
				seen[idStr] = true
				res = append(res, OoklaCandidate{ID: idStr, Host: hostClean})
				if len(res) >= 8 {
					break
				}
			}
			if len(res) >= 5 {
				break
			}
		}
		if len(res) > 0 {
			break
		}
	}

	if len(res) > 0 {
		ooklaDirMu.Lock()
		ooklaDirCache[t] = struct {
			at   time.Time
			list []OoklaCandidate
		}{at: time.Now(), list: append([]OoklaCandidate(nil), res...)}
		ooklaDirMu.Unlock()
	}
	return res
}

// BuildServerSpeedtestCmd builds a fast, self-contained shell script that finds the nearest live Ookla
// server for the requested region ("iran" or "foreign") and runs an official Ookla speedtest.
func BuildServerSpeedtestCmd(target, serverRole string, candidates []OoklaCandidate) string {
	t := strings.ToLower(strings.TrimSpace(target))
	if t != "iran" && t != "foreign" {
		return SpeedtestCmd
	}
	role := strings.ToLower(strings.TrimSpace(serverRole))
	if role != "iran" {
		role = "foreign"
	}
	var candLines []string
	for _, c := range candidates {
		if c.ID != "" {
			candLines = append(candLines, c.ID+"|"+c.Host)
		}
	}
	candStr := strings.Join(candLines, " ")

	return fmt.Sprintf(`export HOME="${HOME:-/root}"
export XDG_CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}"
mkdir -p "$XDG_CONFIG_HOME/ookla" 2>/dev/null || true

TARGET="%s"
NODE_ROLE="%s"
MASTER_CANDS=%s
LAST_ERR=""

SPD_BIN=$(command -v speedtest 2>/dev/null || true)
[ -z "$SPD_BIN" ] && [ -x /usr/local/bin/speedtest ] && SPD_BIN="/usr/local/bin/speedtest"

if [ -n "$SPD_BIN" ]; then
  if ! "$SPD_BIN" --accept-license --accept-gdpr --version 2>&1 | grep -qi "Ookla"; then
    SPD_BIN=""
  fi
fi

if [ -z "$SPD_BIN" ]; then
  ARCH=$(uname -m 2>/dev/null || echo x86_64)
  OOKLA_ARCH="x86_64"
  case "$ARCH" in aarch64|arm64) OOKLA_ARCH="aarch64" ;; esac
  TMP_SP="/tmp/.mc_ookla_$$.tgz"
  if curl -4 -fsSL --max-time 10 "https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-linux-${OOKLA_ARCH}.tgz" -o "$TMP_SP" 2>/dev/null; then
    tar -xzf "$TMP_SP" -C /usr/local/bin speedtest 2>/dev/null && chmod 755 /usr/local/bin/speedtest && SPD_BIN="/usr/local/bin/speedtest"
  fi
  rm -f "$TMP_SP"
fi

parse_ookla_out() {
  local raw="$1"
  local want_tgt="$2"
  if command -v python3 >/dev/null 2>&1; then
    printf '%%s' "$raw" | python3 -c '
import sys, json
want = sys.argv[1]
txt = sys.stdin.read()
dec = json.JSONDecoder()
res = None
i = 0
n = len(txt)
while i < n:
  j = txt.find("{", i)
  if j < 0: break
  try:
    obj, end = dec.raw_decode(txt, j)
    if isinstance(obj, dict) and obj.get("type") == "result":
      res = obj
      break
    i = end
  except Exception:
    i = j + 1
if not res:
  sys.exit(1)
p = float((res.get("ping") or {}).get("latency", 0) or 0)
dl = float((res.get("download") or {}).get("bandwidth", 0) or 0) * 8.0 / 1000000.0
ul = float((res.get("upload") or {}).get("bandwidth", 0) or 0) * 8.0 / 1000000.0
if dl <= 0 and ul <= 0:
  sys.exit(1)
sv = res.get("server") or {}
ctry = str(sv.get("country") or "").strip()
is_ir = ("iran" in ctry.lower())
if want == "iran" and ctry and not is_ir:
  print("WRONG_REGION|" + ctry)
  sys.exit(2)
if want == "foreign" and ctry and is_ir:
  print("WRONG_REGION|" + ctry)
  sys.exit(2)
name = str(sv.get("name") or "").replace("|", " ").strip()
loc = str(sv.get("location") or "").replace("|", " ").strip()
lbl = name
if loc and loc.lower() not in name.lower():
  lbl = (name + " · " + loc).strip(" ·")
print("MC_SPD_OK|{:.1f}|{:.1f}|{:.1f}|{}".format(p, dl, ul, lbl))
' "$want_tgt" 2>/dev/null
    return $?
  elif command -v jq >/dev/null 2>&1; then
    printf '%%s' "$raw" | jq -r 'select(.type=="result") | "MC_SPD_OK|\((.ping.latency // 0)*10|round/10)|\(((.download.bandwidth // 0)*8/1000000)*10|round/10)|\(((.upload.bandwidth // 0)*8/1000000)*10|round/10)|\(.server.name // "")"' 2>/dev/null
    return $?
  fi
  return 1
}

extract_ookla_err() {
  local blob="$1"
  if command -v python3 >/dev/null 2>&1; then
    printf '%%s' "$blob" | python3 -c '
import sys, json
txt = sys.stdin.read().strip()
if not txt: sys.exit(0)
dec = json.JSONDecoder()
i = 0; n = len(txt); msg = ""
while i < n:
  j = txt.find("{", i)
  if j < 0: break
  try:
    obj, end = dec.raw_decode(txt, j)
    if isinstance(obj, dict) and (obj.get("type") == "error" or obj.get("level") == "error" or obj.get("error")):
      m = str(obj.get("message") or obj.get("error") or "").strip()
      if m: msg = m
    i = end
  except Exception:
    i = j + 1
if not msg:
  for ln in reversed(txt.splitlines()):
    s = ln.strip()
    if s and not s.startswith("{"):
      msg = s
      break
if msg:
  print(msg.replace("|", " ")[:110])
' 2>/dev/null
  else
    printf '%%s\n' "$blob" | grep -iE 'error|failed|timeout|unable|denied' | head -n 1 | tr -d '\r|' | cut -c1-110
  fi
}

run_ookla_test() {
  local sid="$1"
  local want="$2"
  local errf="/tmp/.mc_spd_err_$$"
  local out=""
  local rc=0
  if [ -n "$sid" ]; then
    out=$(timeout 35 "$SPD_BIN" --accept-license --accept-gdpr -s "$sid" -f json 2>"$errf") || rc=$?
  else
    out=$(timeout 35 "$SPD_BIN" --accept-license --accept-gdpr -f json 2>"$errf") || rc=$?
  fi
  local err_raw=""
  [ -s "$errf" ] && err_raw=$(cat "$errf" 2>/dev/null || true)
  rm -f "$errf"

  if [ -n "$out" ]; then
    local parsed
    parsed=$(parse_ookla_out "$out" "$want" || true)
    if echo "$parsed" | grep -q '^MC_SPD_OK|'; then
      echo "$parsed"
      return 0
    fi
    if echo "$parsed" | grep -q '^WRONG_REGION|'; then
      return 2
    fi
  fi

  if [ "$rc" -eq 124 ]; then
    LAST_ERR="Ookla timed out (35s)"
  else
    local emsg=""
    [ -n "$err_raw" ] && emsg=$(extract_ookla_err "$err_raw" || true)
    [ -z "$emsg" ] && [ -n "$out" ] && emsg=$(extract_ookla_err "$out" || true)
    [ -n "$emsg" ] && LAST_ERR="$emsg"
  fi
  return 1
}

if [ -n "$SPD_BIN" ]; then
  # 1. Same-region: run native auto-nearest Ookla ONCE (only fall through on GeoIP WRONG_REGION)
  if [ "$TARGET" = "$NODE_ROLE" ]; then
    same_rc=0
    run_ookla_test "" "$TARGET" || same_rc=$?
    if [ "$same_rc" -eq 0 ]; then
      exit 0
    fi
    if [ "$same_rc" -ne 2 ]; then
      if [ -n "$LAST_ERR" ]; then
        echo "MC_SPD_ERR|${LAST_ERR}"
      else
        echo "MC_SPD_ERR|Ookla speedtest failed (${TARGET})"
      fi
      exit 0
    fi
  fi

  # 2. Collect candidates (skip -L on cross-region where -L only lists local servers!)
  CAND_LIST="$MASTER_CANDS"
  if [ "$TARGET" = "$NODE_ROLE" ]; then
    NEAR_TXT=$(timeout 5 "$SPD_BIN" --accept-license --accept-gdpr -L 2>/dev/null || true)
    if [ -n "$NEAR_TXT" ]; then
      if [ "$TARGET" = "iran" ]; then
        TXT_IDS=$(printf '%%s\n' "$NEAR_TXT" | awk 'tolower($0) ~ /iran/ && $1 ~ /^[0-9]+$/ {print $1"|"}' | head -n 4 | tr '\n' ' ')
      else
        TXT_IDS=$(printf '%%s\n' "$NEAR_TXT" | awk 'tolower($0) !~ /iran/ && $1 ~ /^[0-9]+$/ {print $1"|"}' | head -n 4 | tr '\n' ' ')
      fi
      CAND_LIST="$TXT_IDS $CAND_LIST"
    fi
  fi

  if [ -z "$(echo "$CAND_LIST" | tr -d '[:space:]')" ]; then
    Q1="Frankfurt"
    [ "$TARGET" = "iran" ] && Q1="Tehran"
    API_RAW=$(curl -4 -fsS --max-time 3 -A "Mozilla/5.0" "https://www.speedtest.net/api/js/servers?engine=js&https_functional=true&search=${Q1}&limit=8" 2>/dev/null || true)
    if [ -n "$API_RAW" ] && command -v python3 >/dev/null 2>&1; then
      API_CANDS=$(printf '%%s' "$API_RAW" | python3 -c '
import sys, json
want = sys.argv[1]
try:
  arr = json.load(sys.stdin)
  for s in arr:
    c = str(s.get("country", "")).lower()
    is_ir = ("iran" in c)
    if (want == "iran" and is_ir) or (want == "foreign" and not is_ir):
      sid = str(s.get("id", "")).strip()
      h = str(s.get("host", "")).strip()
      if sid.isdigit():
        print("{}|{}".format(sid, h))
except Exception:
  pass
' "$TARGET" 2>/dev/null | tr '\n' ' ')
      CAND_LIST="$CAND_LIST $API_CANDS"
    fi
  fi

  # Verified active backup IDs
  if [ "$TARGET" = "iran" ]; then
    CAND_LIST="$CAND_LIST 61326| 18512| 57696| 32500| 4317| 69708|"
  else
    CAND_LIST="$CAND_LIST 30907| 40504| 3587| 22059| 17392| 29076|"
  fi

  # 3. Fast 1.2s parallel TCP RTT probe to pick the nearest reachable candidate
  SORTED_IDS=""
  if [ -n "$(echo "$CAND_LIST" | tr -d '[:space:]')" ] && command -v python3 >/dev/null 2>&1; then
    SORTED_IDS=$(python3 -c '
import sys, socket, time, threading
raw = sys.argv[1].split()
seen = set()
cands = []
for tok in raw:
  if "|" in tok:
    sid, hp = tok.split("|", 1)
  else:
    sid, hp = tok, ""
  if not sid.isdigit() or sid in seen: continue
  seen.add(sid)
  cands.append((sid, hp))
results = []
fallback = []
lock = threading.Lock()
def probe(sid, hp):
  if not hp:
    with lock: fallback.append(sid)
    return
  host, port = hp, 8080
  if ":" in hp and not hp.startswith("["):
    h0, p0 = hp.rsplit(":", 1)
    if p0.isdigit(): host, port = h0, int(p0)
  try:
    t0 = time.time()
    s = socket.create_connection((host, port), 0.9)
    dt = (time.time() - t0) * 1000.0
    s.close()
    with lock: results.append((dt, sid))
  except Exception:
    with lock: fallback.append(sid)
th = [threading.Thread(target=probe, args=(sid, hp)) for sid, hp in cands[:8]]
for t in th: t.start()
for t in th: t.join(1.2)
results.sort(key=lambda x: x[0])
out = [sid for _, sid in results] + fallback[:2]
print(" ".join(out[:3]))
' "$CAND_LIST" 2>/dev/null || true)
  fi

  if [ -z "$(echo "$SORTED_IDS" | tr -d '[:space:]')" ]; then
    for tok in $CAND_LIST; do
      SORTED_IDS="$SORTED_IDS ${tok%%|*}"
    done
  fi

  # 4. Run official Ookla speedtest ONCE against the single nearest reachable server
  BEST_ID=$(echo "$SORTED_IDS" | awk '{print $1}')
  if [ -n "$BEST_ID" ]; then
    if run_ookla_test "$BEST_ID" "$TARGET"; then
      exit 0
    fi
  fi
fi

# 5. Fast Cloudflare fallback for Foreign (5MB down / 2MB up, 6s max)
if [ "$TARGET" = "foreign" ]; then
  ping_ms=$(ping -c 1 -W 2 1.1.1.1 2>/dev/null | awk -F'/' 'END{if(NF>=5) printf "%%.1f", $5; else print "N/A"}')
  [ -z "$ping_ms" ] && ping_ms="N/A"
  dl_bps=$(curl -4 -s -o /dev/null --max-time 6 -w '%%{speed_download}' https://speed.cloudflare.com/__down?bytes=5000000 2>/dev/null || echo 0)
  dl_mbps=$(awk -v b="$dl_bps" 'BEGIN{printf "%%.1f", (b*8)/1000000}')
  ul_bps=$(dd if=/dev/zero bs=1M count=2 2>/dev/null | curl -4 -s -o /dev/null --max-time 6 -X POST --data-binary @- -w '%%{speed_upload}' https://speed.cloudflare.com/__up 2>/dev/null || echo 0)
  ul_mbps=$(awk -v b="$ul_bps" 'BEGIN{printf "%%.1f", (b*8)/1000000}')
  if [ "$dl_mbps" != "0.0" ] || [ "$ul_mbps" != "0.0" ]; then
    echo "MC_SPD_OK|${ping_ms}|${dl_mbps}|${ul_mbps}|Cloudflare"
    exit 0
  fi
fi

if [ -z "$SPD_BIN" ]; then
  echo "MC_SPD_ERR|Ookla speedtest CLI missing (run Fresh Install)"
elif [ -n "$LAST_ERR" ]; then
  echo "MC_SPD_ERR|${LAST_ERR}"
else
  echo "MC_SPD_ERR|No reachable ${TARGET} Ookla server"
fi
`, t, role, ShQuote(candStr))
}

func RunSpeedtest(t Target) SpeedResult {
	res := Run(t, SpeedtestCmd, 8*time.Second, 25*time.Second)
	if res.Err != nil {
		return SpeedResult{PingMs: "N/A", DownloadMB: "0.0", UploadMB: "0.0", Error: res.Err.Error()}
	}
	return ParseSpeedOutput(res.Output)
}

var (
	pinnedCertMu    sync.RWMutex
	pinnedAgentCert = map[string]string{}
)

func pinKey(host string, port int) string {
	return strings.ToLower(strings.TrimSpace(host)) + ":" + strconv.Itoa(port)
}

func SetAgentCertPin(host string, port int, fp string) {
	fp = strings.ToLower(strings.TrimSpace(fp))
	pinnedCertMu.Lock()
	defer pinnedCertMu.Unlock()
	if fp == "" {
		delete(pinnedAgentCert, pinKey(host, port))
	} else {
		pinnedAgentCert[pinKey(host, port)] = fp
	}
}

func getAgentCertPin(host string, port int) string {
	pinnedCertMu.RLock()
	defer pinnedCertMu.RUnlock()
	return pinnedAgentCert[pinKey(host, port)]
}

var (
	veilCapMu      sync.RWMutex
	veilNoHosts    = map[string]time.Time{}
	peerPoolMu     sync.Mutex
	peerTransports = map[string]*http.Transport{}
)

func getPeerTransport(socksProxy, expectedFP, veilPeerCode string) *http.Transport {
	key := socksProxy + "|" + expectedFP + "|" + veilPeerCode
	peerPoolMu.Lock()
	if tr, ok := peerTransports[key]; ok {
		peerPoolMu.Unlock()
		return tr
	}
	if len(peerTransports) > 128 {
		for k, old := range peerTransports {
			old.CloseIdleConnections()
			delete(peerTransports, k)
		}
	}
	tlsCfg := &tls.Config{InsecureSkipVerify: true}
	if expectedFP != "" {
		fp := expectedFP
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("agent presented no TLS certificate")
			}
			sum := sha256.Sum256(rawCerts[0])
			got := hex.EncodeToString(sum[:])
			if !strings.EqualFold(got, fp) {
				return errors.New("agent TLS certificate pin mismatch")
			}
			return nil
		}
	}
	px := socksProxy
	baseDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dl := 8 * time.Second
		if deadline, ok := ctx.Deadline(); ok {
			if rem := time.Until(deadline); rem > 0 && rem < dl {
				dl = rem
			}
		}
		if px != "" {
			return dialViaSOCKS5(px, addr, dl)
		}
		d := &net.Dialer{Timeout: dl, KeepAlive: 30 * time.Second}
		return d.DialContext(ctx, network, addr)
	}
	tr := &http.Transport{
		TLSClientConfig:     tlsCfg,
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 8 * time.Second,
	}
	if veilPeerCode != "" {
		vcCode := veilPeerCode
		tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			raw, err := baseDial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			vc, err := WrapClientVeil(raw, vcCode)
			if err != nil {
				raw.Close()
				return nil, err
			}
			tc := tls.Client(vc, tlsCfg)
			if err := tc.HandshakeContext(ctx); err != nil {
				vc.Close()
				return nil, err
			}
			return tc, nil
		}
	} else {
		tr.DialContext = baseDial
	}
	peerTransports[key] = tr
	peerPoolMu.Unlock()
	return tr
}

func peerClient(timeout time.Duration, socksProxy, expectedFP, veilPeerCode string) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: getPeerTransport(socksProxy, expectedFP, veilPeerCode),
	}
}

func isPeerTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	es := strings.ToLower(err.Error())
	return strings.Contains(es, "timeout") || strings.Contains(es, "deadline exceeded")
}

func isPlainHTTPFallbackErr(err error) bool {
	if err == nil {
		return false
	}
	es := strings.ToLower(err.Error())
	return strings.Contains(es, "http response to https client") ||
		strings.Contains(es, "first record does not look like a tls handshake") ||
		strings.Contains(es, "oversized record")
}

type cancelReadCloser struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelReadCloser) Close() error {
	err := c.ReadCloser.Close()
	if c.cancel != nil {
		c.cancel()
	}
	return err
}

func peerRequest(method, host string, agentPort int, path, peerCode string, body []byte, timeout time.Duration, socksProxy ...string) (*http.Response, error) {
	if agentPort <= 0 {
		agentPort = 2054
	}
	px := ""
	if len(socksProxy) > 0 {
		px = socksProxy[0]
	}
	hostPort := net.JoinHostPort(host, strconv.Itoa(agentPort))
	pin := getAgentCertPin(host, agentPort)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	wrapResp := func(resp *http.Response, err error) (*http.Response, error) {
		if err != nil {
			cancel()
			return nil, err
		}
		if resp != nil && resp.Body != nil {
			resp.Body = &cancelReadCloser{ReadCloser: resp.Body, cancel: cancel}
		} else {
			cancel()
		}
		return resp, nil
	}

	doReq := func(cl *http.Client, scheme string) (*http.Response, error) {
		u := fmt.Sprintf("%s://%s%s", scheme, hostPort, path)
		var rdr io.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, u, rdr)
		if err != nil {
			return nil, err
		}
		req.Header.Set("X-Peer-Code", peerCode)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return cl.Do(req)
	}

	veilCapMu.RLock()
	skipVeil := time.Since(veilNoHosts[hostPort]) < 5*time.Minute
	veilCapMu.RUnlock()
	triedVeil := false
	if peerCode != "" && !skipVeil {
		triedVeil = true
		resp, err := doReq(peerClient(timeout, px, pin, peerCode), "https")
		if err == nil {
			return wrapResp(resp, nil)
		}
		if strings.Contains(err.Error(), "pin mismatch") || isPeerTimeoutErr(err) {
			return wrapResp(nil, err)
		}
	}

	client := peerClient(timeout, px, pin, "")
	resp, err := doReq(client, "https")
	if err == nil {
		if triedVeil {
			veilCapMu.Lock()
			if len(veilNoHosts) > 256 {
				now := time.Now()
				for k, t := range veilNoHosts {
					if now.Sub(t) >= 5*time.Minute {
						delete(veilNoHosts, k)
					}
				}
			}
			veilNoHosts[hostPort] = time.Now()
			veilCapMu.Unlock()
		}
		return wrapResp(resp, nil)
	}
	if strings.Contains(err.Error(), "pin mismatch") || isPeerTimeoutErr(err) {
		return wrapResp(nil, err)
	}
	if pin == "" && isPlainHTTPFallbackErr(err) {
		return wrapResp(doReq(client, "http"))
	}
	return wrapResp(nil, err)
}

func ProbePeer(host string, agentPort int, peerCode string, socksProxy ...string) ProbeResult {
	start := time.Now()
	resp, err := peerRequest("GET", host, agentPort, "/stats", peerCode, nil, 5*time.Second, socksProxy...)
	if err != nil {
		reason := "peer agent unreachable"
		es := strings.ToLower(err.Error())
		if strings.Contains(es, "timeout") || strings.Contains(es, "deadline exceeded") {
			reason = "timeout (check cloud/server firewall)"
		} else if strings.Contains(es, "connection refused") {
			reason = "connection refused"
		}
		return ProbeResult{Online: false, CPU: "---", RAM: "---", Uptime: "---", Error: reason}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return ProbeResult{Online: false, CPU: "---", RAM: "---", Uptime: "---", Error: fmt.Sprintf("agent HTTP %d", resp.StatusCode)}
	}
	var pr ProbeResult
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512*1024)).Decode(&pr); err != nil {
		return ProbeResult{Online: false, CPU: "---", RAM: "---", Uptime: "---", Error: "invalid agent JSON"}
	}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		sum := sha256.Sum256(resp.TLS.PeerCertificates[0].Raw)
		pr.AgentCertFP = hex.EncodeToString(sum[:])
	}
	pr.PingMs = fmt.Sprintf("%.1f ms", float64(time.Since(start).Microseconds())/1000.0)
	pr.Online = true
	return pr
}

func RunPeerSpeedtest(host string, agentPort int, peerCode string) SpeedResult {
	resp, err := peerRequest("GET", host, agentPort, "/speedtest", peerCode, nil, 30*time.Second)
	if err != nil {
		return SpeedResult{Error: "peer agent unreachable"}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
	}()
	var sr SpeedResult
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512*1024)).Decode(&sr); err != nil {
		return SpeedResult{Error: "invalid speedtest response"}
	}
	return sr
}

func PeerExec(host string, agentPort int, peerCode, command string, timeout time.Duration, socksProxy ...string) Result {
	payload, _ := json.Marshal(map[string]any{"command": command, "timeout": int(timeout.Seconds())})
	resp, err := peerRequest("POST", host, agentPort, "/exec", peerCode, payload, timeout+5*time.Second, socksProxy...)
	if err != nil {
		return Result{Err: fmt.Errorf("peer exec failed: %w", err)}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return Result{Err: fmt.Errorf("peer agent returned HTTP %d (update agent to v2)", resp.StatusCode)}
	}
	var out struct {
		Output string `json:"output"`
		Exit   int    `json:"exit"`
		Error  string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512*1024)).Decode(&out); err != nil {
		return Result{Err: errors.New("invalid agent exec response")}
	}
	if out.Error != "" {
		return Result{Output: out.Output, Err: errors.New(out.Error)}
	}
	if out.Exit != 0 {
		return Result{Output: out.Output, Err: &RemoteExitError{Code: out.Exit}}
	}
	return Result{Output: strings.TrimSpace(out.Output)}
}

func PeerAgentInstallScript(peerCode string, agentPort int) string {
	return PeerAgentInstallScriptV3("", peerCode, "", agentPort, "", false, false)
}

func PeerAgentInstallScriptWithSource(peerCode string, agentPort int, mirrorURL string, isIran bool) string {
	return PeerAgentInstallScriptV3("", peerCode, "", agentPort, mirrorURL, isIran, false)
}

func PeerAgentInstallScriptOpts(peerCode string, agentPort int, mirrorURL string, isIran bool, skipIfPortBusy bool) string {
	return PeerAgentInstallScriptV3("", peerCode, "", agentPort, mirrorURL, isIran, skipIfPortBusy)
}

func PeerAgentInstallScriptFull(peerCode, dropCode string, agentPort int, mirrorURL string, isIran bool, skipIfPortBusy bool) string {
	return PeerAgentInstallScriptV3("", peerCode, dropCode, agentPort, mirrorURL, isIran, skipIfPortBusy)
}

// PeerAgentInstallScriptV3 installs or syncs Peer Agent v3 (Master-IP bound multi-panel auth).
// - Stores master entries as `master_ip|peer_code` in `/etc/mcontrol-agent/peers-<port>.txt`.
// - Multiple Master panels can share the same agent simultaneously without overwriting each other.
// - If a Master panel is wiped and reinstalled on the SAME `masterIP`, re-pairing automatically
//   finds the existing `master_ip|peer_code` entry and returns `SYNCED_KEY:<existing_code>` so
//   the new Master adopts and syncs the exact previous key seamlessly!
func PeerAgentInstallScriptV3(masterIP, peerCode, dropCode string, agentPort int, mirrorURL string, isIran bool, skipIfPortBusy bool) string {
	return PeerAgentInstallScriptV4(masterIP, "", peerCode, dropCode, agentPort, mirrorURL, isIran, skipIfPortBusy)
}

func PeerAgentInstallScriptV4(masterIP, masterURL, peerCode, dropCode string, agentPort int, mirrorURL string, isIran bool, skipIfPortBusy bool) string {
	return PeerAgentInstallScriptWithMaster(masterIP, masterURL, "", peerCode, dropCode, agentPort, mirrorURL, isIran, skipIfPortBusy)
}

func PeerAgentInstallScriptWithMaster(masterIP, masterURL, masterDistBase, peerCode, dropCode string, agentPort int, mirrorURL string, isIran bool, skipIfPortBusy bool) string {
	if agentPort <= 0 {
		agentPort = 2054
	}
	masterIP = strings.TrimSpace(masterIP)
	svcName := fmt.Sprintf("mcontrol-agent-%d.service", agentPort)
	mirrorClean := strings.TrimRight(strings.TrimSpace(mirrorURL), "/")
	agentBinBase := "https://github.com/htzserv/MControl/releases/latest/download"
	if isIran && mirrorClean != "" {
		agentBinBase = mirrorClean
	}
	skipFlag := "0"
	if skipIfPortBusy {
		skipFlag = "1"
	}
	prepDeps := `
if ! command -v python3 >/dev/null 2>&1 || ! command -v openssl >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 openssl >/dev/null 2>&1 || true
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q python3 openssl >/dev/null 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q python3 openssl >/dev/null 2>&1 || true
  fi
fi
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi active; then
  ufw allow %d/tcp >/dev/null 2>&1 || true
elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
  firewall-cmd --permanent --add-port=%d/tcp >/dev/null 2>&1 || true
  firewall-cmd --reload >/dev/null 2>&1 || true
elif command -v iptables >/dev/null 2>&1; then
  iptables -C INPUT -p tcp --dport %d -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport %d -j ACCEPT 2>/dev/null || true
fi

AGENT_PORT=%d
SVC_NAME="%s"
SKIP_BUSY=%s

get_port_pids() {
  local p="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -tlnp 2>/dev/null | awk -v pt=":${p}" '$4 ~ pt"$" {print}' | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u
  elif command -v lsof >/dev/null 2>&1; then
    lsof -t -iTCP:"$p" -sTCP:LISTEN 2>/dev/null | sort -u
  elif command -v fuser >/dev/null 2>&1; then
    fuser "${p}/tcp" 2>/dev/null | tr ' ' '\n' | grep -E '^[0-9]+$' | sort -u
  fi
}

BUSY_PIDS=$(get_port_pids "$AGENT_PORT" || true)
if [ -n "$BUSY_PIDS" ]; then
  if [ "$SKIP_BUSY" = "1" ]; then
    for pid in $BUSY_PIDS; do
      [ -d "/proc/$pid" ] || continue
      comm=$(cat "/proc/$pid/comm" 2>/dev/null || true)
      cmdline=$(tr '\000' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)
      if echo "$cmdline" | grep -q 'mcontrol-agent' && ( [ -x /usr/local/bin/mcontrol-agent ] || grep -q 'MASTER_IP_SYNC' /usr/local/bin/mcontrol-agent.py 2>/dev/null ); then
        mkdir -p /etc/mcontrol-agent
        PF="/etc/mcontrol-agent/peers-${AGENT_PORT}.txt"
        touch "$PF"; chmod 600 "$PF" 2>/dev/null || true
        if [ -n "$MASTER_IP" ] && [ -z "$DROP_CODE" ]; then
          EXISTING=$(awk -F'|' -v ip="$MASTER_IP" '$1 == ip && $2 != "" {print $2; exit}' "$PF" 2>/dev/null || true)
          if [ -n "$EXISTING" ]; then
            echo "SYNCED_KEY:${EXISTING}"
            echo "JOINED:${AGENT_PORT}"
            exit 43
          fi
        fi
        ENTRY="$NEW_CODE"
        [ -n "$MASTER_IP" ] && ENTRY="${MASTER_IP}|${NEW_CODE}"
        grep -qxF "$ENTRY" "$PF" 2>/dev/null || echo "$ENTRY" >> "$PF"
        echo "JOINED:${AGENT_PORT}"
        exit 43
      fi
      echo "PORT_BUSY:${comm:-unknown}(pid=${pid})"
      exit 42
    done
  else
    systemctl stop "$SVC_NAME" 2>/dev/null || true
    [ "$AGENT_PORT" = "2054" ] && systemctl stop mcontrol-agent.service 2>/dev/null || true
    sleep 0.3
    BUSY_PIDS=$(get_port_pids "$AGENT_PORT" || true)
    for pid in $BUSY_PIDS; do
      [ -d "/proc/$pid" ] || continue
      [ "$pid" = "$$" ] || [ "$pid" = "$PPID" ] && continue
      cmdline=$(tr '\000' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)
      comm=$(cat "/proc/$pid/comm" 2>/dev/null || true)
      if echo "$cmdline $comm" | grep -qiE 'mcontrol-agent|mcontrol_agent'; then
        kill -TERM "$pid" 2>/dev/null || true
        sleep 0.4
        kill -9 "$pid" 2>/dev/null || true
      else
        echo "PORT_BUSY:${comm:-unknown}(pid=${pid})"
        exit 42
      fi
    done
    sleep 0.3
  fi
fi`
	prepRendered := fmt.Sprintf(prepDeps, agentPort, agentPort, agentPort, agentPort, agentPort, svcName, skipFlag)
	prepRendered = "MASTER_IP=" + ShQuote(masterIP) + "\nNEW_CODE=" + ShQuote(peerCode) + "\nDROP_CODE=" + ShQuote(dropCode) + "\n" + prepRendered
	mirrorFetch := "" // Embedded v4 agent is already written inline — skip redundant download
	peersBlock := fmt.Sprintf(`
MASTER_IP=%s
NEW_CODE=%s
DROP_CODE=%s
umask 077
PEERS_FILE="/etc/mcontrol-agent/peers-${AGENT_PORT}.txt"
touch "$PEERS_FILE"; chmod 600 "$PEERS_FILE" 2>/dev/null || true
UNITS="/etc/systemd/system/${SVC_NAME}"
[ "$AGENT_PORT" = "2054" ] && UNITS="$UNITS /etc/systemd/system/mcontrol-agent.service"
for U in $UNITS; do
  [ -f "$U" ] || continue
  OLD=$(grep -oE 'MC_PEER=[A-Za-z0-9_-]+' "$U" 2>/dev/null | head -1 | cut -d= -f2)
  OLD_IP=$(grep -oE 'MC_MASTER_IP=[0-9a-fA-F.:_-]+' "$U" 2>/dev/null | head -1 | cut -d= -f2)
  if [ -n "$OLD" ] && [ "$OLD" != "$DROP_CODE" ] && [ "$OLD" != "$NEW_CODE" ]; then
    OLD_ENTRY="$OLD"
    [ -n "$OLD_IP" ] && OLD_ENTRY="${OLD_IP}|${OLD}"
    grep -qF "$OLD" "$PEERS_FILE" 2>/dev/null || echo "$OLD_ENTRY" >> "$PEERS_FILE"
  fi
done
# If same Master IP already has a synced key and we are not rotating (DROP_CODE empty), reuse it!
EFFECTIVE_CODE="$NEW_CODE"
if [ -n "$MASTER_IP" ] && [ -z "$DROP_CODE" ]; then
  EXISTING=$(awk -F'|' -v ip="$MASTER_IP" '$1 == ip && $2 != "" {print $2; exit}' "$PEERS_FILE" 2>/dev/null || true)
  if [ -n "$EXISTING" ]; then
    EFFECTIVE_CODE="$EXISTING"
    echo "SYNCED_KEY:${EXISTING}"
  fi
fi
if [ -n "$DROP_CODE" ]; then
  awk -F'|' -v dc="$DROP_CODE" '$0 != dc && $2 != dc {print}' "$PEERS_FILE" > "$PEERS_FILE.tmp" 2>/dev/null || true
  mv -f "$PEERS_FILE.tmp" "$PEERS_FILE"
  chmod 600 "$PEERS_FILE" 2>/dev/null || true
fi
if [ -n "$MASTER_IP" ]; then
  awk -F'|' -v ip="$MASTER_IP" -v ec="$EFFECTIVE_CODE" '$1 != ip && $0 != ec && $2 != ec {print}' "$PEERS_FILE" > "$PEERS_FILE.tmp" 2>/dev/null || true
  mv -f "$PEERS_FILE.tmp" "$PEERS_FILE"
  echo "${MASTER_IP}|${EFFECTIVE_CODE}" >> "$PEERS_FILE"
  chmod 600 "$PEERS_FILE" 2>/dev/null || true
else
  grep -qxF "$EFFECTIVE_CODE" "$PEERS_FILE" 2>/dev/null || echo "$EFFECTIVE_CODE" >> "$PEERS_FILE"
  chmod 600 "$PEERS_FILE" 2>/dev/null || true
fi
if [ "$AGENT_PORT" = "2054" ]; then systemctl disable mcontrol-agent.service >/dev/null 2>&1 || true; fi
`, ShQuote(masterIP), ShQuote(peerCode), ShQuote(dropCode))

	return prepRendered + "\n" + fmt.Sprintf(`mkdir -p /etc/mcontrol-agent
`+peersBlock+`
if command -v openssl >/dev/null 2>&1; then
  if [ ! -f /etc/mcontrol-agent/agent.crt ] || [ ! -f /etc/mcontrol-agent/agent.key ]; then
    openssl req -x509 -newkey rsa:2048 -keyout /etc/mcontrol-agent/agent.key -out /etc/mcontrol-agent/agent.crt -days 3650 -nodes -subj "/CN=mcontrol-agent" 2>/dev/null || true
    chmod 600 /etc/mcontrol-agent/agent.key 2>/dev/null || true
  fi
fi
cat <<'PYEOF' > /usr/local/bin/mcontrol-agent.py
#!/usr/bin/env python3
import hashlib, hmac, http.client, http.server, json, os, ssl, subprocess, threading, time, urllib.error, urllib.parse, urllib.request

PEER = os.environ.get("MC_PEER", "")
MASTER_IP = os.environ.get("MC_MASTER_IP", "")
MASTER_URL = os.environ.get("MC_MASTER_URL", "").rstrip("/")
PORT = int(os.environ.get("MC_PORT", "2054"))
AGENT_VER = "v4-py"
MASTER_IP_SYNC = True
PEERS_FILE = "/etc/mcontrol-agent/peers-" + str(PORT) + ".txt"

def load_peer_entries():
    entries = []
    if PEER:
        entries.append((MASTER_IP, PEER))
    try:
        with open(PEERS_FILE) as f:
            for ln in f:
                s = ln.strip()
                if not s or s.startswith("#"): continue
                if "|" in s:
                    mip, code = s.split("|", 1)
                    if code.strip():
                        entries.append((mip.strip(), code.strip()))
                else:
                    entries.append(("", s))
    except Exception:
        pass
    return entries

def peer_ok(code):
    # v3 MASTER_IP_SYNC: multiple Master servers share one agent via master_ip|peer_code entries.
    if not code: return False
    for _, c in load_peer_entries():
        if hmac.compare_digest(c, code):
            return True
    return False

def read_net_totals():
    rx = tx = 0
    try:
        with open("/proc/net/dev") as f:
            for line in f:
                if ":" not in line: continue
                iface, rest = line.split(":", 1)
                iface = iface.strip()
                if iface == "lo" or iface.startswith(("docker", "veth", "br-", "virbr", "mctun", "sit", "mpl3_", "mpmsh_", "mcvip", "gre", "ip6gre", "ip6tnl", "ipip", "tunl", "vxlan", "wg", "tun", "tap", "tailscale", "ifb", "dummy", "erspan")): continue
                p = rest.split()
                if len(p) >= 10:
                    rx += int(p[0]); tx += int(p[8])
    except Exception: pass
    return rx, tx

def fmt_bps(d):
    if d >= 1048576: return f"{d/1048576:.1f} MB/s"
    if d >= 1024: return f"{d/1024:.1f} KB/s"
    return f"{int(d)} B/s"

def read_stats():
    try:
        with open("/proc/stat") as f: a = [int(x) for x in f.readline().split()[1:]]
        rx1, tx1 = read_net_totals()
        time.sleep(0.35)
        with open("/proc/stat") as f: b = [int(x) for x in f.readline().split()[1:]]
        rx2, tx2 = read_net_totals()
        dt = sum(b) - sum(a)
        di = (b[3] + (b[4] if len(b)>4 else 0)) - (a[3] + (a[4] if len(a)>4 else 0))
        cpu = f"{max(0, min(100, int((dt - di) * 100 / dt)))}%%" if dt > 0 else "0%%"
        net_rx = fmt_bps(max(0, rx2 - rx1) / 0.35)
        net_tx = fmt_bps(max(0, tx2 - tx1) / 0.35)
    except Exception:
        cpu, net_rx, net_tx = "0%%", "0 B/s", "0 B/s"
    try:
        m = {}
        with open("/proc/meminfo") as f:
            for line in f:
                p = line.split()
                if len(p) >= 2: m[p[0]] = int(p[1])
        tot = m.get("MemTotal:", 1)
        avail = m.get("MemAvailable:", 0)
        ram = f"{int((tot - avail) * 100 / tot)}%%"
    except Exception: ram = "0%%"
    try:
        with open("/proc/uptime") as f: sec = int(float(f.read().split()[0]))
        d, h, mm = sec // 86400, (sec %% 86400) // 3600, (sec %% 3600) // 60
        up = f"{d}d {h}h {mm}m" if d else f"{h}h {mm}m"
    except Exception: up = "---"
    def cmd_out(c):
        try: return subprocess.check_output(c, shell=True, timeout=2).decode().strip()
        except Exception: return ""
    def is_priv_v4(a):
        if not a: return True
        p = a.split(".")
        if len(p) != 4: return True
        try: x, y = int(p[0]), int(p[1])
        except Exception: return True
        return x in (0, 10, 127) or (x == 169 and y == 254) or (x == 192 and y == 168) or (x == 172 and 16 <= y <= 31) or (x == 100 and 64 <= y <= 127)
    ip4 = cmd_out("ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i==\"src\") {print $(i+1); exit}}'")
    if is_priv_v4(ip4):
        for cand in cmd_out("ip -4 -o addr show scope global 2>/dev/null | awk '{split($4,a,\"/\"); print a[1]}'").splitlines():
            cand = cand.strip()
            if cand and not is_priv_v4(cand):
                ip4 = cand
                break
    ip4 = ip4 or "N/A"
    ip6 = cmd_out("ip -6 route get 2606:4700:4700::1111 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i==\"src\") {print $(i+1); exit}}'") or "N/A"
    return {"online": True, "cpu": cpu, "ram": ram, "uptime": up, "ipv4": ip4, "ipv6": ip6, "net_rx": net_rx, "net_tx": net_tx, "core_installed": True, "core_version": "agent-" + AGENT_VER}

def run_speed():
    c = """
export HOME="${HOME:-/root}"
export XDG_CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}"
mkdir -p "$XDG_CONFIG_HOME/ookla" 2>/dev/null || true
_spd_tmp="/tmp/.mc_spd_$$"
if command -v speedtest >/dev/null 2>&1 && speedtest --accept-license --accept-gdpr -f csv >"$_spd_tmp" 2>/dev/null; then
  awk -F',' '{gsub(/"/,""); printf "%%.1f|%%.1f|%%.1f\\n", $3, ($6*8)/1000000, ($7*8)/1000000}' "$_spd_tmp"
  rm -f "$_spd_tmp"
  exit 0
fi
rm -f "$_spd_tmp"
if command -v speedtest-cli >/dev/null 2>&1; then
  out=$(speedtest-cli --simple 2>/dev/null || true)
  p=$(echo "$out" | awk '/Ping:/{printf "%%.1f", $2}')
  d=$(echo "$out" | awk '/Download:/{printf "%%.1f", $2}')
  u=$(echo "$out" | awk '/Upload:/{printf "%%.1f", $2}')
  if [ -n "$d" ] && [ -n "$u" ]; then printf '%%s|%%s|%%s\\n' "${p:-N/A}" "$d" "$u"; exit 0; fi
fi
ping_ms=$(ping -c 2 -W 2 1.1.1.1 2>/dev/null | awk -F'/' 'END{if(NF>=5) printf "%%.1f", $5; else print "N/A"}')
[ -z "$ping_ms" ] && ping_ms="N/A"
dl_bps=$(curl -4 -s -o /dev/null --max-time 8 -w '%%{speed_download}' https://speed.cloudflare.com/__down?bytes=10000000 2>/dev/null || echo 0)
dl_mbps=$(awk -v b="$dl_bps" 'BEGIN{printf "%%.1f", (b*8)/1000000}')
ul_bps=$(dd if=/dev/zero bs=1M count=4 2>/dev/null | curl -4 -s -o /dev/null --max-time 8 -X POST --data-binary @- -w '%%{speed_upload}' https://speed.cloudflare.com/__up 2>/dev/null || echo 0)
ul_mbps=$(awk -v b="$ul_bps" 'BEGIN{printf "%%.1f", (b*8)/1000000}')
printf '%%s|%%s|%%s' "$ping_ms" "$dl_mbps" "$ul_mbps"
"""
    try:
        out = subprocess.check_output(["bash", "-c", c], timeout=26).decode().strip().splitlines()[-1]
        p = out.split("|")
        return {"ping_ms": p[0], "download_mbps": p[1], "upload_mbps": p[2]} if len(p) >= 3 else {"error": "failed"}
    except Exception as e:
        return {"error": str(e)}

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def _send_json(self, code, data):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        if not peer_ok(self.headers.get("X-Peer-Code", "")):
            self.send_response(403); self.end_headers(); return
        data = run_speed() if self.path.startswith("/speedtest") else get_cached_stats()
        self._send_json(200, data)
    def do_POST(self):
        if not peer_ok(self.headers.get("X-Peer-Code", "")):
            self.send_response(403); self.end_headers(); return
        if not self.path.startswith("/exec"):
            self.send_response(404); self.end_headers(); return
        ln = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(min(ln, 65536))
        try:
            req = json.loads(raw.decode() or "{}")
            cmd = str(req.get("command", "")).strip()
            tout = min(max(int(req.get("timeout", 30)), 5), 180)
        except Exception:
            self._send_json(400, {"error": "bad json"}); return
        if not cmd:
            self._send_json(400, {"error": "empty command"}); return
        try:
            env = os.environ.copy()
            if not env.get("HOME"):
                env["HOME"] = "/root"
                env["XDG_CONFIG_HOME"] = "/root/.config"
            proc = subprocess.run(["bash", "-c", cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=tout, env=env)
            self._send_json(200, {"output": proc.stdout.decode(errors="replace")[:200000], "exit": proc.returncode})
        except subprocess.TimeoutExpired:
            self._send_json(200, {"output": "", "exit": 124, "error": "command timed out"})
        except Exception as e:
            self._send_json(200, {"output": "", "exit": 1, "error": str(e)})

_CACHED_STATS = None
_STATS_LOCK = threading.Lock()

def get_cached_stats():
    with _STATS_LOCK:
        if _CACHED_STATS is not None:
            return _CACHED_STATS
    st = read_stats()
    with _STATS_LOCK:
        globals()["_CACHED_STATS"] = st
    return st

def _bg_stats_loop():
    while True:
        try:
            st = read_stats()
            with _STATS_LOCK:
                globals()["_CACHED_STATS"] = st
        except Exception:
            pass
        time.sleep(2.0)

def _bg_heartbeat_loop():
    if not MASTER_URL or not PEER:
        return
    pinned = [""]
    url = MASTER_URL + "/_mc_agent/heartbeat"
    while True:
        time.sleep(10.0)
        try:
            data = json.dumps(get_cached_stats()).encode()
            req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", "X-Peer-Code": PEER}, method="POST")
            try:
                urllib.request.urlopen(req, timeout=6, context=ssl.create_default_context()).read()
            except urllib.error.URLError as e:
                # Self-signed master: pin the first certificate seen and reject any change.
                if not isinstance(getattr(e, "reason", None), ssl.SSLCertVerificationError):
                    raise
                u = urllib.parse.urlsplit(url)
                c = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=6, context=ssl._create_unverified_context())
                c.connect()
                fp = hashlib.sha256(c.sock.getpeercert(True)).hexdigest()
                if pinned[0] and pinned[0] != fp:
                    c.close()
                    raise
                pinned[0] = fp
                c.request("POST", u.path, body=data, headers=dict(req.header_items()))
                c.getresponse().read()
                c.close()
        except Exception:
            pass

threading.Thread(target=_bg_stats_loop, daemon=True).start()
threading.Thread(target=_bg_heartbeat_loop, daemon=True).start()

class ReusableThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
srv = ReusableThreadingHTTPServer(("0.0.0.0", PORT), H)
crt, key = "/etc/mcontrol-agent/agent.crt", "/etc/mcontrol-agent/agent.key"
if os.path.exists(crt) and os.path.exists(key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
PYEOF
chmod 755 /usr/local/bin/mcontrol-agent.py
%s
cat <<SVCEOF > /etc/systemd/system/%s
[Unit]
Description=MControl Peer Agent v3 (TLS · Multi-Master IP Sync · Port %d)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=10

[Service]
Type=simple
Environment="MC_MASTER_IP=%s"
Environment="MC_MASTER_URL=%s"
Environment="MC_PEER=${EFFECTIVE_CODE}"
Environment="MC_PORT=%d"
Environment="GOMEMLIMIT=48MiB"
Environment="GOGC=40"
LimitNOFILE=16384
MemoryHigh=64M
MemoryMax=96M
TasksMax=128
ExecStartPre=-/bin/bash -c 'P=${MC_PORT:-2054}; if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi active; then ufw allow ${P}/tcp >/dev/null 2>&1 || true; elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then firewall-cmd --add-port=${P}/tcp >/dev/null 2>&1 || true; elif command -v iptables >/dev/null 2>&1; then iptables -C INPUT -p tcp --dport ${P} -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport ${P} -j ACCEPT 2>/dev/null || true; fi'
ExecStart=__AGENT_EXEC__
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
SVCEOF
ARCH=$(uname -m 2>/dev/null || echo x86_64)
case "$ARCH" in aarch64|arm64) ARCH="arm64" ;; *) ARCH="amd64" ;; esac
MASTER_DIST=%s
FALLBACK_DIST=%s
is_elf_bin() {
  [ -s "$1" ] || return 1
  local mg em want_em="3e00"
  [ "$ARCH" = "arm64" ] && want_em="b700"
  mg=$(od -An -tx1 -N4 "$1" 2>/dev/null | tr -d ' \n\r')
  case "$mg" in 7f454c46*) ;; *) return 1 ;; esac
  em=$(od -An -tx1 -j18 -N2 "$1" 2>/dev/null | tr -d ' \n\r')
  [ "$em" = "$want_em" ]
}
fetch_agent_bin() {
  command -v curl >/dev/null 2>&1 || return 1
  local tmp="/usr/local/bin/.mcontrol-agent.dl.$$"
  if [ -n "$MASTER_DIST" ]; then
    if curl -kfsSL --connect-timeout 3 --max-time 10 "${MASTER_DIST}/mcontrol-agent-linux-${ARCH}" -o "$tmp" 2>/dev/null && is_elf_bin "$tmp"; then
      chmod 755 "$tmp" && mv -f "$tmp" /usr/local/bin/mcontrol-agent
      return 0
    fi
    rm -f "$tmp" 2>/dev/null || true
  fi
  if [ -n "$FALLBACK_DIST" ]; then
    if curl -fsSL --connect-timeout 4 --max-time 12 "${FALLBACK_DIST}/mcontrol-agent-linux-${ARCH}" -o "$tmp" 2>/dev/null && is_elf_bin "$tmp"; then
      chmod 755 "$tmp" && mv -f "$tmp" /usr/local/bin/mcontrol-agent
      return 0
    fi
    rm -f "$tmp" 2>/dev/null || true
  fi
  return 1
}
AGENT_EXEC=""
if [ -x /usr/local/bin/mcontrol-agent ]; then
  AGENT_EXEC="/usr/local/bin/mcontrol-agent"
elif ! command -v python3 >/dev/null 2>&1; then
  # Offline / no-python3 node: fetch static Go binary from Master synchronously right now
  if fetch_agent_bin; then
    AGENT_EXEC="/usr/local/bin/mcontrol-agent"
  fi
fi
[ -n "$AGENT_EXEC" ] || AGENT_EXEC="$(command -v python3 || echo /usr/bin/python3) /usr/local/bin/mcontrol-agent.py"
sed -i "s|__AGENT_EXEC__|${AGENT_EXEC}|g" "/etc/systemd/system/%s"
systemctl daemon-reload
systemctl enable "%s" >/dev/null 2>&1 || true
systemctl restart "%s"
for _i in 1 2 3 4 5 6 7 8; do
  if systemctl is-active --quiet "%s" && ss -tln 2>/dev/null | grep -q ":${AGENT_PORT} "; then
    break
  fi
  sleep 0.25
done
# Install or upgrade static Go binary silently in background (Master cache first, then mirror/github)
if command -v curl >/dev/null 2>&1; then
  nohup bash -c '
    MD="$1"; FD="$2"; A="$3"; S="$4"; TMP="/usr/local/bin/.mcontrol-agent.dl.$$"
    WANT_EM="3e00"; [ "$A" = "arm64" ] && WANT_EM="b700"
    is_elf() {
      [ -s "$1" ] || return 1
      local mg em
      mg=$(od -An -tx1 -N4 "$1" 2>/dev/null | tr -d " \n\r")
      case "$mg" in 7f454c46*) ;; *) return 1 ;; esac
      em=$(od -An -tx1 -j18 -N2 "$1" 2>/dev/null | tr -d " \n\r")
      [ "$em" = "$WANT_EM" ]
    }
    ok=0
    if [ -n "$MD" ] && curl -kfsSL --connect-timeout 3 --max-time 12 "${MD}/mcontrol-agent-linux-${A}" -o "$TMP" 2>/dev/null && is_elf "$TMP"; then ok=1; fi
    if [ "$ok" = "0" ] && [ -n "$FD" ] && curl -fsSL --connect-timeout 4 --max-time 15 "${FD}/mcontrol-agent-linux-${A}" -o "$TMP" 2>/dev/null && is_elf "$TMP"; then ok=1; fi
    if [ "$ok" = "1" ]; then
      old_h=$(sha256sum /usr/local/bin/mcontrol-agent 2>/dev/null | awk "{print \$1}")
      new_h=$(sha256sum "$TMP" 2>/dev/null | awk "{print \$1}")
      if [ ! -x /usr/local/bin/mcontrol-agent ] || [ "$old_h" != "$new_h" ] || ! grep -q "^ExecStart=/usr/local/bin/mcontrol-agent$" "/etc/systemd/system/${S}" 2>/dev/null; then
        chmod 755 "$TMP" && mv -f "$TMP" /usr/local/bin/mcontrol-agent
        sed -i "s|^ExecStart=.*|ExecStart=/usr/local/bin/mcontrol-agent|" "/etc/systemd/system/${S}"
        systemctl daemon-reload && systemctl restart "${S}"
      else
        rm -f "$TMP" 2>/dev/null || true
      fi
    else
      rm -f "$TMP" 2>/dev/null || true
    fi
  ' _ "$MASTER_DIST" "$FALLBACK_DIST" "$ARCH" "$SVC_NAME" >/dev/null 2>&1 &
fi
systemctl is-active "%s"
`, mirrorFetch, svcName, agentPort, masterIP, strings.TrimRight(strings.TrimSpace(masterURL), "/"), agentPort, ShQuote(strings.TrimRight(strings.TrimSpace(masterDistBase), "/")), ShQuote(agentBinBase), svcName, svcName, svcName, svcName, svcName)
}

func InstallPeerAgent(t Target, peerCode string, agentPort int) Result {
	return Run(t, PeerAgentInstallScript(peerCode, agentPort), 10*time.Second, 45*time.Second)
}

func InstallPeerAgentFromSource(t Target, peerCode string, agentPort int, mirrorURL string, isIran bool) Result {
	return Run(t, PeerAgentInstallScriptV3("", peerCode, "", agentPort, mirrorURL, isIran, false), 10*time.Second, 45*time.Second)
}

func InstallPeerAgentPreserveBusy(t Target, peerCode string, agentPort int, mirrorURL string, isIran bool, skipIfPortBusy bool) Result {
	return Run(t, PeerAgentInstallScriptV3("", peerCode, "", agentPort, mirrorURL, isIran, skipIfPortBusy), 10*time.Second, 45*time.Second)
}

func InstallPeerAgentV3(t Target, masterIP, peerCode string, agentPort int, mirrorURL string, isIran bool, skipIfPortBusy bool) Result {
	return Run(t, PeerAgentInstallScriptV4(masterIP, "", peerCode, "", agentPort, mirrorURL, isIran, skipIfPortBusy), 10*time.Second, 50*time.Second)
}

func InstallPeerAgentV4(t Target, masterIP, masterURL, peerCode string, agentPort int, mirrorURL string, isIran bool, skipIfPortBusy bool) Result {
	return Run(t, PeerAgentInstallScriptV4(masterIP, masterURL, peerCode, "", agentPort, mirrorURL, isIran, skipIfPortBusy), 10*time.Second, 50*time.Second)
}

func InstallPeerAgentWithMaster(t Target, masterIP, masterURL, masterDistBase, peerCode string, agentPort int, mirrorURL string, isIran bool, skipIfPortBusy bool) Result {
	return Run(t, PeerAgentInstallScriptWithMaster(masterIP, masterURL, masterDistBase, peerCode, "", agentPort, mirrorURL, isIran, skipIfPortBusy), 10*time.Second, 50*time.Second)
}
