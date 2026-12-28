package api

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/htzserv/MControl/internal/db"
)

var safeLegacyName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func atoiSafe(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

func runBashWithTimeout(timeout time.Duration, script string) ([]byte, error) {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return exec.CommandContext(ctx, "bash", "-c", script).CombinedOutput()
}

// SetShutdownFunc registers the callback invoked when the handler requests a graceful shutdown.
func (h *Handler) SetShutdownFunc(fn func()) {
	if h == nil {
		return
	}
	h.shutdownMu.Lock()
	h.shutdownFn = fn
	h.shutdownMu.Unlock()
}

// SetBeforeRestoreFunc registers a callback (e.g. closing SaaS tenant DBs & daemons)
// invoked right before live database/tenant files are swapped on disk during restore.
func (h *Handler) SetBeforeRestoreFunc(fn func()) {
	if h == nil {
		return
	}
	h.beforeRestoreMu.Lock()
	h.beforeRestoreFn = fn
	h.beforeRestoreMu.Unlock()
}

func (h *Handler) callBeforeRestore() {
	if h == nil {
		return
	}
	h.beforeRestoreMu.Lock()
	fn := h.beforeRestoreFn
	h.beforeRestoreMu.Unlock()
	if fn != nil {
		fn()
	}
}

// requestShutdown triggers the registered graceful shutdown callback (falling back to os.Exit(0)).
func (h *Handler) requestShutdown() {
	h.shutdownMu.Lock()
	fn := h.shutdownFn
	h.shutdownMu.Unlock()
	if fn != nil {
		fn()
		return
	}
	os.Exit(0)
}

// triggerRestart schedules graceful panel shutdown after delay so systemd/supervisor restarts it cleanly.
func (h *Handler) triggerRestart(delay time.Duration) {
	go func() {
		if delay > 0 {
			time.Sleep(delay)
		}
		h.requestShutdown()
	}()
}

const mcontrolSysctlConf = `net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.ipv4.tcp_fastopen=0
net.ipv4.tcp_mtu_probing=2
net.ipv4.tcp_slow_start_after_idle=0
net.ipv4.tcp_tw_reuse=1
net.ipv4.tcp_fin_timeout=15
net.ipv4.tcp_keepalive_time=60
net.core.somaxconn=65535
net.ipv4.tcp_max_syn_backlog=65535
net.core.rmem_default=131072
net.core.wmem_default=131072
net.core.rmem_max=8388608
net.core.wmem_max=8388608
net.ipv4.tcp_rmem=4096 131072 8388608
net.ipv4.tcp_wmem=4096 131072 8388608
net.netfilter.nf_conntrack_max=524288
net.ipv4.ip_forward=1`

func buildNetOptScript(useSudo bool) string {
	if useSudo {
		return fmt.Sprintf(`cat <<'EOF' | sudo tee /etc/sysctl.d/99-mcontrol-opt.conf >/dev/null
%s
EOF
sudo sysctl --system >/dev/null 2>&1 || sudo sysctl -p /etc/sysctl.d/99-mcontrol-opt.conf; echo "Kernel network & tunnel sysctl optimized."`, mcontrolSysctlConf)
	}
	return fmt.Sprintf(`cat <<'EOF' > /etc/sysctl.d/99-mcontrol-opt.conf
%s
EOF
sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-mcontrol-opt.conf; echo "Master kernel network & tunnel sysctl optimized."`, mcontrolSysctlConf)
}

func hostMatches(peer string, srv *db.Server) bool {
	norm := func(s string) string {
		v := strings.ToLower(strings.Trim(strings.TrimSpace(s), "[]"))
		if i := strings.Index(v, "%"); i > 0 {
			v = v[:i]
		}
		return strings.TrimPrefix(v, "::ffff:")
	}
	p := norm(peer)
	if p == "" {
		return false
	}
	return p == norm(srv.Host) || p == norm(srv.IPv4) || p == norm(srv.IPv6)
}

func parseKV(content string) map[string]string {
	m := map[string]string{}
	for _, ln := range strings.Split(strings.ReplaceAll(content, "\r", ""), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		i := strings.Index(ln, "=")
		if i <= 0 {
			continue
		}
		k := strings.TrimSpace(ln[:i])
		v := strings.TrimSpace(ln[i+1:])
		v = strings.Trim(v, `"'`)
		m[k] = v
	}
	return m
}
