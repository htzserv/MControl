package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/htzserv/MControl/internal/sshclient"
)

const (
	outboundSocksPort = 10808
	outboundCfgPath   = "/etc/mcontrol/xray-outbound.json"
	outboundUnit      = "mcontrol-outbound.service"
)

var outboundApplyMu sync.Mutex

type outboundNode struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	URI         string `json:"uri"`
	Proto       string `json:"proto"`
	Network     string `json:"network,omitempty"`
	Security    string `json:"security,omitempty"`
	Address     string `json:"address"`
	EgressIP    string `json:"egress_ip,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	Source      string `json:"source"` // "manual" or subscription ID
	Enabled     bool   `json:"enabled"`
	LastDelayMs int    `json:"last_delay_ms"` // 0=untested, -1=timeout/error, >0=ms
}

type outboundSub struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	URL           string `json:"url"`
	LastSync      int64  `json:"last_sync"`
	NodeCount     int    `json:"node_count"`
	UploadBytes   int64  `json:"upload_bytes,omitempty"`
	DownloadBytes int64  `json:"download_bytes,omitempty"`
	TotalBytes    int64  `json:"total_bytes,omitempty"`
	Expire        int64  `json:"expire,omitempty"`
}

func parseSubUserinfo(hdr string) (up, down, total, expire int64) {
	for _, part := range strings.Split(hdr, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v, _ := strconv.ParseInt(strings.TrimSpace(kv[1]), 10, 64)
		switch k {
		case "upload":
			up = v
		case "download":
			down = v
		case "total":
			total = v
		case "expire":
			expire = v
		}
	}
	return
}

type outboundConfig struct {
	Enabled       bool           `json:"enabled"`
	Mode          string         `json:"mode"`           // "single" (default) | "loadbalance"
	ActiveNodeID  string         `json:"active_node_id"` // selected node ID when Mode == "single"
	Link          string         `json:"link"`           // legacy single-link field
	LBStrategy    string         `json:"lb_strategy"`    // leastPing | leastLoad | roundRobin | random
	ProbeURL      string         `json:"probe_url"`      // default https://www.gstatic.com/generate_204
	ProbeInterval string         `json:"probe_interval"` // default 30s
	UseGitHub     bool           `json:"use_github"`
	UseTelegram   bool           `json:"use_telegram"`
	UseForeign    bool           `json:"use_foreign"`
	UseDatacenter bool           `json:"use_datacenter"`
	UseCloudflare bool           `json:"use_cloudflare"`
	UseGeoIP      bool           `json:"use_geoip"`
	SubAutoSync   bool           `json:"sub_auto_sync"`
	SubSyncMin    int            `json:"sub_sync_min"`
	Subs          []outboundSub  `json:"subs"`
	Nodes         []outboundNode `json:"nodes"`
}

func shortRandID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func mapStr(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	s := strings.TrimSpace(fmt.Sprint(v))
	if s == "<nil>" {
		return ""
	}
	return s
}

func cloneOutboundCfg(c outboundConfig) outboundConfig {
	cp := c
	if c.Subs != nil {
		cp.Subs = append([]outboundSub(nil), c.Subs...)
	}
	if c.Nodes != nil {
		cp.Nodes = append([]outboundNode(nil), c.Nodes...)
	}
	return cp
}

func (h *Handler) loadOutboundCfg() outboundConfig {
	h.outboundMu.RLock()
	if h.outboundCfgCache != nil {
		cp := cloneOutboundCfg(*h.outboundCfgCache)
		h.outboundMu.RUnlock()
		return cp
	}
	h.outboundMu.RUnlock()

	raw := h.store.GetSetting("master_outbound_json")
	var cfg outboundConfig
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	if cfg.Mode != "single" && cfg.Mode != "loadbalance" {
		cfg.Mode = "single"
	}
	if cfg.LBStrategy == "" {
		cfg.LBStrategy = "leastPing"
	}
	if cfg.ProbeURL == "" {
		cfg.ProbeURL = "https://www.gstatic.com/generate_204"
	}
	if cfg.ProbeInterval == "" {
		cfg.ProbeInterval = "30s"
	}
	if cfg.Subs == nil {
		cfg.Subs = []outboundSub{}
	}
	if cfg.Nodes == nil {
		cfg.Nodes = []outboundNode{}
	}
	if len(cfg.Nodes) == 0 && strings.TrimSpace(cfg.Link) != "" {
		if n, ok := parseNodeSummary(cfg.Link, "manual"); ok {
			cfg.Nodes = append(cfg.Nodes, n)
			if cfg.ActiveNodeID == "" {
				cfg.ActiveNodeID = n.ID
			}
		}
	}
	if len(cfg.Nodes) > 0 {
		found := false
		for _, n := range cfg.Nodes {
			if n.ID == cfg.ActiveNodeID {
				found = true
				break
			}
		}
		if !found {
			for _, n := range cfg.Nodes {
				if n.Enabled {
					cfg.ActiveNodeID = n.ID
					found = true
					break
				}
			}
			if !found {
				cfg.ActiveNodeID = cfg.Nodes[0].ID
			}
		}
	}
	h.outboundMu.Lock()
	cached := cloneOutboundCfg(cfg)
	h.outboundCfgCache = &cached
	h.outboundMu.Unlock()
	return cfg
}

func (h *Handler) saveOutboundCfg(cfg outboundConfig) error {
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := h.store.SetSetting("master_outbound_json", string(b)); err != nil {
		return err
	}
	h.outboundMu.Lock()
	cached := cloneOutboundCfg(cfg)
	h.outboundCfgCache = &cached
	h.outboundMu.Unlock()
	return nil
}

var (
	outboundActiveMu  sync.Mutex
	outboundActiveVal bool
	outboundActiveAt  time.Time
)

func invalidateOutboundActiveCache() {
	outboundActiveMu.Lock()
	outboundActiveAt = time.Time{}
	outboundActiveMu.Unlock()
}

func isOutboundActive() bool {
	outboundActiveMu.Lock()
	if !outboundActiveAt.IsZero() && time.Since(outboundActiveAt) < 3*time.Second {
		v := outboundActiveVal
		outboundActiveMu.Unlock()
		return v
	}
	outboundActiveMu.Unlock()

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", outboundSocksPort), 350*time.Millisecond)
	active := false
	if err == nil {
		_ = conn.Close()
		active = true
	}
	outboundActiveMu.Lock()
	outboundActiveVal = active
	outboundActiveAt = time.Now()
	outboundActiveMu.Unlock()
	return active
}

func (h *Handler) telegramSocksProxy() string {
	if h.tenantMode {
		return ""
	}
	cfg := h.loadOutboundCfg()
	if cfg.Enabled && cfg.UseTelegram && isOutboundActive() {
		return fmt.Sprintf("127.0.0.1:%d", outboundSocksPort)
	}
	return ""
}

func (h *Handler) githubSocksProxy() string {
	if h.tenantMode {
		return ""
	}
	cfg := h.loadOutboundCfg()
	if cfg.Enabled && cfg.UseGitHub && isOutboundActive() {
		return fmt.Sprintf("127.0.0.1:%d", outboundSocksPort)
	}
	return ""
}

func (h *Handler) datacenterSocksProxy() string {
	if h.tenantMode {
		return ""
	}
	cfg := h.loadOutboundCfg()
	if cfg.Enabled && cfg.UseDatacenter && isOutboundActive() {
		return fmt.Sprintf("127.0.0.1:%d", outboundSocksPort)
	}
	return ""
}

func (h *Handler) cloudflareSocksProxy() string {
	if h.tenantMode {
		return ""
	}
	cfg := h.loadOutboundCfg()
	if cfg.Enabled && cfg.UseCloudflare && isOutboundActive() {
		return fmt.Sprintf("127.0.0.1:%d", outboundSocksPort)
	}
	return ""
}

func (h *Handler) geoSocksProxy() string {
	if h.tenantMode {
		return ""
	}
	cfg := h.loadOutboundCfg()
	if cfg.Enabled && cfg.UseGeoIP && isOutboundActive() {
		return fmt.Sprintf("127.0.0.1:%d", outboundSocksPort)
	}
	return ""
}

func xrayBinPath() string {
	for _, p := range []string{"/usr/local/bin/xray", "/usr/bin/xray"} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath("xray"); err == nil {
		return p
	}
	return ""
}

var (
	xrayVerRe     = regexp.MustCompile(`Xray\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
	xrayVerMu     sync.Mutex
	xrayVerBin    string
	xrayVerMtime  int64
	xrayVerSize   int64
	xrayVerCached string
)

func xrayVersionString() string {
	bin := xrayBinPath()
	if bin == "" {
		return ""
	}
	var mtime, sz int64
	if fi, err := os.Stat(bin); err == nil {
		mtime = fi.ModTime().UnixNano()
		sz = fi.Size()
		xrayVerMu.Lock()
		if xrayVerBin == bin && xrayVerMtime == mtime && xrayVerSize == sz && xrayVerCached != "" {
			v := xrayVerCached
			xrayVerMu.Unlock()
			return v
		}
		xrayVerMu.Unlock()
	}
	out, err := exec.Command(bin, "version").Output()
	if err != nil {
		return "installed"
	}
	ver := ""
	if m := xrayVerRe.FindStringSubmatch(string(out)); len(m) == 2 {
		ver = "v" + m[1]
	} else {
		firstLine := strings.TrimSpace(strings.Split(string(out), "\n")[0])
		if len(firstLine) > 40 {
			firstLine = firstLine[:40]
		}
		ver = firstLine
	}
	xrayVerMu.Lock()
	xrayVerBin, xrayVerMtime, xrayVerSize, xrayVerCached = bin, mtime, sz, ver
	xrayVerMu.Unlock()
	return ver
}

func invalidateXrayVersionCache() {
	xrayVerMu.Lock()
	xrayVerBin, xrayVerMtime, xrayVerSize, xrayVerCached = "", 0, 0, ""
	xrayVerMu.Unlock()
}

var outboundOpMu sync.Mutex

func runSystemctlTimeout(timeout time.Duration, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return exec.CommandContext(ctx, "systemctl", args...).CombinedOutput()
}

// xrayUsesFlatOutbound reports whether the installed Xray-core expects flat outbound settings
// ("address", "port", ... directly under "settings") for VLESS, VMess, Trojan, Shadowsocks, and SOCKS.
// Xray-core 25.10+ introduced flat settings and Xray-core 26.12+ completely removed "settings.vnext" and "settings.servers".
func xrayUsesFlatOutbound() bool {
	ver := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(xrayVersionString())), "v")
	if ver == "" || ver == "installed" {
		return true
	}
	parts := strings.Split(ver, ".")
	if len(parts) < 2 {
		return true
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return true
	}
	return maj >= 26 || (maj == 25 && min >= 10)
}

func xrayUsesFlatVLESS() bool { return xrayUsesFlatOutbound() }

func parseNodeSummary(uri, source string) (outboundNode, bool) {
	uri = strings.TrimSpace(uri)
	low := strings.ToLower(uri)
	var proto, name, addr, netType, secType string

	switch {
	case strings.HasPrefix(low, "vless://"):
		proto = "VLESS"
		if u, err := url.Parse(uri); err == nil {
			addr = u.Host
			name = u.Fragment
			q := u.Query()
			netType = strings.ToLower(strings.TrimSpace(q.Get("type")))
			secType = strings.ToLower(strings.TrimSpace(q.Get("security")))
		}
	case strings.HasPrefix(low, "trojan://"):
		proto = "TROJAN"
		if u, err := url.Parse(uri); err == nil {
			addr = u.Host
			name = u.Fragment
			q := u.Query()
			netType = strings.ToLower(strings.TrimSpace(q.Get("type")))
			secType = strings.ToLower(strings.TrimSpace(q.Get("security")))
			if secType == "" {
				secType = "tls"
			}
		}
	case strings.HasPrefix(low, "vmess://"):
		proto = "VMESS"
		b64 := strings.TrimSpace(strings.SplitN(uri[8:], "#", 2)[0])
		parsedVMess := false
		if raw, err := decodeFlexibleBase64(b64); err == nil {
			var vm map[string]any
			if json.Unmarshal(raw, &vm) == nil {
				add := mapStr(vm, "add")
				port := mapStr(vm, "port")
				if add != "" {
					if port != "" {
						addr = net.JoinHostPort(add, port)
					} else {
						addr = add
					}
				}
				name = mapStr(vm, "ps")
				netType = strings.ToLower(strings.TrimSpace(mapStr(vm, "net")))
				secType = strings.ToLower(strings.TrimSpace(mapStr(vm, "tls")))
				parsedVMess = true
			}
		}
		if !parsedVMess {
			if u, err := url.Parse(uri); err == nil {
				addr = u.Host
				name = u.Fragment
				q := u.Query()
				netType = strings.ToLower(strings.TrimSpace(q.Get("type")))
				secType = strings.ToLower(strings.TrimSpace(q.Get("security")))
			}
		}
		if secType == "" {
			secType = "none"
		}
	case strings.HasPrefix(low, "ss://"):
		proto = "SS"
		if u, err := url.Parse(uri); err == nil {
			addr = u.Host
			name = u.Fragment
		}
		if addr == "" {
			rawPart := strings.SplitN(uri[5:], "#", 2)[0]
			if dec, derr := decodeFlexibleBase64(rawPart); derr == nil {
				if u2, uerr := url.Parse("ss://" + string(dec)); uerr == nil {
					addr = u2.Host
				}
			}
		}
	case strings.HasPrefix(low, "socks://") || strings.HasPrefix(low, "socks5://"):
		proto = "SOCKS5"
		if u, err := url.Parse(uri); err == nil {
			addr = u.Host
			name = u.Fragment
		}
	default:
		return outboundNode{}, false
	}

	if dec, err := url.QueryUnescape(name); err == nil && dec != "" {
		name = dec
	}
	name = strings.TrimSpace(name)
	if name == "" {
		if addr != "" {
			name = proto + " • " + addr
		} else {
			name = proto + " Node"
		}
	}
	if netType == "" || netType == "raw" {
		netType = "tcp"
	}
	if secType == "" && (proto == "VMESS" || proto == "VLESS") {
		secType = "none"
	}
	return outboundNode{
		ID:       shortRandID(),
		Name:     name,
		URI:      uri,
		Proto:    proto,
		Network:  netType,
		Security: secType,
		Address:  addr,
		Source:   source,
		Enabled:  true,
	}, true
}

func decodeFlexibleBase64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, fmt.Errorf("base64 decode failed")
}

func parseSubscriptionBody(body, subID string) []outboundNode {
	txt := strings.TrimSpace(body)
	if !strings.Contains(txt, "://") {
		if dec, err := decodeFlexibleBase64(txt); err == nil {
			txt = string(dec)
		}
	}
	var nodes []outboundNode
	seen := map[string]bool{}
	for _, line := range strings.Split(txt, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || seen[line] {
			continue
		}
		if n, ok := parseNodeSummary(line, subID); ok {
			seen[line] = true
			nodes = append(nodes, n)
		}
	}
	return nodes
}

func (h *Handler) handleOutboundStatus(w http.ResponseWriter, r *http.Request) {
	cfg := h.loadOutboundCfg()
	installed := xrayBinPath() != ""
	ver := ""
	if installed {
		ver = xrayVersionString()
	}
	running := isOutboundActive()
	activeSummary := map[string]any{
		"mode":         cfg.Mode,
		"lb_strategy":  cfg.LBStrategy,
		"active_count": 0,
	}
	if cfg.Mode == "loadbalance" {
		names := []string{}
		for _, n := range cfg.Nodes {
			if n.Enabled && strings.TrimSpace(n.URI) != "" {
				names = append(names, n.Name)
			}
		}
		activeSummary["active_count"] = len(names)
		activeSummary["active_names"] = names
	} else {
		for _, n := range cfg.Nodes {
			if n.ID == cfg.ActiveNodeID && strings.TrimSpace(n.URI) != "" {
				activeSummary["active_count"] = 1
				activeSummary["node_id"] = n.ID
				activeSummary["name"] = n.Name
				activeSummary["proto"] = n.Proto
				activeSummary["address"] = n.Address
				activeSummary["last_delay_ms"] = n.LastDelayMs
				break
			}
		}
	}
	respCfg := cfg
	u := r.Header.Get("X-MC-User")
	if strings.HasPrefix(u, "viewer:") || strings.HasPrefix(u, "operator:") {
		respCfg.Link = ""
		nodes := make([]outboundNode, len(cfg.Nodes))
		for i, n := range cfg.Nodes {
			n.URI = ""
			nodes[i] = n
		}
		respCfg.Nodes = nodes
		subs := make([]outboundSub, len(cfg.Subs))
		for i, s := range cfg.Subs {
			s.URL = ""
			subs[i] = s
		}
		respCfg.Subs = subs
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"config":         respCfg,
		"xray_installed": installed,
		"xray_version":   ver,
		"running":        running,
		"active_summary": activeSummary,
		"socks_addr":     fmt.Sprintf("127.0.0.1:%d", outboundSocksPort),
	})
}

func (h *Handler) handleOutboundLogs(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "journalctl", "-u", outboundUnit, "-n", "40", "--no-pager").CombinedOutput()
	txt := strings.TrimSpace(string(out))
	if txt == "" {
		txt = "No logs recorded yet for " + outboundUnit
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "logs": txt})
}

func (h *Handler) handleOutboundInstallCore(w http.ResponseWriter, r *http.Request) {
	bin, err := installOrUpdateXray(h.store.GetSettings().PanelMirrorURL, h.cacheDir())
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	invalidateXrayVersionCache()
	ver := xrayVersionString()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"xray_installed": bin != "",
		"xray_version":   ver,
		"message":        "Xray Core installed: " + ver,
	})
}

// handleOutboundReinstallCore downloads and validates a fresh Xray binary first,
// then atomically swaps it in and restarts Master Outbound without stranding the server on failure.
func (h *Handler) handleOutboundReinstallCore(w http.ResponseWriter, r *http.Request) {
	outboundApplyMu.Lock()
	bin, err := reinstallFreshXray(h.store.GetSettings().PanelMirrorURL, h.cacheDir())
	if err == nil {
		_, _ = runBashWithTimeout(15*time.Second, "systemctl stop "+outboundUnit+" 2>/dev/null || true; rm -f "+sshclient.ShQuote(filepath.Join(h.cacheDir(), "engines", "xray"))+" 2>/dev/null || true; hash -r 2>/dev/null || true")
		invalidateOutboundActiveCache()
		invalidateXrayVersionCache()
	}
	outboundApplyMu.Unlock()
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	ver := xrayVersionString()
	restarted := false
	restartErr := ""
	cfg := h.loadOutboundCfg()
	if cfg.Enabled && len(cfg.Nodes) > 0 {
		if _, _, _, aerr := h.applyAndStartOutbound(cfg); aerr != nil {
			restartErr = aerr.Error()
		} else {
			restarted = true
		}
	}
	msg := "Xray Core wiped & reinstalled cleanly: " + ver
	if restarted {
		msg += " (Outbound restarted)"
	} else if restartErr != "" {
		msg += " (Outbound restart warning: " + restartErr + ")"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"xray_installed": bin != "",
		"xray_version":   ver,
		"restarted":      restarted,
		"message":        msg,
	})
}


// handleOutboundUninstallCore stops mcontrol-outbound.service and removes Xray binaries, systemd unit, and config cleanly.
func (h *Handler) handleOutboundUninstallCore(w http.ResponseWriter, r *http.Request) {
	outboundApplyMu.Lock()
	defer outboundApplyMu.Unlock()
	cfg := h.loadOutboundCfg()
	cfg.Enabled = false
	_ = h.saveOutboundCfg(cfg)
	_, _ = runBashWithTimeout(20*time.Second, fmt.Sprintf(`
systemctl disable --now mcontrol-outbound.service 2>/dev/null || true
rm -f /etc/systemd/system/mcontrol-outbound.service /etc/mcontrol/xray-outbound.json /usr/local/bin/xray /usr/bin/xray %q 2>/dev/null || true
systemctl daemon-reload 2>/dev/null || true
hash -r 2>/dev/null || true
`, filepath.Join(h.cacheDir(), "engines", "xray")))
	invalidateOutboundActiveCache()
	invalidateXrayVersionCache()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"running":        false,
		"xray_installed": xrayBinPath() != "",
		"xray_version":   "",
		"message":        "Xray Core uninstalled cleanly.",
	})
}

// mergeSyncedSubNodes replaces nodes belonging to subID while preserving existing node ID,
// Enabled flag, LastDelayMs, EgressIP and CountryCode (matched by URI or Name+Address) so ActiveNodeID
// and load-balance states survive subscription refreshes.
func mergeSyncedSubNodes(cfg *outboundConfig, subID string, parsed []outboundNode) {
	byURI := make(map[string]outboundNode, len(cfg.Nodes))
	byNameAddr := make(map[string]outboundNode, len(cfg.Nodes))
	kept := make([]outboundNode, 0, len(cfg.Nodes)+len(parsed))
	for _, n := range cfg.Nodes {
		if n.Source == subID {
			if u := strings.TrimSpace(n.URI); u != "" {
				byURI[u] = n
			}
			na := strings.TrimSpace(n.Name) + "|" + strings.TrimSpace(n.Address)
			if na != "|" {
				byNameAddr[na] = n
			}
			continue
		}
		kept = append(kept, n)
	}
	usedIDs := make(map[string]bool, len(kept)+len(parsed))
	for _, n := range kept {
		usedIDs[n.ID] = true
	}
	for i := range parsed {
		np := &parsed[i]
		var prev outboundNode
		var matched bool
		if old, ok := byURI[strings.TrimSpace(np.URI)]; ok {
			prev, matched = old, true
		} else {
			na := strings.TrimSpace(np.Name) + "|" + strings.TrimSpace(np.Address)
			if old, ok := byNameAddr[na]; ok {
				prev, matched = old, true
			}
		}
		if matched {
			if prev.ID != "" && !usedIDs[prev.ID] {
				np.ID = prev.ID
			}
			np.Enabled = prev.Enabled
			if prev.LastDelayMs != 0 {
				np.LastDelayMs = prev.LastDelayMs
			}
			if prev.EgressIP != "" {
				np.EgressIP = prev.EgressIP
			}
			if prev.CountryCode != "" {
				np.CountryCode = prev.CountryCode
			}
		}
		usedIDs[np.ID] = true
	}
	cfg.Nodes = append(kept, parsed...)
}

func (h *Handler) fetchSubURLWithFallback(ctx context.Context, subURL, ua string) (string, string) {
	var bodyStr, subUserInfo string
	client := &http.Client{Timeout: 16 * time.Second}
	if httpReq, err := http.NewRequestWithContext(ctx, "GET", subURL, nil); err == nil {
		httpReq.Header.Set("User-Agent", ua)
		resp, err := client.Do(httpReq)
		if err == nil && resp.StatusCode == http.StatusOK {
			subUserInfo = resp.Header.Get("Subscription-Userinfo")
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
			resp.Body.Close()
			bodyStr = string(raw)
		} else if resp != nil {
			resp.Body.Close()
		}
	}
	if strings.TrimSpace(bodyStr) == "" && isOutboundActive() {
		px := fmt.Sprintf("127.0.0.1:%d", outboundSocksPort)
		hdrFile, _ := os.CreateTemp("", "mc-sub-hdr-*")
		hdrPath := ""
		if hdrFile != nil {
			hdrPath = hdrFile.Name()
			_ = hdrFile.Close()
			defer os.Remove(hdrPath)
		}
		args := []string{"-fsSL", "--max-time", "16", "--socks5-hostname", px, "-A", ua}
		if hdrPath != "" {
			args = append(args, "-D", hdrPath)
		}
		args = append(args, subURL)
		cCtx, cCancel := context.WithTimeout(ctx, 20*time.Second)
		out, cerr := exec.CommandContext(cCtx, "curl", args...).Output()
		cCancel()
		if cerr == nil {
			bodyStr = string(out)
			if hdrPath != "" {
				if hb, e := os.ReadFile(hdrPath); e == nil {
					for _, ln := range strings.Split(string(hb), "\n") {
						if strings.HasPrefix(strings.ToLower(strings.TrimSpace(ln)), "subscription-userinfo:") {
							parts := strings.SplitN(ln, ":", 2)
							if len(parts) == 2 {
								subUserInfo = strings.TrimSpace(parts[1])
							}
						}
					}
				}
			}
		}
	}
	return bodyStr, subUserInfo
}

func (h *Handler) handleOutboundFetchSub(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		URL  string `json:"url"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	req.URL = strings.TrimSpace(req.URL)
	req.Name = strings.TrimSpace(req.Name)
	if req.URL == "" || (!strings.HasPrefix(req.URL, "http://") && !strings.HasPrefix(req.URL, "https://")) {
		fail(w, http.StatusBadRequest, "valid http(s) subscription URL is required")
		return
	}
	if req.Name == "" {
		if u, err := url.Parse(req.URL); err == nil && u.Hostname() != "" {
			req.Name = u.Hostname()
		} else {
			req.Name = "Subscription"
		}
	}

	bodyStr, subUserInfo := h.fetchSubURLWithFallback(r.Context(), req.URL, "MControl/1.1.5 v2rayN/6.0")
	upB, downB, totB, expTs := parseSubUserinfo(subUserInfo)
	if strings.TrimSpace(bodyStr) == "" {
		fail(w, http.StatusBadGateway, "failed to download subscription URL (check connectivity or enable Outbound first)")
		return
	}

	subID := req.ID
	if subID == "" {
		subID = "sub-" + shortRandID()
	}

	parsed := parseSubscriptionBody(bodyStr, subID)
	if len(parsed) == 0 {
		fail(w, http.StatusBadRequest, "no supported VLESS/VMess/Trojan/SS/SOCKS5 nodes found in subscription")
		return
	}

	outboundOpMu.Lock()
	cfg := h.loadOutboundCfg()
	foundSub := false
	for i := range cfg.Subs {
		if cfg.Subs[i].ID == subID {
			cfg.Subs[i].Name = req.Name
			cfg.Subs[i].URL = req.URL
			cfg.Subs[i].LastSync = time.Now().Unix()
			cfg.Subs[i].NodeCount = len(parsed)
			cfg.Subs[i].UploadBytes = upB
			cfg.Subs[i].DownloadBytes = downB
			cfg.Subs[i].TotalBytes = totB
			cfg.Subs[i].Expire = expTs
			foundSub = true
			break
		}
	}
	if !foundSub {
		cfg.Subs = append(cfg.Subs, outboundSub{
			ID:            subID,
			Name:          req.Name,
			URL:           req.URL,
			LastSync:      time.Now().Unix(),
			NodeCount:     len(parsed),
			UploadBytes:   upB,
			DownloadBytes: downB,
			TotalBytes:    totB,
			Expire:        expTs,
		})
	}

	mergeSyncedSubNodes(&cfg, subID, parsed)
	if cfg.ActiveNodeID == "" && len(cfg.Nodes) > 0 {
		cfg.ActiveNodeID = cfg.Nodes[0].ID
	}
	_ = h.saveOutboundCfg(cfg)
	outboundOpMu.Unlock()

	if cfg.Enabled && isOutboundActive() {
		_, _, _, _ = h.applyAndStartOutbound(cfg)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"sub_id":  subID,
		"added":   len(parsed),
		"config":  cfg,
		"message": fmt.Sprintf("Synced %d nodes from %s", len(parsed), req.Name),
	})
}

func buildStreamSettings(netType, sec, sni, fp, alpn, pbk, sid, spx, host, path, serviceName, headerType, pcs, vcn, mode, extra, authority string) map[string]any {
	if netType == "" || netType == "raw" {
		netType = "tcp"
	}
	if sec == "" {
		sec = "none"
	}
	stream := map[string]any{"network": netType, "security": sec}

	if sec == "tls" {
		// Xray-core 26.11+ completely removed "allowInsecure" and hard-fails if present; use pcs/vcn when provided.
		tlsSet := map[string]any{}
		if strings.TrimSpace(pcs) != "" {
			tlsSet["pinnedPeerCertSha256"] = strings.TrimSpace(pcs)
		}
		if strings.TrimSpace(vcn) != "" {
			tlsSet["verifyPeerCertByName"] = strings.TrimSpace(vcn)
		}
		if sni != "" {
			tlsSet["serverName"] = sni
		}
		if fp != "" {
			tlsSet["fingerprint"] = fp
		}
		if alpn != "" {
			var list []string
			for _, a := range strings.Split(alpn, ",") {
				if t := strings.TrimSpace(a); t != "" {
					list = append(list, t)
				}
			}
			if len(list) > 0 {
				tlsSet["alpn"] = list
			}
		}
		stream["tlsSettings"] = tlsSet
	} else if sec == "reality" {
		if fp == "" {
			fp = "chrome"
		}
		if spx == "" {
			spx = "/"
		}
		if sni == "" && host != "" {
			sni = host
		}
		realSet := map[string]any{
			"fingerprint": fp,
			"publicKey":   pbk,
			"shortId":     sid,
			"spiderX":     spx,
		}
		if sni != "" {
			realSet["serverName"] = sni
		}
		stream["realitySettings"] = realSet
	}

	switch netType {
	case "ws":
		ws := map[string]any{"path": "/"}
		if path != "" {
			ws["path"] = path
		}
		if host != "" {
			ws["headers"] = map[string]any{"Host": host}
		}
		stream["wsSettings"] = ws
	case "grpc":
		gs := map[string]any{"serviceName": serviceName}
		if serviceName == "" && path != "" {
			gs["serviceName"] = strings.TrimPrefix(path, "/")
		}
		if strings.TrimSpace(authority) != "" {
			gs["authority"] = strings.TrimSpace(authority)
		}
		if strings.EqualFold(strings.TrimSpace(mode), "multi") {
			gs["multiMode"] = true
		}
		stream["grpcSettings"] = gs
	case "xhttp", "splithttp":
		stream["network"] = "xhttp"
		xh := map[string]any{"path": "/"}
		if path != "" {
			xh["path"] = path
		}
		if host != "" {
			xh["host"] = host
		}
		if m := strings.TrimSpace(mode); m != "" {
			xh["mode"] = m
		}
		if exStr := strings.TrimSpace(extra); exStr != "" {
			var exMap map[string]any
			if json.Unmarshal([]byte(exStr), &exMap) == nil && len(exMap) > 0 {
				xh["extra"] = exMap
			}
		}
		stream["xhttpSettings"] = xh
	case "httpupgrade":
		hu := map[string]any{"path": "/"}
		if path != "" {
			hu["path"] = path
		}
		if host != "" {
			hu["host"] = host
		}
		stream["httpupgradeSettings"] = hu
	case "tcp":
		if strings.EqualFold(headerType, "http") {
			reqHdr := map[string]any{}
			if host != "" {
				reqHdr["Host"] = strings.Split(host, ",")
			}
			reqPath := []string{"/"}
			if path != "" {
				reqPath = strings.Split(path, ",")
			}
			stream["tcpSettings"] = map[string]any{
				"header": map[string]any{
					"type": "http",
					"request": map[string]any{
						"path":    reqPath,
						"headers": reqHdr,
					},
				},
			}
		}
	}
	return stream
}

func parseLinkToXrayOutbound(link, tag string) (map[string]any, error) {
	link = strings.TrimSpace(link)
	if link == "" {
		return nil, fmt.Errorf("outbound link is empty")
	}
	low := strings.ToLower(link)

	switch {
	case strings.HasPrefix(low, "vless://"):
		u, err := url.Parse(link)
		if err != nil {
			return nil, fmt.Errorf("invalid vless URI: %w", err)
		}
		if u.Hostname() == "" || u.User == nil || u.User.Username() == "" {
			return nil, fmt.Errorf("incomplete vless URI (missing host or UUID)")
		}
		port, _ := strconv.Atoi(u.Port())
		if port == 0 {
			port = 443
		}
		q := u.Query()
		sec := q.Get("security")
		if sec == "" {
			sec = "none"
		}
		netType := q.Get("type")
		if netType == "" {
			netType = "tcp"
		}
		sni := q.Get("sni")
		if sni == "" && sec == "tls" {
			sni = q.Get("host")
			if sni == "" {
				sni = u.Hostname()
			}
		}
		pcs := q.Get("pcs")
		if pcs == "" {
			pcs = q.Get("pinnedPeerCertSha256")
		}
		vcn := q.Get("vcn")
		if vcn == "" {
			vcn = q.Get("verifyPeerCertByName")
		}
		stream := buildStreamSettings(
			netType, sec, sni, q.Get("fp"), q.Get("alpn"),
			q.Get("pbk"), q.Get("sid"), q.Get("spx"),
			q.Get("host"), q.Get("path"), q.Get("serviceName"), q.Get("headerType"),
			pcs, vcn, q.Get("mode"), q.Get("extra"), q.Get("authority"),
		)
		enc := q.Get("encryption")
		if enc == "" {
			enc = "none"
		}
		fl := strings.TrimSpace(q.Get("flow"))
		netLow := strings.ToLower(strings.TrimSpace(netType))
		allowFlow := fl != "" && (sec == "tls" || sec == "reality") && (netLow == "" || netLow == "tcp" || netLow == "raw")
		var settings map[string]any
		if xrayUsesFlatVLESS() {
			// Xray-core 25.10+ / 26.12+: flat VLESS outbound settings (settings.vnext was removed in 26.12)
			settings = map[string]any{
				"address":    u.Hostname(),
				"port":       port,
				"id":         u.User.Username(),
				"encryption": enc,
			}
			if allowFlow {
				settings["flow"] = fl
			}
		} else {
			user := map[string]any{"id": u.User.Username(), "encryption": enc}
			if allowFlow {
				user["flow"] = fl
			}
			settings = map[string]any{
				"vnext": []any{map[string]any{
					"address": u.Hostname(),
					"port":    port,
					"users":   []any{user},
				}},
			}
		}
		return map[string]any{
			"tag":            tag,
			"protocol":       "vless",
			"settings":       settings,
			"streamSettings": stream,
		}, nil

	case strings.HasPrefix(low, "trojan://"):
		u, err := url.Parse(link)
		if err != nil {
			return nil, fmt.Errorf("invalid trojan URI: %w", err)
		}
		if u.Hostname() == "" || u.User == nil || u.User.Username() == "" {
			return nil, fmt.Errorf("incomplete trojan URI (missing host or password)")
		}
		port, _ := strconv.Atoi(u.Port())
		if port == 0 {
			port = 443
		}
		q := u.Query()
		sec := strings.ToLower(strings.TrimSpace(q.Get("security")))
		// Xray-core 26+ strictly forbids trojan without TLS/Reality on public IPs or domains
		if sec == "" || sec == "none" || (sec != "tls" && sec != "reality") {
			if sec != "none" || !isPrivateOrLocalHost(u.Hostname()) {
				sec = "tls"
			}
		}
		sni := q.Get("sni")
		if sni == "" {
			sni = q.Get("peer")
		}
		if sni == "" {
			sni = u.Hostname()
		}
		netType := q.Get("type")
		if netType == "" {
			netType = "tcp"
		}
		pcs := q.Get("pcs")
		if pcs == "" {
			pcs = q.Get("pinnedPeerCertSha256")
		}
		vcn := q.Get("vcn")
		if vcn == "" {
			vcn = q.Get("verifyPeerCertByName")
		}
		stream := buildStreamSettings(
			netType, sec, sni, q.Get("fp"), q.Get("alpn"),
			q.Get("pbk"), q.Get("sid"), q.Get("spx"),
			q.Get("host"), q.Get("path"), q.Get("serviceName"), q.Get("headerType"),
			pcs, vcn, q.Get("mode"), q.Get("extra"), q.Get("authority"),
		)
		pass := u.User.Username()
		var settings map[string]any
		if xrayUsesFlatOutbound() {
			settings = map[string]any{
				"address":  u.Hostname(),
				"port":     port,
				"password": pass,
			}
		} else {
			settings = map[string]any{
				"servers": []any{map[string]any{
					"address":  u.Hostname(),
					"port":     port,
					"password": pass,
				}},
			}
		}
		return map[string]any{
			"tag":            tag,
			"protocol":       "trojan",
			"settings":       settings,
			"streamSettings": stream,
		}, nil

	case strings.HasPrefix(low, "vmess://"):
		b64 := strings.TrimSpace(strings.SplitN(link[8:], "#", 2)[0])
		raw, err := decodeFlexibleBase64(b64)
		if err != nil {
			return nil, fmt.Errorf("invalid vmess base64")
		}
		var vm map[string]any
		if err := json.Unmarshal(raw, &vm); err != nil {
			return nil, fmt.Errorf("invalid vmess JSON")
		}
		addr := mapStr(vm, "add")
		uid := mapStr(vm, "id")
		if addr == "" || uid == "" {
			return nil, fmt.Errorf("incomplete vmess JSON (missing add or id)")
		}
		port, _ := strconv.Atoi(mapStr(vm, "port"))
		if port == 0 {
			port = 443
		}
		netType := mapStr(vm, "net")
		if netType == "" {
			netType = "tcp"
		}
		sec := "none"
		if strings.EqualFold(mapStr(vm, "tls"), "tls") {
			sec = "tls"
		}
		sni := mapStr(vm, "sni")
		host := mapStr(vm, "host")
		if sni == "" {
			if host != "" {
				sni = host
			} else {
				sni = addr
			}
		}
		scy := mapStr(vm, "scy")
		if scy == "" {
			scy = "auto"
		}
		stream := buildStreamSettings(
			netType, sec, sni, mapStr(vm, "fp"), mapStr(vm, "alpn"),
			"", "", "", host, mapStr(vm, "path"), mapStr(vm, "path"), mapStr(vm, "type"),
			mapStr(vm, "pcs"), mapStr(vm, "vcn"), mapStr(vm, "mode"), mapStr(vm, "extra"), mapStr(vm, "authority"),
		)
		var settings map[string]any
		if xrayUsesFlatOutbound() {
			settings = map[string]any{
				"address":  addr,
				"port":     port,
				"id":       uid,
				"security": scy,
			}
		} else {
			settings = map[string]any{
				"vnext": []any{map[string]any{
					"address": addr,
					"port":    port,
					"users":   []any{map[string]any{"id": uid, "security": scy}},
				}},
			}
		}
		return map[string]any{
			"tag":            tag,
			"protocol":       "vmess",
			"settings":       settings,
			"streamSettings": stream,
		}, nil

	case strings.HasPrefix(low, "ss://"):
		u, err := url.Parse(link)
		if err != nil {
			return nil, fmt.Errorf("invalid ss URI: %w", err)
		}
		var method, password, host string
		var port int
		if u.User != nil && u.Hostname() != "" {
			host = u.Hostname()
			port, _ = strconv.Atoi(u.Port())
			if p, ok := u.User.Password(); ok {
				method = u.User.Username()
				password = p
			} else if dec, err := decodeFlexibleBase64(u.User.Username()); err == nil {
				parts := strings.SplitN(string(dec), ":", 2)
				if len(parts) == 2 {
					method, password = parts[0], parts[1]
				}
			}
		} else {
			rawPart := strings.SplitN(strings.SplitN(link[5:], "#", 2)[0], "?", 2)[0]
			if dec, err := decodeFlexibleBase64(rawPart); err == nil {
				decStr := string(dec)
				if at := strings.LastIndex(decStr, "@"); at > 0 {
					cred := decStr[:at]
					hp := decStr[at+1:]
					if cp := strings.SplitN(cred, ":", 2); len(cp) == 2 {
						method, password = cp[0], cp[1]
					}
					if h2, p2, sErr := net.SplitHostPort(hp); sErr == nil {
						host = h2
						port, _ = strconv.Atoi(p2)
					}
				} else if u2, err := url.Parse("ss://" + decStr); err == nil && u2.User != nil {
					host = u2.Hostname()
					port, _ = strconv.Atoi(u2.Port())
					method = u2.User.Username()
					password, _ = u2.User.Password()
				}
			}
		}
		if host == "" || port == 0 || method == "" {
			return nil, fmt.Errorf("incomplete shadowsocks URI")
		}
		var settings map[string]any
		if xrayUsesFlatOutbound() {
			settings = map[string]any{
				"address":  host,
				"port":     port,
				"method":   method,
				"password": password,
			}
		} else {
			settings = map[string]any{
				"servers": []any{map[string]any{
					"address":  host,
					"port":     port,
					"method":   method,
					"password": password,
				}},
			}
		}
		return map[string]any{
			"tag":      tag,
			"protocol": "shadowsocks",
			"settings": settings,
		}, nil

	case strings.HasPrefix(low, "socks://") || strings.HasPrefix(low, "socks5://"):
		u, err := url.Parse(link)
		if err != nil {
			return nil, fmt.Errorf("invalid socks URI: %w", err)
		}
		if u.Hostname() == "" {
			return nil, fmt.Errorf("incomplete socks5 URI")
		}
		port, _ := strconv.Atoi(u.Port())
		if port == 0 {
			port = 1080
		}
		var settings map[string]any
		if xrayUsesFlatOutbound() {
			settings = map[string]any{"address": u.Hostname(), "port": port}
			if u.User != nil && u.User.Username() != "" {
				p, _ := u.User.Password()
				settings["user"] = u.User.Username()
				settings["pass"] = p
			}
		} else {
			srv := map[string]any{"address": u.Hostname(), "port": port}
			if u.User != nil && u.User.Username() != "" {
				p, _ := u.User.Password()
				srv["users"] = []any{map[string]any{"user": u.User.Username(), "pass": p}}
			}
			settings = map[string]any{"servers": []any{srv}}
		}
		return map[string]any{
			"tag":      tag,
			"protocol": "socks",
			"settings": settings,
		}, nil

	default:
		return nil, fmt.Errorf("unsupported URI scheme (use vless://, vmess://, trojan://, ss://, or socks5://)")
	}
}

func installOrUpdateXray(mirrorURL, cacheDir string) (string, error) {
	mirrorBase := strings.TrimRight(strings.TrimSpace(mirrorURL), "/")
	if mirrorBase == "" {
		mirrorBase = "https://c107328.parspack.net/c107328/MControl"
	}
	if strings.TrimSpace(cacheDir) == "" {
		cacheDir = "/var/lib/mcontrol/cache"
	}
	proxyFlag := ""
	if isOutboundActive() {
		proxyFlag = fmt.Sprintf("--socks5-hostname 127.0.0.1:%d", outboundSocksPort)
	}
	script := fmt.Sprintf(`set -e
TMPD=$(mktemp -d)
trap 'rm -rf "$TMPD"' EXIT
ARCH=$(uname -m)
GOARCH="amd64"
ASSET="Xray-linux-64.zip"
if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then
  GOARCH="arm64"
  ASSET="Xray-linux-arm64-v8a.zip"
fi
MIRROR=%s
BUNDLE_CACHE=%s"/bundle/mcontrol-bundle-linux-${GOARCH}.tar.gz"

# 1) Fast offline install from local cached bundle if xray is inside it
if [ -f "$BUNDLE_CACHE" ]; then
  if tar -xzf "$BUNDLE_CACHE" -C "$TMPD" bin/xray 2>/dev/null && [ -s "$TMPD/bin/xray" ]; then
    chmod 755 "$TMPD/bin/xray"
    if "$TMPD/bin/xray" version >/dev/null 2>&1; then
      install -m 755 "$TMPD/bin/xray" /usr/local/bin/xray
      exit 0
    fi
  fi
fi

# 2) Direct fast download from Iran Mirror (ParsPack — stall-protected so foreign hosts fail over in 6s)
if curl -4 -fsSL --connect-timeout 6 --speed-limit 8192 --speed-time 6 --max-time 35 "${MIRROR}/xray-linux-${GOARCH}" -o "$TMPD/xray" 2>/dev/null && [ -s "$TMPD/xray" ]; then
  chmod 755 "$TMPD/xray"
  if "$TMPD/xray" version >/dev/null 2>&1; then
    install -m 755 "$TMPD/xray" /usr/local/bin/xray
    exit 0
  fi
fi

# 3) Fallback to GitHub MControl bundle-latest
GH_BIN="https://github.com/htzserv/MControl/releases/download/bundle-latest/xray-linux-${GOARCH}"
if curl -4 -fsSL --connect-timeout 10 --speed-limit 8192 --speed-time 6 --max-time 60 %s "$GH_BIN" -o "$TMPD/xray" 2>/dev/null || curl -4 -fsSL --connect-timeout 10 --speed-limit 8192 --speed-time 6 --max-time 60 "$GH_BIN" -o "$TMPD/xray" 2>/dev/null; then
  chmod 755 "$TMPD/xray"
  if "$TMPD/xray" version >/dev/null 2>&1; then
    install -m 755 "$TMPD/xray" /usr/local/bin/xray
    exit 0
  fi
fi

# 4) Final fallback to official XTLS/Xray-core GitHub release zip
URL="https://github.com/XTLS/Xray-core/releases/latest/download/${ASSET}"
curl -4 -fsSL --connect-timeout 10 --speed-limit 8192 --speed-time 6 --max-time 60 %s "$URL" -o "$TMPD/xray.zip" || curl -4 -fsSL --connect-timeout 10 --speed-limit 8192 --speed-time 6 --max-time 60 "$URL" -o "$TMPD/xray.zip"
if command -v unzip >/dev/null 2>&1; then
  unzip -qo "$TMPD/xray.zip" xray -d "$TMPD"
else
  python3 -c "import zipfile; zipfile.ZipFile('$TMPD/xray.zip').extract('xray', '$TMPD')"
fi
install -m 755 "$TMPD/xray" /usr/local/bin/xray`, sshclient.ShQuote(mirrorBase), sshclient.ShQuote(cacheDir), proxyFlag, proxyFlag)
	out, err := runBashWithTimeout(120*time.Second, script)
	if err != nil {
		return "", fmt.Errorf("failed to install xray (mirror & github): %s (%w)", strings.TrimSpace(string(out)), err)
	}
	return "/usr/local/bin/xray", nil
}


func reinstallFreshXray(mirrorURL, cacheDir string) (string, error) {
	mirrorBase := strings.TrimRight(strings.TrimSpace(mirrorURL), "/")
	if mirrorBase == "" {
		mirrorBase = "https://c107328.parspack.net/c107328/MControl"
	}
	if strings.TrimSpace(cacheDir) == "" {
		cacheDir = "/var/lib/mcontrol/cache"
	}
	script := fmt.Sprintf(`set -e
TMPD=$(mktemp -d)
trap 'rm -rf "$TMPD"' EXIT
ARCH=$(uname -m)
GOARCH="amd64"
ASSET="Xray-linux-64.zip"
if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then
  GOARCH="arm64"
  ASSET="Xray-linux-arm64-v8a.zip"
fi
MIRROR=%s
BUNDLE_CACHE=%s"/bundle/mcontrol-bundle-linux-${GOARCH}.tar.gz"

# 1) Fresh direct download from Iran Mirror (ParsPack — stall-protected so foreign hosts fail over in 6s)
if curl -4 -fsSL --connect-timeout 6 --speed-limit 8192 --speed-time 6 --max-time 35 "${MIRROR}/xray-linux-${GOARCH}" -o "$TMPD/xray" 2>/dev/null && [ -s "$TMPD/xray" ]; then
  chmod 755 "$TMPD/xray"
  if "$TMPD/xray" version >/dev/null 2>&1; then
    install -m 755 "$TMPD/xray" /usr/local/bin/xray
    exit 0
  fi
fi

# 2) Fresh download from GitHub MControl bundle-latest
GH_BIN="https://github.com/htzserv/MControl/releases/download/bundle-latest/xray-linux-${GOARCH}"
if curl -4 -fsSL --connect-timeout 10 --speed-limit 8192 --speed-time 6 --max-time 60 "$GH_BIN" -o "$TMPD/xray" 2>/dev/null && [ -s "$TMPD/xray" ]; then
  chmod 755 "$TMPD/xray"
  if "$TMPD/xray" version >/dev/null 2>&1; then
    install -m 755 "$TMPD/xray" /usr/local/bin/xray
    exit 0
  fi
fi

# 3) Official XTLS/Xray-core GitHub release zip
URL="https://github.com/XTLS/Xray-core/releases/latest/download/${ASSET}"
if curl -4 -fsSL --connect-timeout 10 --speed-limit 8192 --speed-time 6 --max-time 60 "$URL" -o "$TMPD/xray.zip" 2>/dev/null && [ -s "$TMPD/xray.zip" ]; then
  if command -v unzip >/dev/null 2>&1; then
    unzip -qo "$TMPD/xray.zip" xray -d "$TMPD"
  else
    python3 -c "import zipfile; zipfile.ZipFile('$TMPD/xray.zip').extract('xray', '$TMPD')"
  fi
  if [ -s "$TMPD/xray" ]; then
    chmod 755 "$TMPD/xray"
    if "$TMPD/xray" version >/dev/null 2>&1; then
      install -m 755 "$TMPD/xray" /usr/local/bin/xray
      exit 0
    fi
  fi
fi

# 4) Offline fallback to local cached bundle if network is unreachable
if [ -f "$BUNDLE_CACHE" ]; then
  if tar -xzf "$BUNDLE_CACHE" -C "$TMPD" bin/xray 2>/dev/null && [ -s "$TMPD/bin/xray" ]; then
    chmod 755 "$TMPD/bin/xray"
    if "$TMPD/bin/xray" version >/dev/null 2>&1; then
      install -m 755 "$TMPD/bin/xray" /usr/local/bin/xray
      exit 0
    fi
  fi
fi
echo "failed to download or extract fresh xray binary" >&2
exit 1`, sshclient.ShQuote(mirrorBase), sshclient.ShQuote(cacheDir))
	out, err := runBashWithTimeout(120*time.Second, script)
	if err != nil {
		return "", fmt.Errorf("failed to reinstall xray: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	return "/usr/local/bin/xray", nil
}

func ensureXrayInstalled(mirrorURL, cacheDir string) (string, error) {
	if p := xrayBinPath(); p != "" {
		return p, nil
	}
	return installOrUpdateXray(mirrorURL, cacheDir)
}

func (h *Handler) applyAndStartOutbound(req outboundConfig) (int, string, int, error) {
	outboundApplyMu.Lock()
	defer outboundApplyMu.Unlock()
	if req.Mode != "single" && req.Mode != "loadbalance" {
		req.Mode = "single"
	}
	if req.LBStrategy == "" {
		req.LBStrategy = "leastPing"
	}
	if req.ProbeURL == "" {
		req.ProbeURL = "https://www.gstatic.com/generate_204"
	}
	if req.ProbeInterval == "" {
		req.ProbeInterval = "30s"
	}
	if req.Subs == nil {
		req.Subs = []outboundSub{}
	}
	if req.Nodes == nil {
		req.Nodes = []outboundNode{}
	}

	bin, err := ensureXrayInstalled(h.store.GetSettings().PanelMirrorURL, h.cacheDir())
	if err != nil {
		return 0, "", http.StatusBadGateway, err
	}

	var outbounds []any
	var activeSingleName string
	var firstErr error

	if req.Mode == "single" {
		var chosen *outboundNode
		for i := range req.Nodes {
			if req.Nodes[i].ID == req.ActiveNodeID && strings.TrimSpace(req.Nodes[i].URI) != "" {
				chosen = &req.Nodes[i]
				break
			}
		}
		if chosen == nil {
			for i := range req.Nodes {
				if req.Nodes[i].Enabled && strings.TrimSpace(req.Nodes[i].URI) != "" {
					chosen = &req.Nodes[i]
					req.ActiveNodeID = chosen.ID
					_ = h.saveOutboundCfg(req)
					break
				}
			}
		}
		if chosen == nil {
			return 0, "", http.StatusBadRequest, fmt.Errorf("select or add an active single config first")
		}
		obj, err := parseLinkToXrayOutbound(chosen.URI, "proxy-0")
		if err != nil {
			return 0, "", http.StatusBadRequest, fmt.Errorf("invalid active config: %w", err)
		}
		outbounds = append(outbounds, obj)
		activeSingleName = chosen.Name
	} else {
		for _, n := range req.Nodes {
			if !n.Enabled || strings.TrimSpace(n.URI) == "" {
				continue
			}
			tag := fmt.Sprintf("proxy-%d", len(outbounds))
			obj, err := parseLinkToXrayOutbound(n.URI, tag)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			outbounds = append(outbounds, obj)
		}
		if len(outbounds) == 0 {
			msg := "no enabled valid outbound nodes found"
			if firstErr != nil {
				msg = firstErr.Error()
			}
			return 0, "", http.StatusBadRequest, fmt.Errorf("%s", msg)
		}
	}

	fullCfg := map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{
			map[string]any{
				"tag":      "mc-local-socks",
				"listen":   "127.0.0.1",
				"port":     outboundSocksPort,
				"protocol": "socks",
				"settings": map[string]any{"auth": "noauth", "udp": true},
			},
		},
		"outbounds": outbounds,
	}

	if req.Mode == "loadbalance" && len(outbounds) > 1 {
		strat := req.LBStrategy
		switch strat {
		case "leastPing", "leastLoad", "roundRobin", "random":
		default:
			strat = "leastPing"
		}
		if strat == "leastLoad" {
			fullCfg["burstObservatory"] = map[string]any{
				"subjectSelector": []string{"proxy-"},
				"pingConfig": map[string]any{
					"destination": req.ProbeURL,
					"interval":    req.ProbeInterval,
					"sampling":    3,
					"timeout":     "5s",
				},
			}
		} else if strat == "leastPing" {
			fullCfg["observatory"] = map[string]any{
				"subjectSelector":   []string{"proxy-"},
				"probeURL":          req.ProbeURL,
				"probeInterval":     req.ProbeInterval,
				"enableConcurrency": true,
			}
		}
		// Note: roundRobin and random intentionally omit observatory so Xray-core 26+
		// immediately balances across all proxy-* nodes without waiting on probeURL reachability.
		bal := map[string]any{
			"tag":      "mc-balancer",
			"selector": []string{"proxy-"},
			"strategy": map[string]any{"type": strat},
		}
		if strat == "leastPing" || strat == "leastLoad" {
			bal["fallbackTag"] = "proxy-0"
		}
		fullCfg["routing"] = map[string]any{
			"domainStrategy": "AsIs",
			"balancers":      []any{bal},
			"rules": []any{
				map[string]any{
					"type":        "field",
					"inboundTag":  []string{"mc-local-socks"},
					"balancerTag": "mc-balancer",
				},
			},
		}
	} else {
		fullCfg["routing"] = map[string]any{
			"domainStrategy": "AsIs",
			"rules": []any{
				map[string]any{
					"type":        "field",
					"inboundTag":  []string{"mc-local-socks"},
					"outboundTag": "proxy-0",
				},
			},
		}
	}

	_ = os.MkdirAll("/etc/mcontrol", 0750)
	b, _ := json.MarshalIndent(fullCfg, "", "  ")
	modeDesc := "Single Config"
	if activeSingleName != "" {
		modeDesc = "Single Config (" + activeSingleName + ")"
	}
	if req.Mode == "loadbalance" {
		if len(outbounds) > 1 {
			modeDesc = fmt.Sprintf("Load Balance • %d Nodes (%s)", len(outbounds), req.LBStrategy)
		} else {
			modeDesc = fmt.Sprintf("Load Balance • 1 Node active (enable 2+ nodes for %s)", req.LBStrategy)
		}
	}
	// Skip restarting Xray if the rendered config is byte-identical and SOCKS5 is already live.
	if existing, rerr := os.ReadFile(outboundCfgPath); rerr == nil && bytes.Equal(existing, b) {
		if _, uerr := os.Stat("/etc/systemd/system/" + outboundUnit); uerr == nil {
			invalidateOutboundActiveCache()
			if isOutboundActive() {
				return len(outbounds), modeDesc, http.StatusOK, nil
			}
		}
	}
	// Atomic validate on temp file first so an invalid config NEVER clobbers a working live outbound!
	// Keep the .json extension so Xray 26.x auto-detects the config format during -test validation.
	tmpCfgPath := strings.TrimSuffix(outboundCfgPath, ".json") + ".tmp.json"
	if err := os.WriteFile(tmpCfgPath, b, 0600); err != nil {
		return 0, "", http.StatusInternalServerError, fmt.Errorf("write temp config failed: %w", err)
	}
	tCtx, tCancel := context.WithTimeout(context.Background(), 15*time.Second)
	testOut, testErr := exec.CommandContext(tCtx, bin, "run", "-test", "-c", tmpCfgPath).CombinedOutput()
	tCancel()
	if testErr != nil {
		_ = os.Remove(tmpCfgPath)
		return 0, "", http.StatusBadRequest, fmt.Errorf("Xray config validation failed: %s", strings.TrimSpace(string(testOut)))
	}
	if err := os.Rename(tmpCfgPath, outboundCfgPath); err != nil {
		_ = os.Remove(tmpCfgPath)
		return 0, "", http.StatusInternalServerError, fmt.Errorf("apply config failed: %w", err)
	}

	unitTxt := fmt.Sprintf(`[Unit]
Description=MControl Master Isolated Outbound (Xray SOCKS5 127.0.0.1:%d)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=%s run -c %s
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
`, outboundSocksPort, bin, outboundCfgPath)

	if err := os.WriteFile("/etc/systemd/system/"+outboundUnit, []byte(unitTxt), 0644); err != nil {
		return 0, "", http.StatusInternalServerError, fmt.Errorf("write service failed: %w", err)
	}
	_, _ = runSystemctlTimeout(15*time.Second, "daemon-reload")
	_, _ = runSystemctlTimeout(15*time.Second, "enable", outboundUnit)
	rCtx, rCancel := context.WithTimeout(context.Background(), 20*time.Second)
	out, err := exec.CommandContext(rCtx, "systemctl", "restart", outboundUnit).CombinedOutput()
	rCancel()
	if err != nil {
		invalidateOutboundActiveCache()
		return 0, "", http.StatusInternalServerError, fmt.Errorf("start outbound failed: %s", strings.TrimSpace(string(out)))
	}

	active := false
	for i := 0; i < 6; i++ {
		time.Sleep(500 * time.Millisecond)
		invalidateOutboundActiveCache()
		if isOutboundActive() {
			active = true
			break
		}
	}
	if !active {
		jlog, _ := exec.Command("journalctl", "-u", outboundUnit, "-n", "12", "--no-pager").CombinedOutput()
		return 0, "", http.StatusInternalServerError, fmt.Errorf("Xray started but SOCKS5 127.0.0.1:10808 did not come up:\n%s", strings.TrimSpace(string(jlog)))
	}

	return len(outbounds), modeDesc, http.StatusOK, nil
}

// StartOutboundAutoRestore reconciles Master Outbound (Xray) on startup / after DB restore.

func (h *Handler) syncAllOutboundSubs() {
	snap := h.loadOutboundCfg()
	if len(snap.Subs) == 0 {
		return
	}
	type subSyncRes struct {
		id                     string
		parsed                 []outboundNode
		upB, downB, totB, expT int64
		syncAt                 int64
	}
	var results []subSyncRes
	for _, sub := range snap.Subs {
		if strings.TrimSpace(sub.URL) == "" {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		bodyStr, subUserInfo := h.fetchSubURLWithFallback(ctx, sub.URL, "MControl/1.1.5 v2rayNG/1.8.23")
		cancel()
		if strings.TrimSpace(bodyStr) == "" {
			continue
		}
		parsed := parseSubscriptionBody(bodyStr, sub.ID)
		if len(parsed) == 0 {
			continue
		}
		upB, downB, totB, expTs := parseSubUserinfo(subUserInfo)
		results = append(results, subSyncRes{id: sub.ID, parsed: parsed, upB: upB, downB: downB, totB: totB, expT: expTs, syncAt: time.Now().Unix()})
	}
	if len(results) == 0 {
		return
	}
	outboundOpMu.Lock()
	latest := h.loadOutboundCfg()
	changed := false
	for _, res := range results {
		for i := range latest.Subs {
			if latest.Subs[i].ID == res.id {
				latest.Subs[i].LastSync = res.syncAt
				latest.Subs[i].NodeCount = len(res.parsed)
				latest.Subs[i].UploadBytes = res.upB
				latest.Subs[i].DownloadBytes = res.downB
				latest.Subs[i].TotalBytes = res.totB
				latest.Subs[i].Expire = res.expT
				mergeSyncedSubNodes(&latest, res.id, res.parsed)
				changed = true
				break
			}
		}
	}
	if changed {
		_ = h.saveOutboundCfg(latest)
	}
	outboundOpMu.Unlock()
	if changed && latest.Enabled && len(latest.Nodes) > 0 {
		_, _, _, _ = h.applyAndStartOutbound(latest)
	}
}

func (h *Handler) StartOutboundAutoRestore() {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[outbound-sub] panic recovered: %v", r)
			}
		}()
		for {
			select {
			case <-h.stopCh:
				return
			case <-time.After(1 * time.Minute):
			}
			if h.isStopped() {
				return
			}
			cfg := h.loadOutboundCfg()
			if !cfg.SubAutoSync || len(cfg.Subs) == 0 {
				continue
			}
			ivMin := cfg.SubSyncMin
			if ivMin < 10 {
				ivMin = 60
			}
			now := time.Now().Unix()
			need := false
			for _, s := range cfg.Subs {
				if now-s.LastSync >= int64(ivMin*60) {
					need = true
					break
				}
			}
			if need {
				h.syncAllOutboundSubs()
			}
		}
	}()
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[outbound-restore] panic recovered: %v", r)
			}
		}()
		cfg := h.loadOutboundCfg()
		if !cfg.Enabled || len(cfg.Nodes) == 0 {
			return
		}
		if _, err := os.Stat(outboundCfgPath); err == nil && isOutboundActive() {
			return
		}
		log.Printf("[outbound] auto-restoring Master Outbound (Xray) from database config...")
		for attempt := 1; attempt <= 3; attempt++ {
			if h.isStopped() {
				return
			}
			cfg = h.loadOutboundCfg()
			if !cfg.Enabled || len(cfg.Nodes) == 0 {
				return
			}
			n, desc, _, err := h.applyAndStartOutbound(cfg)
			if err == nil {
				log.Printf("[outbound] auto-restored successfully (%d node(s) • %s)", n, desc)
				return
			}
			log.Printf("[outbound] auto-restore attempt %d failed: %v", attempt, err)
			select {
			case <-h.stopCh:
				return
			case <-time.After(time.Duration(attempt*8) * time.Second):
			}
		}
	}()
}

func (h *Handler) handleOutboundSave(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		outboundConfig
		SaveOnly bool `json:"save_only"`
	}
	if !readJSON(w, r, &payload) {
		return
	}
	req := payload.outboundConfig
	if req.Mode != "single" && req.Mode != "loadbalance" {
		req.Mode = "single"
	}
	if req.LBStrategy == "" {
		req.LBStrategy = "leastPing"
	}
	if req.ProbeURL == "" {
		req.ProbeURL = "https://www.gstatic.com/generate_204"
	}
	if req.ProbeInterval == "" {
		req.ProbeInterval = "30s"
	}
	if req.Subs == nil {
		req.Subs = []outboundSub{}
	}
	if req.Nodes == nil {
		req.Nodes = []outboundNode{}
	}
	req.Link = strings.TrimSpace(req.Link)
	if len(req.Nodes) == 0 && req.Link != "" {
		if n, ok := parseNodeSummary(req.Link, "manual"); ok {
			req.Nodes = append(req.Nodes, n)
			req.ActiveNodeID = n.ID
		}
	}
	if err := h.saveOutboundCfg(req); err != nil {
		fail(w, http.StatusInternalServerError, "failed to save outbound config to database: "+err.Error())
		return
	}

	if payload.SaveOnly {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"config":  req,
			"running": isOutboundActive(),
			"message": "Outbound config saved.",
		})
		return
	}

	if !req.Enabled {
		outboundApplyMu.Lock()
		_, _ = runSystemctlTimeout(15*time.Second, "disable", "--now", outboundUnit)
		invalidateOutboundActiveCache()
		outboundApplyMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "running": false, "message": "Xray Core Outbound disabled & saved."})
		return
	}

	activeNodes, modeDesc, code, err := h.applyAndStartOutbound(req)
	if err != nil {
		// Keep user's saved nodes/settings intact, but keep Enabled in sync with actual live state.
		req.Enabled = isOutboundActive()
		_ = h.saveOutboundCfg(req)
		fail(w, code, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"running":      true,
		"xray_version": xrayVersionString(),
		"active_nodes": activeNodes,
		"socks_addr":   fmt.Sprintf("127.0.0.1:%d", outboundSocksPort),
		"message":      fmt.Sprintf("Master Outbound active on 127.0.0.1:%d • %s", outboundSocksPort, modeDesc),
	})
}

func (h *Handler) handleOutboundStop(w http.ResponseWriter, r *http.Request) {
	outboundApplyMu.Lock()
	defer outboundApplyMu.Unlock()
	cfg := h.loadOutboundCfg()
	cfg.Enabled = false
	h.saveOutboundCfg(cfg)
	_, _ = runSystemctlTimeout(15*time.Second, "disable", "--now", outboundUnit)
	invalidateOutboundActiveCache()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "running": false})
}

func (h *Handler) handleOutboundTest(w http.ResponseWriter, r *http.Request) {
	if !isOutboundActive() {
		fail(w, http.StatusBadRequest, "Xray Core Outbound is not running on 127.0.0.1:10808. Save & Start it first.")
		return
	}
	out, _ := runBashWithTimeout(30*time.Second, fmt.Sprintf(`
t_ip=$(curl -sS --max-time 8 --socks5-hostname 127.0.0.1:%d https://api.ipify.org 2>&1 || echo "FAILED")
t_gh=$(curl -sS --max-time 8 --socks5-hostname 127.0.0.1:%d -o /dev/null -w "HTTP %%{http_code} | %%{time_total}s" https://api.github.com/zen 2>&1 || echo "FAILED")
t_tg=$(curl -sS --max-time 8 --socks5-hostname 127.0.0.1:%d -o /dev/null -w "HTTP %%{http_code} | %%{time_total}s" https://api.telegram.org 2>&1 || echo "FAILED")
echo "Exit IP     : $t_ip"
echo "GitHub API  : $t_gh"
echo "Telegram API: $t_tg"
`, outboundSocksPort, outboundSocksPort, outboundSocksPort))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": strings.TrimSpace(string(out))})
}

func freeLocalPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

func measureTCPAddressDelay(addr string) int {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return -1
	}
	t0 := time.Now()
	c, err := net.DialTimeout("tcp", addr, 3500*time.Millisecond)
	if err != nil {
		return -1
	}
	_ = c.Close()
	ms := int(time.Since(t0).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	return ms
}

func probeEgressViaSocks5(proxy string) (string, string) {
	// Lightweight ip-api / ipify probe over local SOCKS5 to discover exit IP & ISO country code
	c1Ctx, c1Cancel := context.WithTimeout(context.Background(), 6*time.Second)
	out, err := exec.CommandContext(c1Ctx, "curl", "-sS", "--max-time", "4", "--socks5-hostname", proxy, "http://ip-api.com/json/?fields=status,query,countryCode").Output()
	c1Cancel()
	if err == nil && len(out) > 0 {
		var r struct {
			Status      string `json:"status"`
			Query       string `json:"query"`
			CountryCode string `json:"countryCode"`
		}
		if json.Unmarshal(out, &r) == nil && r.Query != "" {
			return strings.TrimSpace(r.Query), strings.ToUpper(strings.TrimSpace(r.CountryCode))
		}
	}
	c2Ctx, c2Cancel := context.WithTimeout(context.Background(), 6*time.Second)
	out2, err2 := exec.CommandContext(c2Ctx, "curl", "-sS", "--max-time", "4", "--socks5-hostname", proxy, "https://api.ipify.org").Output()
	c2Cancel()
	if err2 == nil {
		ip := strings.TrimSpace(string(out2))
		if net.ParseIP(ip) != nil {
			return ip, ""
		}
	}
	return "", ""
}

func measureSingleOutboundDelay(bin, uri, probeURL, mode string) (int, string, string) {
	outObj, err := parseLinkToXrayOutbound(uri, "tout-0")
	if err != nil {
		return -1, "", ""
	}
	p, err := freeLocalPort()
	if err != nil {
		return -1, "", ""
	}
	tmpCfg := map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"inbounds": []any{
			map[string]any{
				"tag":      "tin-0",
				"listen":   "127.0.0.1",
				"port":     p,
				"protocol": "socks",
				"settings": map[string]any{"auth": "noauth", "udp": false},
			},
		},
		"outbounds": []any{outObj},
		"routing": map[string]any{
			"rules": []any{
				map[string]any{
					"type":        "field",
					"inboundTag":  []string{"tin-0"},
					"outboundTag": "tout-0",
				},
			},
		},
	}
	tmpFile, err := os.CreateTemp("", "mc-xray-one-*.json")
	if err != nil {
		return -1, "", ""
	}
	tmpPath := tmpCfgPath(tmpFile)
	b, _ := json.Marshal(tmpCfg)
	_, _ = tmpFile.Write(b)
	_ = tmpFile.Close()
	defer os.Remove(tmpPath)

	cmd := exec.Command(bin, "run", "-c", tmpPath)
	if err := cmd.Start(); err != nil {
		return -1, "", ""
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	ready := false
	for i := 0; i < 8; i++ {
		time.Sleep(150 * time.Millisecond)
		if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p), 180*time.Millisecond); err == nil {
			_ = c.Close()
			ready = true
			break
		}
	}
	if !ready {
		return -1, "", ""
	}

	proxy := fmt.Sprintf("127.0.0.1:%d", p)
	targetURL := probeURL
	if mode == "http" {
		targetURL = "http://cp.cloudflare.com/generate_204"
	}
	dCtx, dCancel := context.WithTimeout(context.Background(), 7*time.Second)
	out, err := exec.CommandContext(dCtx, "curl", "-sS", "--max-time", "5", "--socks5-hostname", proxy, "-o", "/dev/null", "-w", "%{http_code} %{time_total}", targetURL).Output()
	dCancel()
	if err != nil {
		return -1, "", ""
	}
	parts := strings.Fields(strings.TrimSpace(string(out)))
	if len(parts) != 2 {
		return -1, "", ""
	}
	code, _ := strconv.Atoi(parts[0])
	sec, _ := strconv.ParseFloat(parts[1], 64)
	if code >= 200 && code < 400 && sec > 0 {
		ms := int(sec * 1000)
		if ms < 1 {
			ms = 1
		}
		egressIP, cc := "", ""
		if mode == "real_delay" || mode == "" {
			egressIP, cc = probeEgressViaSocks5(proxy)
		}
		return ms, egressIP, cc
	}
	return -1, "", ""
}

func (h *Handler) handleOutboundRealDelay(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeID string `json:"node_id"` // optional: test single node
		SubID  string `json:"sub_id"`  // optional: test all nodes in a subscription (or "manual")
		Mode   string `json:"mode"`    // "tcp" | "http" | "real_delay" (default)
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != "tcp" && mode != "http" {
		mode = "real_delay"
	}

	bin := xrayBinPath()
	if mode != "tcp" && bin == "" {
		fail(w, http.StatusBadRequest, "Xray Core is not installed. Click Install Xray Core first (or switch test mode to TCP).")
		return
	}

	cfg := h.loadOutboundCfg()
	if len(cfg.Nodes) == 0 {
		fail(w, http.StatusBadRequest, "no outbound nodes to test")
		return
	}

	var targetIdxs []int
	for i, n := range cfg.Nodes {
		if req.NodeID != "" && n.ID != req.NodeID {
			continue
		}
		if req.SubID != "" {
			if req.SubID == "manual" {
				if n.Source != "" && n.Source != "manual" {
					continue
				}
			} else if n.Source != req.SubID {
				continue
			}
		}
		targetIdxs = append(targetIdxs, i)
	}

	if len(targetIdxs) == 0 {
		_ = h.saveOutboundCfg(cfg)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": cfg, "ok_count": 0, "failed_count": 0})
		return
	}

	probeURL := strings.TrimSpace(cfg.ProbeURL)
	if probeURL == "" {
		probeURL = "https://www.gstatic.com/generate_204"
	}

	type delayPatch struct {
		delayMs  int
		egressIP string
		cc       string
	}
	patches := make(map[string]delayPatch, len(targetIdxs))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	okCount, failCount := 0, 0
	bestMs := 0

	for _, idx := range targetIdxs {
		wg.Add(1)
		go func(n outboundNode) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			uri := strings.TrimSpace(n.URI)
			delayMs := -1
			egressIP, cc := "", ""
			if mode == "tcp" {
				delayMs = measureTCPAddressDelay(n.Address)
			} else if uri != "" {
				delayMs, egressIP, cc = measureSingleOutboundDelay(bin, uri, probeURL, mode)
			}

			mu.Lock()
			patches[n.ID] = delayPatch{delayMs: delayMs, egressIP: egressIP, cc: cc}
			if delayMs > 0 {
				okCount++
				if bestMs == 0 || delayMs < bestMs {
					bestMs = delayMs
				}
			} else {
				failCount++
			}
			mu.Unlock()
		}(cfg.Nodes[idx])
	}
	wg.Wait()

	// Merge delay results onto the LATEST DB config so concurrent user edits are never overwritten!
	outboundOpMu.Lock()
	latest := h.loadOutboundCfg()
	for i := range latest.Nodes {
		if p, ok := patches[latest.Nodes[i].ID]; ok {
			latest.Nodes[i].LastDelayMs = p.delayMs
			if p.egressIP != "" {
				latest.Nodes[i].EgressIP = p.egressIP
			}
			if p.cc != "" {
				latest.Nodes[i].CountryCode = p.cc
			}
		}
	}
	_ = h.saveOutboundCfg(latest)
	outboundOpMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"mode":         mode,
		"config":       latest,
		"ok_count":     okCount,
		"failed_count": failCount,
		"best_ms":      bestMs,
	})
}

func tmpCfgPath(f *os.File) string {
	return f.Name()
}

func isPrivateOrLocalHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(strings.Trim(host, "[]")))
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") || strings.HasSuffix(h, ".lan") {
		return true
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}
