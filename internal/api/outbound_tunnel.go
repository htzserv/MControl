package api

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/htzserv/MControl/internal/db"
	"github.com/htzserv/MControl/internal/sshclient"
	"golang.org/x/crypto/ssh"
)

// ─────────────────────────────────────────────────────────────────────────────
//  Independent Native Go Tunnel-Proxy Core (SOCKS5 on 127.0.0.1:10809 — Zero Xray)
//  Completely decoupled from Xray Core (127.0.0.1:10808): separate config, port,
//  lifecycle, logs, tests, real end-to-end proxy ping, and Auto-Failover pool.
// ─────────────────────────────────────────────────────────────────────────────

const tunnelProxySocksPort = 10809

type tunnelProxyConfig struct {
	Enabled        bool           `json:"enabled"`
	Mode           string         `json:"mode"`             // "auto" (Auto-Failover by lowest ping) | "single" (pinned tunnel)
	ActiveTunnelID int64          `json:"active_tunnel_id"` // used when mode == "single"
	TunnelIDs      []int64        `json:"tunnel_ids"`       // empty = all active tunnels with proxy_port
	UseGitHub      bool           `json:"use_github"`
	UseTelegram    bool           `json:"use_telegram"`
	UseForeign     bool           `json:"use_foreign"`
	UseDatacenter  bool           `json:"use_datacenter"`
	UseCloudflare  bool           `json:"use_cloudflare"`
	UseGeoIP       bool           `json:"use_geoip"`
	PingCache      map[string]int `json:"ping_cache,omitempty"` // tunnelID -> ms (-1 = timeout)
}

func (h *Handler) loadTunnelProxyCfg() tunnelProxyConfig {
	cfg := tunnelProxyConfig{
		Enabled:       false,
		Mode:          "auto",
		TunnelIDs:     []int64{},
		UseGitHub:     true,
		UseTelegram:   true,
		UseForeign:    false,
		UseDatacenter: false,
		UseCloudflare: false,
		UseGeoIP:      false,
		PingCache:     map[string]int{},
	}
	raw := strings.TrimSpace(h.store.GetSetting("tunnel_proxy_outbound_json"))
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	if cfg.Mode != "single" && cfg.Mode != "auto" {
		cfg.Mode = "auto"
	}
	if cfg.TunnelIDs == nil {
		cfg.TunnelIDs = []int64{}
	}
	if cfg.PingCache == nil {
		cfg.PingCache = map[string]int{}
	}
	return cfg
}

func (h *Handler) saveTunnelProxyCfg(cfg tunnelProxyConfig) error {
	if cfg.Mode != "single" && cfg.Mode != "auto" {
		cfg.Mode = "auto"
	}
	if cfg.TunnelIDs == nil {
		cfg.TunnelIDs = []int64{}
	}
	if cfg.PingCache == nil {
		cfg.PingCache = map[string]int{}
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return h.store.SetSetting("tunnel_proxy_outbound_json", string(b))
}

func isTunnelProxyActive() bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", tunnelProxySocksPort), 350*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

type nativeTunnelProxy struct {
	mu            sync.Mutex
	ln            net.Listener
	stopCh        chan struct{}
	running       bool
	mode          string
	activePinID   int64
	tunnelIDs     []int64
	conns         map[int64]*ssh.Client
	activeTunID   int64
	activeTunName string
	activeVia     string
	logs          []string
}

func newNativeTunnelProxy() *nativeTunnelProxy {
	return &nativeTunnelProxy{
		conns: map[int64]*ssh.Client{},
		mode:  "auto",
	}
}

func (p *nativeTunnelProxy) appendLog(msg string) {
	ts := time.Now().Format("15:04:05")
	line := fmt.Sprintf("[%s] %s", ts, msg)
	p.mu.Lock()
	p.logs = append(p.logs, line)
	if len(p.logs) > 80 {
		p.logs = p.logs[len(p.logs)-80:]
	}
	p.mu.Unlock()
}

func (h *Handler) nativeTunnelProxy() *nativeTunnelProxy {
	h.tunProxyMu.Lock()
	defer h.tunProxyMu.Unlock()
	if h.tunProxy == nil {
		h.tunProxy = newNativeTunnelProxy()
	}
	return h.tunProxy
}

func (h *Handler) isNativeTunnelProxyRunning() bool {
	p := h.nativeTunnelProxy()
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.running && p.ln != nil
}

func (h *Handler) nativeTunnelProxyLogs() string {
	p := h.nativeTunnelProxy()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.logs) == 0 {
		return "No Native Tunnel Proxy logs recorded yet."
	}
	return strings.Join(p.logs, "\n")
}

func (h *Handler) stopNativeTunnelProxy() {
	p := h.nativeTunnelProxy()
	p.mu.Lock()
	if p.stopCh != nil {
		select {
		case <-p.stopCh:
		default:
			close(p.stopCh)
		}
		p.stopCh = nil
	}
	if p.ln != nil {
		_ = p.ln.Close()
		p.ln = nil
	}
	for id, cl := range p.conns {
		if cl != nil {
			_ = cl.Close()
		}
		delete(p.conns, id)
	}
	p.running = false
	p.activeTunID = 0
	p.activeTunName = ""
	p.activeVia = ""
	p.mu.Unlock()
}

type tunnelProxyEndpoint struct {
	TunnelID    int64  `json:"tunnel_id"`
	TunnelName  string `json:"tunnel_name"`
	Engine      string `json:"engine"`
	Transport   string `json:"transport"`
	Status      string `json:"status"`
	IranHost    string `json:"iran_host"`
	IranName    string `json:"iran_name"`
	ForeignHost string `json:"foreign_host"`
	ForeignName string `json:"foreign_name"`
	CountryCode string `json:"country_code"`
	Country     string `json:"country"`
	EgressIP    string `json:"egress_ip,omitempty"`
	TrafficRx   string `json:"traffic_rx,omitempty"`
	TrafficTx   string `json:"traffic_tx,omitempty"`
	ProxyPort   int    `json:"proxy_port"`
	LastPingMs  int    `json:"last_ping_ms"`
	iranSrv     *db.Server
	forSrv      *db.Server
}

func tunnelProxyPortFromExtra(extraJSON string) int {
	if strings.TrimSpace(extraJSON) == "" {
		return 0
	}
	var ex backhaulExtraOpts
	if json.Unmarshal([]byte(extraJSON), &ex) == nil && ex.ProxyPort > 0 && ex.ProxyPort <= 65535 {
		return ex.ProxyPort
	}
	return 0
}

func (h *Handler) collectTunnelProxyEndpoints(selectedIDs []int64, onlyReady bool) []tunnelProxyEndpoint {
	tuns, err := h.store.ListTunnels()
	if err != nil {
		return nil
	}
	cfg := h.loadTunnelProxyCfg()
	selMap := map[int64]bool{}
	for _, id := range selectedIDs {
		if id > 0 {
			selMap[id] = true
		}
	}
	var out []tunnelProxyEndpoint
	for _, t := range tuns {
		if t.Status != "active" && t.Status != "running" {
			continue
		}
		if len(selMap) > 0 && !selMap[t.ID] {
			continue
		}
		pp := tunnelProxyPortFromExtra(t.ExtraJSON)
		if onlyReady && pp <= 0 {
			continue
		}
		irSrv, err1 := h.store.GetServerWithSecret(t.IranServerID)
		frSrv, err2 := h.store.GetServerWithSecret(t.ForeignServerID)
		if err1 != nil || err2 != nil || irSrv == nil || frSrv == nil {
			continue
		}
		irHost := strings.TrimSpace(irSrv.Host)
		if !isValidIPv4Addr(irHost) && isPublicIPv4Addr(irSrv.IPv4) {
			irHost = strings.TrimSpace(irSrv.IPv4)
		}
		pingVal := 0
		if v, ok := cfg.PingCache[strconv.FormatInt(t.ID, 10)]; ok {
			pingVal = v
		}
		frHost := strings.TrimSpace(frSrv.Host)
		if !isValidIPv4Addr(frHost) && isPublicIPv4Addr(frSrv.IPv4) {
			frHost = strings.TrimSpace(frSrv.IPv4)
		}
		rxStr, txStr := "0 B", "0 B"
		h.tunLiveCacheMu.RLock()
		if lv, ok := h.tunLiveCache[t.ID]; ok {
			if lv.RxTotal != "" {
				rxStr = lv.RxTotal
			}
			if lv.TxTotal != "" {
				txStr = lv.TxTotal
			}
		}
		h.tunLiveCacheMu.RUnlock()
		out = append(out, tunnelProxyEndpoint{
			TunnelID:    t.ID,
			TunnelName:  t.Name,
			Engine:      t.Engine,
			Transport:   t.Transport,
			Status:      t.Status,
			IranHost:    irHost,
			IranName:    irSrv.Name,
			ForeignHost: frHost,
			ForeignName: frSrv.Name,
			CountryCode: strings.ToUpper(strings.TrimSpace(frSrv.CountryCode)),
			Country:     strings.TrimSpace(frSrv.Country),
			EgressIP:    frHost,
			TrafficRx:   rxStr,
			TrafficTx:   txStr,
			ProxyPort:   pp,
			LastPingMs:  pingVal,
			iranSrv:     irSrv,
			forSrv:      frSrv,
		})
	}
	return out
}

func buildForeignSSHConfig(forSrv *db.Server) (*ssh.ClientConfig, error) {
	if forSrv == nil {
		return nil, fmt.Errorf("foreign server missing")
	}
	user := strings.TrimSpace(forSrv.Username)
	if user == "" {
		user = "root"
	}
	var auths []ssh.AuthMethod
	if forSrv.AuthType == "key" && strings.TrimSpace(forSrv.Password) != "" {
		signer, err := ssh.ParsePrivateKey([]byte(forSrv.Password))
		if err != nil {
			return nil, fmt.Errorf("invalid foreign SSH key: %w", err)
		}
		auths = append(auths, ssh.PublicKeys(signer))
	} else if strings.TrimSpace(forSrv.Password) != "" {
		pass := forSrv.Password
		auths = append(auths, ssh.Password(pass))
		auths = append(auths, ssh.KeyboardInteractive(func(u, instr string, qs []string, echos []bool) ([]string, error) {
			ans := make([]string, len(qs))
			for i := range qs {
				ans[i] = pass
			}
			return ans, nil
		}))
	}
	if len(auths) == 0 {
		return nil, fmt.Errorf("foreign server %q has no saved SSH password/key", forSrv.Name)
	}
	return &ssh.ClientConfig{
		User:            user,
		Auth:            auths,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         7 * time.Second,
	}, nil
}

func (h *Handler) getOrDialTunnelSSH(p *nativeTunnelProxy, ep tunnelProxyEndpoint) (*ssh.Client, error) {
	p.mu.Lock()
	existing := p.conns[ep.TunnelID]
	p.mu.Unlock()
	if existing != nil {
		return existing, nil
	}

	sshCfg, err := buildForeignSSHConfig(ep.forSrv)
	if err != nil {
		return nil, err
	}
	dialAddr := net.JoinHostPort(ep.IranHost, strconv.Itoa(ep.ProxyPort))
	rawConn, err := net.DialTimeout("tcp", dialAddr, 6*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial %s (%s): %w", dialAddr, ep.TunnelName, err)
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(20 * time.Second)
		_ = tc.SetNoDelay(true)
	}
	_ = rawConn.SetDeadline(time.Now().Add(8 * time.Second))
	c, chans, reqs, err := ssh.NewClientConn(rawConn, dialAddr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("ssh handshake via %s (%s): %w", dialAddr, ep.TunnelName, err)
	}
	_ = rawConn.SetDeadline(time.Time{})
	client := ssh.NewClient(c, chans, reqs)

	p.mu.Lock()
	if old := p.conns[ep.TunnelID]; old != nil {
		p.mu.Unlock()
		_ = client.Close()
		return old, nil
	}
	p.conns[ep.TunnelID] = client
	p.activeTunID = ep.TunnelID
	p.activeTunName = ep.TunnelName
	p.activeVia = fmt.Sprintf("%s -> %s (:%d)", ep.IranName, ep.ForeignName, ep.ProxyPort)
	p.mu.Unlock()
	p.appendLog(fmt.Sprintf("Connected via tunnel #%d %s (%s:%d -> %s)", ep.TunnelID, ep.TunnelName, ep.IranHost, ep.ProxyPort, ep.ForeignName))
	return client, nil
}

func (h *Handler) dropTunnelSSH(p *nativeTunnelProxy, tid int64, cl *ssh.Client) {
	p.mu.Lock()
	if cur, ok := p.conns[tid]; ok && (cl == nil || cur == cl) {
		delete(p.conns, tid)
		if cur != nil {
			go func(c *ssh.Client) { _ = c.Close() }(cur)
		}
	}
	p.mu.Unlock()
}

func (h *Handler) dialViaTunnelPool(p *nativeTunnelProxy, targetAddr string) (net.Conn, error) {
	p.mu.Lock()
	selIDs := append([]int64(nil), p.tunnelIDs...)
	mode := p.mode
	pinID := p.activePinID
	prefID := p.activeTunID
	p.mu.Unlock()

	var eps []tunnelProxyEndpoint
	if mode == "single" && pinID > 0 {
		eps = h.collectTunnelProxyEndpoints([]int64{pinID}, true)
	} else {
		eps = h.collectTunnelProxyEndpoints(selIDs, true)
		if len(eps) == 0 && len(selIDs) > 0 {
			eps = h.collectTunnelProxyEndpoints(nil, true)
		}
		// Sort by best cached ping (lowest positive ms first, unknown next, timeout last)
		sort.SliceStable(eps, func(i, j int) bool {
			rank := func(ms int) int {
				if ms > 0 {
					return ms
				}
				if ms == 0 {
					return 50000
				}
				return 99999
			}
			return rank(eps[i].LastPingMs) < rank(eps[j].LastPingMs)
		})
		if prefID > 0 {
			for i := range eps {
				if eps[i].TunnelID == prefID && i > 0 && eps[i].LastPingMs >= 0 {
					eps[0], eps[i] = eps[i], eps[0]
					break
				}
			}
		}
	}
	if len(eps) == 0 {
		return nil, fmt.Errorf("no active tunnel with proxy_port ready")
	}

	var lastErr error
	for _, ep := range eps {
		cl, err := h.getOrDialTunnelSSH(p, ep)
		if err != nil {
			lastErr = err
			p.appendLog("Failover skip " + ep.TunnelName + ": " + err.Error())
			continue
		}
		remote, derr := cl.Dial("tcp", targetAddr)
		if derr != nil {
			h.dropTunnelSSH(p, ep.TunnelID, cl)
			cl2, err2 := h.getOrDialTunnelSSH(p, ep)
			if err2 == nil {
				remote, derr = cl2.Dial("tcp", targetAddr)
				if derr == nil {
					return remote, nil
				}
				h.dropTunnelSSH(p, ep.TunnelID, cl2)
			}
			lastErr = derr
			p.appendLog(fmt.Sprintf("Failover %s dial %s failed: %v", ep.TunnelName, targetAddr, derr))
			continue
		}
		p.mu.Lock()
		p.activeTunID = ep.TunnelID
		p.activeTunName = ep.TunnelName
		p.activeVia = fmt.Sprintf("%s -> %s (:%d)", ep.IranName, ep.ForeignName, ep.ProxyPort)
		p.mu.Unlock()
		return remote, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("all tunnel proxies unavailable")
	}
	return nil, lastErr
}

func (h *Handler) serveSocks5Conn(p *nativeTunnelProxy, clientConn net.Conn) {
	defer clientConn.Close()
	_ = clientConn.SetDeadline(time.Now().Add(15 * time.Second))

	hdr := make([]byte, 2)
	if _, err := io.ReadFull(clientConn, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	if nMethods := int(hdr[1]); nMethods > 0 {
		methods := make([]byte, nMethods)
		if _, err := io.ReadFull(clientConn, methods); err != nil {
			return
		}
	}
	if _, err := clientConn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(clientConn, reqHdr); err != nil || reqHdr[0] != 0x05 {
		return
	}
	if reqHdr[1] != 0x01 {
		_, _ = clientConn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch reqHdr[3] {
	case 0x01:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(clientConn, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(clientConn, lb); err != nil {
			return
		}
		dom := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(clientConn, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(clientConn, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		_, _ = clientConn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(clientConn, pb); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(pb))
	target := net.JoinHostPort(host, strconv.Itoa(port))

	remote, err := h.dialViaTunnelPool(p, target)
	if err != nil {
		_, _ = clientConn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()

	if _, err := clientConn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = clientConn.SetDeadline(time.Time{})

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(remote, clientConn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(clientConn, remote); done <- struct{}{} }()
	<-done
}

// measureSingleTunnelProxyDelay performs a real end-to-end HTTP 204 latency probe
// through Iran:<ProxyPort> -> SSH to Foreign -> https://www.gstatic.com/generate_204.
func (h *Handler) measureSingleTunnelProxyDelay(ep tunnelProxyEndpoint, mode string) int {
	if ep.ProxyPort <= 0 || ep.forSrv == nil || ep.IranHost == "" {
		return -1
	}
	dialAddr := net.JoinHostPort(ep.IranHost, strconv.Itoa(ep.ProxyPort))
	if mode == "tcp" {
		return measureTCPAddressDelay(dialAddr)
	}
	sshCfg, err := buildForeignSSHConfig(ep.forSrv)
	if err != nil {
		return -1
	}
	rawConn, err := net.DialTimeout("tcp", dialAddr, 5*time.Second)
	if err != nil {
		return -1
	}
	_ = rawConn.SetDeadline(time.Now().Add(7 * time.Second))
	c, chans, reqs, err := ssh.NewClientConn(rawConn, dialAddr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return -1
	}
	_ = rawConn.SetDeadline(time.Time{})
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()

	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return client.Dial(network, addr)
		},
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   6 * time.Second,
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: 6 * time.Second,
	}
	hc := &http.Client{Transport: tr, Timeout: 8 * time.Second}
	urlPrimary := "https://www.gstatic.com/generate_204"
	if mode == "http" {
		urlPrimary = "http://cp.cloudflare.com/generate_204"
	}
	t0 := time.Now()
	resp, err := hc.Get(urlPrimary)
	if err != nil {
		t0 = time.Now()
		resp, err = hc.Get("https://cp.cloudflare.com/generate_204")
		if err != nil {
			return -1
		}
	}
	_ = resp.Body.Close()
	ms := int(time.Since(t0).Milliseconds())
	if ms <= 0 {
		ms = 1
	}
	return ms
}

func (h *Handler) startNativeTunnelProxy(cfg tunnelProxyConfig) (int, string, error) {
	h.stopNativeTunnelProxy()

	var eps []tunnelProxyEndpoint
	if cfg.Mode == "single" && cfg.ActiveTunnelID > 0 {
		eps = h.collectTunnelProxyEndpoints([]int64{cfg.ActiveTunnelID}, true)
	} else {
		eps = h.collectTunnelProxyEndpoints(cfg.TunnelIDs, true)
	}
	if len(eps) == 0 {
		return 0, "", fmt.Errorf("no active tunnel has a Proxy Port yet — click 'Enable Proxy on All Active Tunnels' first")
	}

	p := h.nativeTunnelProxy()
	var connectedEP *tunnelProxyEndpoint
	var firstErr error
	for i := range eps {
		if _, err := h.getOrDialTunnelSSH(p, eps[i]); err == nil {
			connectedEP = &eps[i]
			break
		} else if firstErr == nil {
			firstErr = err
		}
	}
	if connectedEP == nil {
		return 0, "", fmt.Errorf("could not connect through any selected tunnel proxy: %v", firstErr)
	}

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", tunnelProxySocksPort))
	if err != nil {
		h.stopNativeTunnelProxy()
		return 0, "", fmt.Errorf("bind 127.0.0.1:%d failed: %w", tunnelProxySocksPort, err)
	}
	stopCh := make(chan struct{})
	p.mu.Lock()
	p.ln = ln
	p.stopCh = stopCh
	p.running = true
	p.mode = cfg.Mode
	p.activePinID = cfg.ActiveTunnelID
	p.tunnelIDs = append([]int64(nil), cfg.TunnelIDs...)
	p.mu.Unlock()

	p.appendLog(fmt.Sprintf("Native Tunnel Proxy started on 127.0.0.1:%d (%s · %d tunnel(s))", tunnelProxySocksPort, cfg.Mode, len(eps)))
	log.Printf("[tunnel-proxy] Native SOCKS5 listening on 127.0.0.1:%d via %s (%d tunnel(s))",
		tunnelProxySocksPort, connectedEP.TunnelName, len(eps))

	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				select {
				case <-stopCh:
					return
				default:
					if h.isStopped() {
						return
					}
					time.Sleep(50 * time.Millisecond)
					continue
				}
			}
			go h.serveSocks5Conn(p, conn)
		}
	}()

	go func() {
		tk := time.NewTicker(25 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-h.stopCh:
				h.stopNativeTunnelProxy()
				return
			case <-tk.C:
				p.mu.Lock()
				snap := make(map[int64]*ssh.Client, len(p.conns))
				for k, v := range p.conns {
					snap[k] = v
				}
				p.mu.Unlock()
				for tid, cl := range snap {
					if cl == nil {
						continue
					}
					doneKA := make(chan error, 1)
					go func(c *ssh.Client) {
						_, _, err := c.SendRequest("keepalive@mcontrol", true, nil)
						doneKA <- err
					}(cl)
					select {
					case err := <-doneKA:
						if err != nil {
							h.dropTunnelSSH(p, tid, cl)
						}
					case <-time.After(6 * time.Second):
						h.dropTunnelSSH(p, tid, cl)
					}
				}
			}
		}
	}()

	desc := fmt.Sprintf("%s (%d tunnel pool)", connectedEP.TunnelName, len(eps))
	return len(eps), desc, nil
}

func (h *Handler) StartTunnelProxyAutoRestore() {
	go func() {
		cfg := h.loadTunnelProxyCfg()
		if !cfg.Enabled {
			return
		}
		time.Sleep(3 * time.Second)
		for attempt := 1; attempt <= 3; attempt++ {
			n, desc, err := h.startNativeTunnelProxy(cfg)
			if err == nil {
				log.Printf("[tunnel-proxy] auto-restored on 127.0.0.1:%d (%d tunnel(s) • %s)", tunnelProxySocksPort, n, desc)
				return
			}
			log.Printf("[tunnel-proxy] auto-restore attempt %d failed: %v", attempt, err)
			time.Sleep(time.Duration(attempt*6) * time.Second)
		}
	}()
}

// ── Independent HTTP Handlers for Native Tunnel Proxy Core ───────────────────

func (h *Handler) handleTunnelProxyStatus(w http.ResponseWriter, r *http.Request) {
	cfg := h.loadTunnelProxyCfg()
	tp := h.nativeTunnelProxy()
	tp.mu.Lock()
	tpRun, tpActiveID, tpActiveName, tpActiveVia := tp.running, tp.activeTunID, tp.activeTunName, tp.activeVia
	tp.mu.Unlock()
	eps := h.collectTunnelProxyEndpoints(nil, false)
	readyCnt := 0
	for _, ep := range eps {
		if ep.ProxyPort > 0 {
			readyCnt++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"config":      cfg,
		"running":     tpRun && isTunnelProxyActive(),
		"socks_addr":  fmt.Sprintf("127.0.0.1:%d", tunnelProxySocksPort),
		"ready_count": readyCnt,
		"active": map[string]any{
			"tunnel_id": tpActiveID,
			"name":      tpActiveName,
			"via":       tpActiveVia,
		},
		"endpoints": eps,
	})
}

func (h *Handler) handleTunnelProxySave(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		tunnelProxyConfig
		SaveOnly bool `json:"save_only"`
	}
	if !readJSON(w, r, &payload) {
		return
	}
	prev := h.loadTunnelProxyCfg()
	req := payload.tunnelProxyConfig
	if req.PingCache == nil || len(req.PingCache) == 0 {
		req.PingCache = prev.PingCache
	}
	if err := h.saveTunnelProxyCfg(req); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	if payload.SaveOnly {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"config":  req,
			"running": isTunnelProxyActive(),
			"message": "Tunnel Proxy settings saved.",
		})
		return
	}
	if !req.Enabled {
		h.stopNativeTunnelProxy()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"running": false,
			"message": "Native Tunnel Proxy stopped & saved.",
		})
		return
	}
	n, desc, err := h.startNativeTunnelProxy(req)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"running":      true,
		"active_count": n,
		"socks_addr":   fmt.Sprintf("127.0.0.1:%d", tunnelProxySocksPort),
		"message":      fmt.Sprintf("Native Tunnel Proxy active on 127.0.0.1:%d • %s", tunnelProxySocksPort, desc),
	})
}

func (h *Handler) handleTunnelProxyStop(w http.ResponseWriter, r *http.Request) {
	cfg := h.loadTunnelProxyCfg()
	cfg.Enabled = false
	_ = h.saveTunnelProxyCfg(cfg)
	h.stopNativeTunnelProxy()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "running": false})
}

func (h *Handler) handleTunnelProxyLogs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "logs": h.nativeTunnelProxyLogs()})
}

func (h *Handler) handleTunnelProxyTest(w http.ResponseWriter, r *http.Request) {
	if !isTunnelProxyActive() {
		fail(w, http.StatusBadRequest, fmt.Sprintf("Native Tunnel Proxy is not running on 127.0.0.1:%d. Start it first.", tunnelProxySocksPort))
		return
	}
	cmd := exec.Command("bash", "-c", fmt.Sprintf(`
t_ip=$(curl -sS --max-time 10 --socks5-hostname 127.0.0.1:%d https://api.ipify.org 2>&1 || echo "FAILED")
t_gh=$(curl -sS -o /dev/null -w "HTTP %%{http_code} (%%{time_total}s)" --max-time 10 --socks5-hostname 127.0.0.1:%d https://api.github.com 2>&1 || echo "FAILED")
t_tg=$(curl -sS -o /dev/null -w "HTTP %%{http_code} (%%{time_total}s)" --max-time 10 --socks5-hostname 127.0.0.1:%d https://api.telegram.org 2>&1 || echo "FAILED")
echo "Exit IP (via Tunnel Proxy :%d) : $t_ip"
echo "GitHub API                     : $t_gh"
echo "Telegram API                   : $t_tg"
`, tunnelProxySocksPort, tunnelProxySocksPort, tunnelProxySocksPort, tunnelProxySocksPort))
	out, err := cmd.CombinedOutput()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     err == nil,
		"output": strings.TrimSpace(string(out)),
	})
}

func (h *Handler) handleTunnelProxyPing(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TunnelID int64  `json:"tunnel_id"` // 0 = ping ALL active ready tunnel proxies
		Mode     string `json:"mode"`      // "tcp" | "http" | "real_delay"
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != "tcp" && mode != "http" {
		mode = "real_delay"
	}

	var sel []int64
	if req.TunnelID > 0 {
		sel = []int64{req.TunnelID}
	}
	eps := h.collectTunnelProxyEndpoints(sel, true)
	if len(eps) == 0 {
		fail(w, http.StatusBadRequest, "no active tunnel with Proxy Port found to ping")
		return
	}

	results := map[string]int{}
	var rmu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 5)

	for _, ep := range eps {
		item := ep
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			ms := h.measureSingleTunnelProxyDelay(item, mode)
			rmu.Lock()
			results[strconv.FormatInt(item.TunnelID, 10)] = ms
			rmu.Unlock()
		}()
	}
	wg.Wait()

	cfg := h.loadTunnelProxyCfg()
	if cfg.PingCache == nil {
		cfg.PingCache = map[string]int{}
	}
	for k, v := range results {
		cfg.PingCache[k] = v
	}
	_ = h.saveTunnelProxyCfg(cfg)

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"results": results,
		"count":   len(results),
	})
}

func (h *Handler) handleEnableTunnelProxy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TunnelID  int64 `json:"tunnel_id"`
		ProxyPort int   `json:"proxy_port"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	tuns, err := h.store.ListTunnels()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	var targets []db.Tunnel
	for _, t := range tuns {
		if t.Status != "active" && t.Status != "running" {
			continue
		}
		if req.TunnelID > 0 && t.ID != req.TunnelID {
			continue
		}
		if req.TunnelID == 0 && tunnelProxyPortFromExtra(t.ExtraJSON) > 0 {
			continue
		}
		targets = append(targets, t)
	}
	if len(targets) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"updated": 0,
			"message": "All active tunnels already have a Proxy Port configured.",
		})
		return
	}

	type enableItem struct {
		TunnelID  int64  `json:"tunnel_id"`
		Name      string `json:"name"`
		ProxyPort int    `json:"proxy_port"`
		Notice    string `json:"notice,omitempty"`
		OK        bool   `json:"ok"`
		Error     string `json:"error,omitempty"`
	}
	results := make([]enableItem, 0, len(targets))
	updated := 0

	for _, tu := range targets {
		iranSrv, err1 := h.store.GetServerWithSecret(tu.IranServerID)
		forSrv, err2 := h.store.GetServerWithSecret(tu.ForeignServerID)
		if err1 != nil || err2 != nil || iranSrv == nil || forSrv == nil {
			results = append(results, enableItem{TunnelID: tu.ID, Name: tu.Name, OK: false, Error: "server not found"})
			continue
		}
		_, portList, _ := normalizePorts(tu.Ports)
		if len(portList) == 0 {
			portList = []int{443}
		}
		desired := req.ProxyPort
		if desired <= 0 {
			desired = tunnelProxyPortFromExtra(tu.ExtraJSON)
		}
		finalPP, _, notice := h.pickTunnelProxyPort(iranSrv, forSrv, desired, tu.ID, tu.TunnelPort, portList)

		var ex backhaulExtraOpts
		if strings.TrimSpace(tu.ExtraJSON) != "" {
			_ = json.Unmarshal([]byte(tu.ExtraJSON), &ex)
		}
		ex.ProxyPort = finalPP
		exB, _ := json.Marshal(ex)
		tu.ExtraJSON = string(exB)

		if err := h.store.UpdateTunnelFull(&tu); err != nil {
			results = append(results, enableItem{TunnelID: tu.ID, Name: tu.Name, OK: false, Error: err.Error()})
			continue
		}
		iranCmd, forCmd := buildTunnelDeployScripts(&tu, iranSrv, forSrv, portList, h.panelInstanceID())
		var rI, rF sshclient.Result
		if tu.Engine == "gost" || tu.Engine == "paqet" {
			rF = h.runOnServer(forSrv, forCmd, 35*time.Second)
			if rF.Err == nil {
				rI = h.runOnServer(iranSrv, iranCmd, 35*time.Second)
			}
		} else {
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); rI = h.runOnServer(iranSrv, iranCmd, 35*time.Second) }()
			go func() { defer wg.Done(); rF = h.runOnServer(forSrv, forCmd, 35*time.Second) }()
			wg.Wait()
		}
		if rI.Err != nil || rF.Err != nil {
			errTxt := ""
			if rI.Err != nil {
				errTxt = formatTunnelSideErr("Iran", rI)
			}
			if rF.Err != nil {
				if errTxt != "" {
					errTxt += " | "
				}
				errTxt += formatTunnelSideErr("Foreign", rF)
			}
			results = append(results, enableItem{TunnelID: tu.ID, Name: tu.Name, ProxyPort: finalPP, OK: false, Error: errTxt})
			continue
		}
		updated++
		results = append(results, enableItem{TunnelID: tu.ID, Name: tu.Name, ProxyPort: finalPP, Notice: notice, OK: true})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      updated > 0,
		"updated": updated,
		"total":   len(targets),
		"results": results,
		"message": fmt.Sprintf("Enabled Proxy Port on %d/%d active tunnel(s)", updated, len(targets)),
	})
}
