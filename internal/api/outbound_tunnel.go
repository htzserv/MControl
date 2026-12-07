package api

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/htzserv/MControl/internal/db"
	"github.com/htzserv/MControl/internal/sshclient"
	"golang.org/x/crypto/ssh"
)

// ─────────────────────────────────────────────────────────────────────────────
//  Native Go Tunnel-Proxy Outbound (SOCKS5 on 127.0.0.1:10808 — Zero Xray)
//  Dials through each active tunnel's dedicated ProxyPort (Iran:<ProxyPort> ->
//  Foreign SSH) with authenticated SSH encryption and instant Multi-Tunnel Failover.
// ─────────────────────────────────────────────────────────────────────────────

type nativeTunnelProxy struct {
	mu            sync.Mutex
	ln            net.Listener
	stopCh        chan struct{}
	running       bool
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
		return "No Native Tunnel Proxy logs yet."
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
	ForeignName string `json:"foreign_name"`
	ProxyPort   int    `json:"proxy_port"`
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
		out = append(out, tunnelProxyEndpoint{
			TunnelID:    t.ID,
			TunnelName:  t.Name,
			Engine:      t.Engine,
			Transport:   t.Transport,
			Status:      t.Status,
			IranHost:    irHost,
			IranName:    irSrv.Name,
			ForeignName: frSrv.Name,
			ProxyPort:   pp,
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
	prefID := p.activeTunID
	p.mu.Unlock()

	eps := h.collectTunnelProxyEndpoints(selIDs, true)
	if len(eps) == 0 && len(selIDs) > 0 {
		eps = h.collectTunnelProxyEndpoints(nil, true)
	}
	if len(eps) == 0 {
		return nil, fmt.Errorf("no active tunnel with proxy_port ready")
	}
	if prefID > 0 {
		for i := range eps {
			if eps[i].TunnelID == prefID && i > 0 {
				eps[0], eps[i] = eps[i], eps[0]
				break
			}
		}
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

	// 1. Greeting: VER(1) NMETHODS(1) METHODS(N)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(clientConn, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	nMethods := int(hdr[1])
	if nMethods > 0 {
		methods := make([]byte, nMethods)
		if _, err := io.ReadFull(clientConn, methods); err != nil {
			return
		}
	}
	// Reply: VER=5, METHOD=0x00 (No Auth — strictly bound to 127.0.0.1)
	if _, err := clientConn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// 2. Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT(2)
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

func (h *Handler) startNativeTunnelProxy(tunnelIDs []int64) (int, string, error) {
	_ = exec.Command("systemctl", "disable", "--now", outboundUnit).Run()
	h.stopNativeTunnelProxy()

	eps := h.collectTunnelProxyEndpoints(tunnelIDs, true)
	if len(eps) == 0 {
		return 0, "", fmt.Errorf("no active tunnel has a Proxy Port yet — click 'Enable Proxy on All Active Tunnels' first or create a tunnel")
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

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", outboundSocksPort))
	if err != nil {
		h.stopNativeTunnelProxy()
		return 0, "", fmt.Errorf("bind 127.0.0.1:%d failed: %w", outboundSocksPort, err)
	}
	stopCh := make(chan struct{})
	p.mu.Lock()
	p.ln = ln
	p.stopCh = stopCh
	p.running = true
	p.tunnelIDs = append([]int64(nil), tunnelIDs...)
	p.mu.Unlock()

	p.appendLog(fmt.Sprintf("Native Tunnel Proxy started on 127.0.0.1:%d (%d tunnel(s) in failover pool)", outboundSocksPort, len(eps)))
	log.Printf("[outbound-tunnel] Native SOCKS5 proxy listening on 127.0.0.1:%d via %s (%d tunnel(s))",
		outboundSocksPort, connectedEP.TunnelName, len(eps))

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

	desc := fmt.Sprintf("Tunnel Proxy (%s · %d tunnel failover pool)", connectedEP.TunnelName, len(eps))
	return len(eps), desc, nil
}

// handleEnableTunnelProxy enables & deploys a dedicated auto-allocated (+1) ProxyPort on one or all active tunnels
// that do not yet have one, without disturbing user forwarded ports.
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
