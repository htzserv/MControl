package api

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/htzserv/MControl/internal/db"
	"github.com/htzserv/MControl/internal/sshclient"
	"github.com/htzserv/MControl/internal/sysinfo"
)

type AuditEntry struct {
	Time   int64  `json:"time"`
	User   string `json:"user"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Detail string `json:"detail"`
}

var auditMu sync.Mutex

func (h *Handler) getSettingDef(key, defVal string) string {
	if v := h.store.GetSetting(key); v != "" {
		return v
	}
	return defVal
}

func (h *Handler) logAudit(user, method, path, detail string) {
	auditMu.Lock()
	defer auditMu.Unlock()
	raw := h.getSettingDef("audit_log_json", "[]")
	var list []AuditEntry
	_ = json.Unmarshal([]byte(raw), &list)
	list = append([]AuditEntry{{
		Time:   time.Now().Unix(),
		User:   user,
		Method: method,
		Path:   path,
		Detail: detail,
	}}, list...)
	if len(list) > 120 {
		list = list[:120]
	}
	if b, err := json.Marshal(list); err == nil {
		_ = h.store.SetSetting("audit_log_json", string(b))
	}
}

func (h *Handler) handleAuditList(w http.ResponseWriter, r *http.Request) {
	raw := h.getSettingDef("audit_log_json", "[]")
	var list []AuditEntry
	_ = json.Unmarshal([]byte(raw), &list)
	if list == nil {
		list = []AuditEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "logs": list})
}

type viewerConfig struct {
	Enabled      bool   `json:"enabled"`
	Role         string `json:"role,omitempty"` // "viewer" (read-only) | "operator" (can restart/ping/rotate, no delete/exec/settings)
	Username     string `json:"username"`
	Password     string `json:"password,omitempty"`
	TokenVersion int    `json:"token_version,omitempty"`
}

func (h *Handler) bumpViewerTokenVersion() {
	cur := h.loadViewerCfg()
	if !cur.Enabled || cur.Username == "" {
		return
	}
	cur.TokenVersion++
	b, _ := json.Marshal(cur)
	if enc, err := h.store.Encrypt(string(b)); err == nil {
		_ = h.store.SetSetting("viewer_auth_enc", enc)
	}
}

func (h *Handler) loadViewerCfg() viewerConfig {
	enc := h.getSettingDef("viewer_auth_enc", "")
	if enc == "" {
		return viewerConfig{}
	}
	plain, err := h.store.Decrypt(enc)
	if err != nil {
		return viewerConfig{}
	}
	var c viewerConfig
	_ = json.Unmarshal([]byte(plain), &c)
	return c
}

func (h *Handler) verifyViewerLogin(user, pass string) bool {
	c := h.loadViewerCfg()
	if !c.Enabled || c.Username == "" || c.Password == "" {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(user), strings.TrimSpace(c.Username)) &&
		subtle.ConstantTimeCompare([]byte(pass), []byte(c.Password)) == 1
}

func (h *Handler) handleViewerGet(w http.ResponseWriter, r *http.Request) {
	c := h.loadViewerCfg()
	role := c.Role
	if role != "operator" {
		role = "viewer"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"enabled":  c.Enabled,
		"role":     role,
		"username": c.Username,
		"has_pass": c.Password != "",
	})
}

func (h *Handler) handleViewerSave(w http.ResponseWriter, r *http.Request) {
	var req viewerConfig
	if !readJSON(w, r, &req) {
		return
	}
	cur := h.loadViewerCfg()
	cur.Enabled = req.Enabled
	if req.Role == "operator" || req.Role == "viewer" {
		cur.Role = req.Role
	} else if cur.Role == "" {
		cur.Role = "viewer"
	}
	if strings.TrimSpace(req.Username) != "" {
		cur.Username = strings.TrimSpace(req.Username)
	}
	if req.Password != "" {
		cur.Password = req.Password
	}
	if cur.Enabled && (cur.Username == "" || cur.Password == "") {
		fail(w, http.StatusBadRequest, "viewer username and password are required when enabled")
		return
	}
	b, _ := json.Marshal(cur)
	enc, err := h.store.Encrypt(string(b))
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = h.store.SetSetting("viewer_auth_enc", enc)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Viewer account updated."})
}

func parseOpsPorts(csv string) []int {
	seen := map[int]bool{}
	var out []int
	parts := strings.FieldsFunc(csv, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if n, err := strconv.Atoi(part); err == nil && n >= 1 && n <= 65535 && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

func (h *Handler) handleUpdateTunnel(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	tun, err := h.store.GetTunnel(id)
	if err != nil {
		fail(w, http.StatusNotFound, "tunnel not found")
		return
	}
	var req struct {
		Name              string            `json:"name"`
		Transport         string            `json:"transport"`
		IPMode            string            `json:"ip_mode"`
		TunnelPort        int               `json:"tunnel_port"`
		Token             string            `json:"token"`
		Ports             string            `json:"ports"`
		LBMode            string            `json:"lb_mode"`
		VIPTargets        string            `json:"vip_targets"`
		VIPPortMap        map[string]string `json:"vip_port_map"`
		CommitConfirmed   bool              `json:"commit_confirmed"`
		IranServerID      int64             `json:"iran_server_id"`
		ForeignServerID   int64             `json:"foreign_server_id"`
		IranIPOverride    string            `json:"iran_ip_override"`
		ForeignIPOverride string            `json:"foreign_ip_override"`
		OverrideIPsSet    bool              `json:"override_ips_set"`
		Preset            *string           `json:"preset"`
		SNI               *string           `json:"sni"`
		UTLSFingerprint   *string           `json:"utls_fingerprint"`
		TLSFragment       *bool             `json:"tls_fragment"`
		AggressivePool    *bool             `json:"aggressive_pool"`
		MTU               *int              `json:"mtu"`
		PortHopRange      *string           `json:"port_hop_range"`
		XHTTPPath         *string           `json:"xhttp_path"`
		WSPath            *string           `json:"ws_path"`
		WSPlainHTTP       *bool             `json:"ws_plain_http"`
		GRPCServiceName   *string           `json:"grpc_service_name"`
		DNSDomain         *string           `json:"dns_domain"`
		FallbackAddr      *string           `json:"fallback_addr"`
		KernelEncrypt     *bool             `json:"kernel_encrypt"`
		ProxyProtocol     *bool             `json:"proxy_protocol"`
		RateLimitMbps     *int              `json:"rate_limit_mbps"`
		PaqetMode         *string           `json:"paqet_mode"`
		PaqetBlock        *string           `json:"paqet_block"`
		PaqetConn         *int              `json:"paqet_conn"`
		PaqetTCPBuf       *int              `json:"paqet_tcpbuf"`
		PaqetUDPBuf       *int              `json:"paqet_udpbuf"`
		PaqetLocalFlag    *string           `json:"paqet_local_flag"`
		PaqetRemoteFlag   *string           `json:"paqet_remote_flag"`
		PaqetFwdProto     *string           `json:"paqet_fwd_proto"`
		PaqetMTU          *int              `json:"paqet_mtu"`
		PaqetRcvwnd       *int              `json:"paqet_rcvwnd"`
		PaqetSndwnd       *int              `json:"paqet_sndwnd"`
		PaqetDshard       *int              `json:"paqet_dshard"`
		PaqetPshard       *int              `json:"paqet_pshard"`
		PaqetSockbuf      *int              `json:"paqet_sockbuf"`
		PaqetSmuxbuf      *int              `json:"paqet_smuxbuf"`
		PaqetStreambuf    *int              `json:"paqet_streambuf"`
		PaqetSmuxkalive   *int              `json:"paqet_smuxkalive"`
		PaqetSmuxktimeout *int              `json:"paqet_smuxktimeout"`
		PaqetNoDelay      *int              `json:"paqet_nodelay"`
		PaqetInterval     *int              `json:"paqet_interval"`
		PaqetResend       *int              `json:"paqet_resend"`
		PaqetNoCongestion *int              `json:"paqet_nocongestion"`
		PaqetWDelay       *bool             `json:"paqet_wdelay"`
		PaqetAckNoDelay   *bool             `json:"paqet_acknodelay"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	prevTun := *tun
	if strings.TrimSpace(req.Name) != "" {
		if !safeLegacyName.MatchString(strings.TrimSpace(req.Name)) {
			fail(w, http.StatusBadRequest, "invalid tunnel name")
			return
		}
		tun.Name = strings.TrimSpace(req.Name)
	}
	if strings.TrimSpace(req.Token) != "" {
		if !safeLegacyName.MatchString(strings.TrimSpace(req.Token)) {
			fail(w, http.StatusBadRequest, "invalid tunnel token")
			return
		}
		tun.Token = strings.TrimSpace(req.Token)
	}
	if req.TunnelPort > 0 && req.TunnelPort <= 65535 {
		tun.TunnelPort = req.TunnelPort
	}
	if strings.TrimSpace(req.Transport) != "" {
		trClean := strings.TrimSpace(req.Transport)
		if strings.HasSuffix(strings.ToLower(trClean), "@dual") {
			trClean = trClean[:len(trClean)-5]
		}
		tun.Transport = trClean
	}
	if ipm := strings.ToLower(strings.TrimSpace(req.IPMode)); ipm != "" {
		if ipm == "dual" {
			ipm = "v4"
		}
		baseTr, _ := splitTransportIPMode(tun.Transport)
		if baseTr == "" {
			if tun.Engine == "backhaul" {
				baseTr = "tcp"
			} else if tun.Engine == "gost" {
				baseTr = "tls"
			} else if tun.Engine == "mpulse" {
				baseTr = "pulse-reality"
			} else if tun.Engine == "backpack" {
				baseTr = "stealth"
			} else if tun.Engine == "eztunnel" {
				baseTr = "reality"
			} else if tun.Engine == "wattun" {
				baseTr = "tcp"
			} else {
				baseTr = "raw"
			}
		}
		if ipm == "v4" {
			tun.Transport = baseTr
		} else {
			tun.Transport = baseTr + "@" + ipm
		}
	}
	if strings.TrimSpace(req.Ports) != "" {
		normP, _, nerr := normalizePorts(req.Ports)
		if nerr != nil {
			fail(w, http.StatusBadRequest, nerr.Error())
			return
		}
		tun.Ports = normP
	}
	if req.LBMode != "" {
		tun.LBMode = req.LBMode
	}
	if req.VIPTargets != "" || req.LBMode != "" {
		tun.VIPTargets = strings.TrimSpace(req.VIPTargets)
	}
	if req.IranServerID > 0 {
		tun.IranServerID = req.IranServerID
	}
	if req.ForeignServerID > 0 {
		tun.ForeignServerID = req.ForeignServerID
	}
	if tun.IranServerID == tun.ForeignServerID {
		fail(w, http.StatusBadRequest, "entry (Iran) and exit (Foreign) servers must be different")
		return
	}
	paqetTouched := req.PaqetMode != nil || req.PaqetBlock != nil || req.PaqetConn != nil || req.PaqetTCPBuf != nil || req.PaqetUDPBuf != nil || req.PaqetLocalFlag != nil || req.PaqetRemoteFlag != nil || req.PaqetFwdProto != nil || req.PaqetMTU != nil || req.PaqetRcvwnd != nil || req.PaqetSndwnd != nil || req.PaqetDshard != nil || req.PaqetPshard != nil || req.PaqetSockbuf != nil || req.PaqetSmuxbuf != nil || req.PaqetStreambuf != nil || req.PaqetSmuxkalive != nil || req.PaqetSmuxktimeout != nil || req.PaqetNoDelay != nil || req.PaqetInterval != nil || req.PaqetResend != nil || req.PaqetNoCongestion != nil || req.PaqetWDelay != nil || req.PaqetAckNoDelay != nil
	extraTouched := req.Preset != nil || req.SNI != nil || req.UTLSFingerprint != nil || req.TLSFragment != nil || req.AggressivePool != nil || req.MTU != nil || req.PortHopRange != nil || req.XHTTPPath != nil || req.WSPath != nil || req.WSPlainHTTP != nil || req.GRPCServiceName != nil || req.DNSDomain != nil || req.FallbackAddr != nil || req.KernelEncrypt != nil || req.ProxyProtocol != nil || req.RateLimitMbps != nil || paqetTouched
	if extraTouched || req.VIPPortMap != nil || req.OverrideIPsSet || strings.TrimSpace(req.IranIPOverride) != "" || strings.TrimSpace(req.ForeignIPOverride) != "" {
		var ex backhaulExtraOpts
		if strings.TrimSpace(tun.ExtraJSON) != "" {
			_ = json.Unmarshal([]byte(tun.ExtraJSON), &ex)
		}
		if req.Preset != nil {
			ex.Preset = strings.TrimSpace(*req.Preset)
		}
		if req.SNI != nil {
			ex.SNI = strings.TrimSpace(*req.SNI)
		}
		if req.UTLSFingerprint != nil {
			ex.UTLSFingerprint = strings.TrimSpace(*req.UTLSFingerprint)
		}
		if req.TLSFragment != nil {
			ex.TLSFragment = req.TLSFragment
		}
		if req.AggressivePool != nil {
			ex.AggressivePool = *req.AggressivePool
		}
		if req.MTU != nil && *req.MTU >= 0 && *req.MTU <= 9000 {
			ex.MTU = *req.MTU
		}
		if req.PortHopRange != nil {
			ex.PortHopRange = strings.TrimSpace(*req.PortHopRange)
		}
		if req.XHTTPPath != nil {
			ex.XHTTPPath = strings.TrimSpace(*req.XHTTPPath)
		}
		if req.WSPath != nil {
			ex.WSPath = strings.TrimSpace(*req.WSPath)
		}
		if req.WSPlainHTTP != nil {
			ex.WSPlainHTTP = *req.WSPlainHTTP
		}
		if req.GRPCServiceName != nil {
			ex.GRPCServiceName = strings.TrimSpace(*req.GRPCServiceName)
		}
		if req.DNSDomain != nil {
			ex.DNSDomain = strings.TrimSpace(*req.DNSDomain)
		}
		if req.FallbackAddr != nil {
			ex.FallbackAddr = strings.TrimSpace(*req.FallbackAddr)
		}
		if req.KernelEncrypt != nil {
			ex.KernelEncrypt = req.KernelEncrypt
		}
		if req.ProxyProtocol != nil {
			ex.ProxyProtocol = *req.ProxyProtocol
		}
		if req.RateLimitMbps != nil && *req.RateLimitMbps >= 0 && *req.RateLimitMbps <= 100000 {
			ex.RateLimitMbps = *req.RateLimitMbps
		}
		if req.PaqetMode != nil {
			ex.PaqetMode = strings.TrimSpace(*req.PaqetMode)
		}
		if req.PaqetBlock != nil {
			ex.PaqetBlock = strings.TrimSpace(*req.PaqetBlock)
		}
		if req.PaqetConn != nil && *req.PaqetConn >= 0 && *req.PaqetConn <= 256 {
			ex.PaqetConn = *req.PaqetConn
		}
		if req.PaqetTCPBuf != nil && *req.PaqetTCPBuf >= 0 {
			ex.PaqetTCPBuf = *req.PaqetTCPBuf
		}
		if req.PaqetUDPBuf != nil && *req.PaqetUDPBuf >= 0 {
			ex.PaqetUDPBuf = *req.PaqetUDPBuf
		}
		if req.PaqetLocalFlag != nil {
			ex.PaqetLocalFlag = strings.TrimSpace(*req.PaqetLocalFlag)
		}
		if req.PaqetRemoteFlag != nil {
			ex.PaqetRemoteFlag = strings.TrimSpace(*req.PaqetRemoteFlag)
		}
		if req.PaqetFwdProto != nil {
			ex.PaqetFwdProto = strings.TrimSpace(*req.PaqetFwdProto)
		}
		if req.PaqetMTU != nil && *req.PaqetMTU >= 0 && *req.PaqetMTU <= 1500 {
			ex.PaqetMTU = *req.PaqetMTU
		}
		if req.PaqetRcvwnd != nil && *req.PaqetRcvwnd >= 0 && *req.PaqetRcvwnd <= 32768 {
			ex.PaqetRcvwnd = *req.PaqetRcvwnd
		}
		if req.PaqetSndwnd != nil && *req.PaqetSndwnd >= 0 && *req.PaqetSndwnd <= 32768 {
			ex.PaqetSndwnd = *req.PaqetSndwnd
		}
		if req.PaqetDshard != nil && *req.PaqetDshard >= 0 && *req.PaqetDshard <= 64 {
			ex.PaqetDshard = *req.PaqetDshard
		}
		if req.PaqetPshard != nil && *req.PaqetPshard >= 0 && *req.PaqetPshard <= 64 {
			ex.PaqetPshard = *req.PaqetPshard
		}
		if req.PaqetSockbuf != nil && *req.PaqetSockbuf >= 0 {
			ex.PaqetSockbuf = *req.PaqetSockbuf
		}
		if req.PaqetSmuxbuf != nil && *req.PaqetSmuxbuf >= 0 {
			ex.PaqetSmuxbuf = *req.PaqetSmuxbuf
		}
		if req.PaqetStreambuf != nil && *req.PaqetStreambuf >= 0 {
			ex.PaqetStreambuf = *req.PaqetStreambuf
		}
		if req.PaqetSmuxkalive != nil && *req.PaqetSmuxkalive >= 0 {
			ex.PaqetSmuxkalive = *req.PaqetSmuxkalive
		}
		if req.PaqetSmuxktimeout != nil && *req.PaqetSmuxktimeout >= 0 {
			ex.PaqetSmuxktimeout = *req.PaqetSmuxktimeout
		}
		if req.PaqetNoDelay != nil {
			ex.PaqetNoDelay = req.PaqetNoDelay
		}
		if req.PaqetInterval != nil && *req.PaqetInterval >= 0 {
			ex.PaqetInterval = *req.PaqetInterval
		}
		if req.PaqetResend != nil {
			ex.PaqetResend = req.PaqetResend
		}
		if req.PaqetNoCongestion != nil {
			ex.PaqetNoCongestion = req.PaqetNoCongestion
		}
		if req.PaqetWDelay != nil {
			ex.PaqetWDelay = req.PaqetWDelay
		}
		if req.PaqetAckNoDelay != nil {
			ex.PaqetAckNoDelay = req.PaqetAckNoDelay
		}
		if req.VIPPortMap != nil {
			ex.VIPPortMap = sanitizeVIPPortMap(req.VIPPortMap)
		}
		if req.OverrideIPsSet {
			ex.IranIPOverride = strings.TrimSpace(req.IranIPOverride)
			ex.ForeignIPOverride = strings.TrimSpace(req.ForeignIPOverride)
		} else {
			if strings.TrimSpace(req.IranIPOverride) != "" {
				ex.IranIPOverride = strings.TrimSpace(req.IranIPOverride)
			}
			if strings.TrimSpace(req.ForeignIPOverride) != "" {
				ex.ForeignIPOverride = strings.TrimSpace(req.ForeignIPOverride)
			}
		}
		if b, mErr := json.Marshal(ex); mErr == nil {
			tun.ExtraJSON = string(b)
		}
	}
	tun.Status = "deploying"

	ports := parseOpsPorts(tun.Ports)
	if len(ports) == 0 {
		ports = []int{443}
	}
	iranSrv, err := h.store.GetServerWithSecret(tun.IranServerID)
	if err != nil {
		fail(w, http.StatusNotFound, "entry server not found")
		return
	}
	forSrv, err := h.store.GetServerWithSecret(tun.ForeignServerID)
	if err != nil {
		fail(w, http.StatusNotFound, "exit server not found")
		return
	}
	_, updIPMode := splitTransportIPMode(tun.Transport)
	if updIPMode == "v6" || updIPMode == "6to6" || updIPMode == "v64" || updIPMode == "v46" || tun.Engine == "ip6gre" {
		var wg6 sync.WaitGroup
		var v6I, v6F string
		wg6.Add(2)
		go func() { defer wg6.Done(); v6I = h.probeServerGlobalIPv6(iranSrv) }()
		go func() { defer wg6.Done(); v6F = h.probeServerGlobalIPv6(forSrv) }()
		wg6.Wait()
		if v6I != "" {
			iranSrv.IPv6 = v6I
		}
		if v6F != "" {
			forSrv.IPv6 = v6F
		}
	}

	// Check port conflicts against OTHER active/deploying tunnels on the same Iran server before redeploying
	if allTuns, lerr := h.store.ListTunnels(); lerr == nil {
		mySet := map[int]bool{}
		for _, p := range ports {
			mySet[p] = true
		}
		var confs []string
		for _, ex := range allTuns {
			if ex.ID == tun.ID || (ex.Status != "active" && ex.Status != "deploying") || ex.IranServerID != tun.IranServerID {
				continue
			}
			if _, epList, perr := normalizePorts(ex.Ports); perr == nil {
				for _, ep := range epList {
					if mySet[ep] {
						confs = append(confs, fmt.Sprintf("port %d (active tunnel %q)", ep, ex.Name))
					}
				}
			}
			if tun.TunnelPort > 0 && ex.TunnelPort == tun.TunnelPort && tunnelHasIranControlPort(tun.Engine, tun.Transport) {
				confs = append(confs, fmt.Sprintf("control port %d (active tunnel %q)", tun.TunnelPort, ex.Name))
			}
		}
		if len(confs) > 0 {
			fail(w, http.StatusConflict, "Port conflict on Iran server: "+strings.Join(confs, ", "))
			return
		}
	}

	if rMsg := checkReservedManagementPorts(iranSrv, forSrv, tun.TunnelPort, ports); rMsg != "" {
		fail(w, http.StatusConflict, rMsg)
		return
	}

	// Live listening-port check on Iran server for newly added ports (or all ports if Iran server changed / tunnel was stopped)
	selfOwned := map[int]bool{}
	if prevTun.IranServerID == tun.IranServerID && (prevTun.Status == "active" || prevTun.Status == "deploying") {
		for _, pp := range parseOpsPorts(prevTun.Ports) {
			selfOwned[pp] = true
		}
		if prevTun.TunnelPort > 0 {
			selfOwned[prevTun.TunnelPort] = true
		}
	}
	var liveCheckPorts []int
	for _, p := range ports {
		if !selfOwned[p] {
			liveCheckPorts = append(liveCheckPorts, p)
		}
	}
	if tun.TunnelPort > 0 && !selfOwned[tun.TunnelPort] && tunnelHasIranControlPort(tun.Engine, tun.Transport) {
		liveCheckPorts = append(liveCheckPorts, tun.TunnelPort)
	}
	if len(liveCheckPorts) > 0 {
		if liveBusy := h.probeBusyListeningPorts(iranSrv, liveCheckPorts); len(liveBusy) > 0 {
			var lcon []string
			for _, cp := range liveCheckPorts {
				if proc, busy := liveBusy[cp]; busy {
					if proc != "" {
						lcon = append(lcon, fmt.Sprintf("port %d (occupied by %s)", cp, proc))
					} else {
						lcon = append(lcon, fmt.Sprintf("port %d (already listening)", cp))
					}
				}
			}
			if len(lcon) > 0 {
				fail(w, http.StatusConflict, "Live port conflict on Iran server: "+strings.Join(lcon, ", "))
				return
			}
		}
	}

	if err := h.store.UpdateTunnelFull(tun); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	// If server(s) were reassigned, clean up the old unit on removed server(s) in background
	if prevTun.IranServerID != tun.IranServerID || prevTun.ForeignServerID != tun.ForeignServerID {
		var rmSrvs []*db.Server
		if prevTun.IranServerID != tun.IranServerID && prevTun.IranServerID != tun.ForeignServerID {
			if oldS, oerr := h.store.GetServerWithSecret(prevTun.IranServerID); oerr == nil && oldS != nil {
				rmSrvs = append(rmSrvs, oldS)
			}
		}
		if prevTun.ForeignServerID != tun.ForeignServerID && prevTun.ForeignServerID != tun.IranServerID {
			if oldS, oerr := h.store.GetServerWithSecret(prevTun.ForeignServerID); oerr == nil && oldS != nil {
				rmSrvs = append(rmSrvs, oldS)
			}
		}
		if len(rmSrvs) > 0 {
			go h.cleanupTunnelOnServers(tun.ID, 12*time.Second, rmSrvs...)
		}
	}
	if prevTun.IranServerID != tun.IranServerID || prevTun.ForeignServerID != tun.ForeignServerID ||
		prevTun.TunnelPort != tun.TunnelPort || prevTun.Transport != tun.Transport || prevTun.Token != tun.Token || prevTun.ExtraJSON != tun.ExtraJSON {
		h.cleanupTunnelOnServers(tun.ID, 15*time.Second, iranSrv, forSrv)
	}
	iranCmd, forCmd := buildTunnelDeployScripts(tun, iranSrv, forSrv, ports, h.panelInstanceID())
	var rIran, rFor sshclient.Result
	if tunnelNeedsForeignFirst(tun) {
		rFor = h.runOnServer(forSrv, forCmd, 45*time.Second)
		if rFor.Err == nil {
			rIran = h.runOnServer(iranSrv, iranCmd, 45*time.Second)
		}
	} else if tunnelNeedsIranFirst(tun) {
		rIran = h.runOnServer(iranSrv, iranCmd, 45*time.Second)
		if rIran.Err == nil {
			rFor = h.runOnServer(forSrv, forCmd, 45*time.Second)
		}
	} else {
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); rIran = h.runOnServer(iranSrv, iranCmd, 45*time.Second) }()
		go func() { defer wg.Done(); rFor = h.runOnServer(forSrv, forCmd, 45*time.Second) }()
		wg.Wait()
	}

	if rIran.Err != nil || rFor.Err != nil {
		var errs []string
		if rIran.Err != nil {
			errs = append(errs, formatTunnelSideErr("Iran", rIran))
		}
		if rFor.Err != nil {
			errs = append(errs, formatTunnelSideErr("Foreign", rFor))
		}
		errMsg := strings.Join(errs, " | ")
		_ = h.store.UpdateTunnelStatus(id, "error", errMsg)
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": errMsg, "output": rIran.Output + "\n" + rFor.Output})
		return
	}
	_ = h.store.UpdateTunnelStatus(id, "active", "")
	h.clearTunnelRuntimeState(id, false)
	h.resetSmartFailoverStreak(id, tun.IranServerID, tun.ForeignServerID, tun.Name)
	confirmTok := ""
	if req.CommitConfirmed {
		confirmTok = fmt.Sprintf("tun_%d_%d", id, time.Now().UnixNano())
		storePendingTunRollback(confirmTok, prevTun, *tun, h)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"message":          "Tunnel updated & redeployed on both servers!",
		"output":           "=== IRAN ===\n" + rIran.Output + "\n=== FOREIGN ===\n" + rFor.Output,
		"confirm_token":    confirmTok,
		"rollback_seconds": func() int { if req.CommitConfirmed { return 60 }; return 0 }(),
	})
}

type pendingTunRollback struct {
	prev    db.Tunnel
	applied db.Tunnel
}

var (
	pendingTunMu        sync.Mutex
	pendingTunRollbacks = map[string]pendingTunRollback{}
)

func storePendingTunRollback(tok string, prev, applied db.Tunnel, h *Handler) {
	pendingTunMu.Lock()
	pendingTunRollbacks[tok] = pendingTunRollback{prev: prev, applied: applied}
	pendingTunMu.Unlock()
	time.AfterFunc(60*time.Second, func() {
		pendingTunMu.Lock()
		entry, exists := pendingTunRollbacks[tok]
		if exists {
			delete(pendingTunRollbacks, tok)
		}
		pendingTunMu.Unlock()
		if !exists || h.isStopped() {
			return
		}
		saved := entry.prev
		_ = h.store.UpdateTunnelFull(&saved)
		if entry.applied.IranServerID != saved.IranServerID || entry.applied.ForeignServerID != saved.ForeignServerID {
			var rmSrvs []*db.Server
			for _, nid := range []int64{entry.applied.IranServerID, entry.applied.ForeignServerID} {
				if nid != saved.IranServerID && nid != saved.ForeignServerID {
					if ns, nerr := h.store.GetServerWithSecret(nid); nerr == nil && ns != nil {
						rmSrvs = append(rmSrvs, ns)
					}
				}
			}
			if len(rmSrvs) > 0 {
				go h.cleanupTunnelOnServers(saved.ID, 12*time.Second, rmSrvs...)
			}
		}
		ports := parseOpsPorts(saved.Ports)
		if len(ports) == 0 {
			ports = []int{443}
		}
		irS, e1 := h.store.GetServerWithSecret(saved.IranServerID)
		frS, e2 := h.store.GetServerWithSecret(saved.ForeignServerID)
		if e1 == nil && e2 == nil {
			ic, fc := buildTunnelDeployScripts(&saved, irS, frS, ports, h.panelInstanceID())
			needClean := entry.applied.Transport != saved.Transport || entry.applied.Token != saved.Token || entry.applied.TunnelPort != saved.TunnelPort || entry.applied.ExtraJSON != saved.ExtraJSON
			go func() {
				if needClean {
					h.cleanupTunnelOnServers(saved.ID, 15*time.Second, irS, frS)
				}
				if tunnelNeedsForeignFirst(&saved) {
					rF := h.runOnServer(frS, fc, 45*time.Second)
					if rF.Err == nil {
						_ = h.runOnServer(irS, ic, 45*time.Second)
					}
				} else if tunnelNeedsIranFirst(&saved) {
					rI := h.runOnServer(irS, ic, 45*time.Second)
					if rI.Err == nil {
						_ = h.runOnServer(frS, fc, 45*time.Second)
					}
				} else {
					var wg sync.WaitGroup
					wg.Add(2)
					go func() { defer wg.Done(); _ = h.runOnServer(irS, ic, 45*time.Second) }()
					go func() { defer wg.Done(); _ = h.runOnServer(frS, fc, 45*time.Second) }()
					wg.Wait()
				}
			}()
		}
	})
}

func (h *Handler) handleConfirmTunnelUpdate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	tok := strings.TrimSpace(req.Token)
	pendingTunMu.Lock()
	_, ok := pendingTunRollbacks[tok]
	if ok {
		delete(pendingTunRollbacks, tok)
	}
	pendingTunMu.Unlock()
	if !ok {
		fail(w, http.StatusGone, "60s window already expired — previous tunnel config was auto-restored")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Tunnel changes confirmed & locked in!"})
}

func (h *Handler) handleTunnelMetrics(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	tun, err := h.store.GetTunnel(id)
	if err != nil {
		fail(w, http.StatusNotFound, "tunnel not found")
		return
	}
	iranSrv, _ := h.store.GetServerWithSecret(tun.IranServerID)
	forSrv, _ := h.store.GetServerWithSecret(tun.ForeignServerID)
	unit := fmt.Sprintf("mcontrol-tun-%d.service", id)
	targetHost := ""
	if forSrv != nil {
		targetHost = forSrv.Host
		if tun.Engine == "mpulse" && mpulseIsKernelTransport(tun.Transport) {
			targetHost = mpulseFirstExitVIP(tun.Token, tun.ID)
		} else if tun.Engine == "backpack" && normalizeBackPackTransport(tun.Transport).HasIface {
			_, targetHost = backpackTunnelIPs(tun.ID, normalizeBackPackTransport(tun.Transport).Mode)
		} else if tun.Engine == "eztunnel" && normalizeEZTunnelTransport(tun.Transport).IsTun {
			_, targetHost = eztunnelTunIPs(tun.ID)
		} else if tun.Engine == "gre" || tun.Engine == "ip6gre" || tun.Engine == "ipip" || tun.Engine == "vxlan" {
			sub := strings.TrimSpace(tun.Subnet)
			if sub == "" {
				sub = fmt.Sprintf("10.10.%d", (tun.ID%240)+10)
			}
			targetHost = sub + ".2"
		}
	}
	healthURL := fmt.Sprintf("http://127.0.0.1:%d/health", 18000+int(tun.ID%1000))
	if tun.Engine == "mpulse" {
		healthURL = fmt.Sprintf("http://127.0.0.1:%d/stats", mpulseStatsPort(tun.ID))
	} else if tun.Engine == "wattun" {
		healthURL = fmt.Sprintf("http://127.0.0.1:%d/stats", 19000+int(tun.ID%1000))
	}
	iranCmd := fmt.Sprintf(`ST=$(systemctl is-active %s 2>/dev/null || echo inactive)
PING=$(ping -c 2 -W 1 %s 2>/dev/null | awk -F'/' 'END{print ($5==""?"N/A":$5" ms")}')
CONNS=$(ss -Htan 2>/dev/null | grep -c ":%d " || echo 0)
BH_HEALTH=$(curl -fsS --max-time 2 %s 2>/dev/null | tr -d '\n' || true)
echo "STATUS=$ST"
echo "PING=$PING"
echo "CONNS=$CONNS"
echo "BH_HEALTH=$BH_HEALTH"`, unit, sshclient.ShQuote(targetHost), tun.TunnelPort, sshclient.ShQuote(healthURL))

	forCmd := fmt.Sprintf(`ST=$(systemctl is-active %s 2>/dev/null || echo inactive)
echo "STATUS=$ST"`, unit)

	var wg sync.WaitGroup
	var rI, rF sshclient.Result
	if iranSrv != nil {
		wg.Add(1)
		go func() { defer wg.Done(); rI = h.runOnServer(iranSrv, iranCmd, 15*time.Second) }()
	}
	if forSrv != nil {
		wg.Add(1)
		go func() { defer wg.Done(); rF = h.runOnServer(forSrv, forCmd, 15*time.Second) }()
	}
	wg.Wait()

	kvI := parseKV(rI.Output)
	kvF := parseKV(rF.Output)
	var bhHealth map[string]any
	if rawH := strings.TrimSpace(kvI["BH_HEALTH"]); rawH != "" && strings.HasPrefix(rawH, "{") {
		_ = json.Unmarshal([]byte(rawH), &bhHealth)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"iran_status":    kvI["STATUS"],
		"foreign_status": kvF["STATUS"],
		"ping":           kvI["PING"],
		"conns":          kvI["CONNS"],
		"bh_health":      bhHealth,
	})
}

func (h *Handler) handleFleetExec(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ServerIDs []int64 `json:"server_ids"`
		Command   string  `json:"command"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	cmd := strings.TrimSpace(strings.ReplaceAll(req.Command, "\r\n", "\n"))
	if cmd == "" || len(req.ServerIDs) == 0 {
		fail(w, http.StatusBadRequest, "select servers and enter a command")
		return
	}
	type itemRes struct {
		ServerID   int64  `json:"server_id"`
		ServerName string `json:"server_name"`
		OK         bool   `json:"ok"`
		Output     string `json:"output"`
		Error      string `json:"error,omitempty"`
	}
	results := make([]itemRes, len(req.ServerIDs))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for idx, sid := range req.ServerIDs {
		wg.Add(1)
		go func(i int, id int64) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			srv, err := h.store.GetServerWithSecret(id)
			if err != nil {
				results[i] = itemRes{ServerID: id, OK: false, Error: "server not found"}
				return
			}
			res := h.runOnServer(srv, cmd, 45*time.Second)
			results[i] = itemRes{
				ServerID:   id,
				ServerName: srv.Name,
				OK:         res.Err == nil,
				Output:     res.Output,
				Error:      func() string { if res.Err != nil { return res.Err.Error() }; return "" }(),
			}
		}(idx, sid)
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "results": results})
}

type ListeningPort struct {
	Proto   string `json:"proto"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	Process string `json:"process"`
	PID     int    `json:"pid"`
}

var (
	opsPidRe  = regexp.MustCompile(`pid=(\d+)`)
	opsProcRe = regexp.MustCompile(`"([^"]+)"`)
)

func parseListeningPorts(raw string) []ListeningPort {
	out := []ListeningPort{}
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Netid") || strings.HasPrefix(line, "Proto") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		proto := strings.ToLower(fields[0])
		if !strings.HasPrefix(proto, "tcp") && !strings.HasPrefix(proto, "udp") {
			continue
		}
		protoShort := "tcp"
		if strings.HasPrefix(proto, "udp") {
			protoShort = "udp"
		}
		// ss -tulpnH: col 4 is Local Address:Port; netstat: col 3
		localAddr := fields[4]
		if !strings.Contains(localAddr, ":") && len(fields) > 3 && strings.Contains(fields[3], ":") {
			localAddr = fields[3]
		}
		lastCol := strings.LastIndex(localAddr, ":")
		if lastCol <= 0 {
			continue
		}
		addr := strings.Trim(localAddr[:lastCol], "[]")
		portNum, err := strconv.Atoi(localAddr[lastCol+1:])
		if err != nil || portNum <= 0 || portNum > 65535 {
			continue
		}
		procName := "unknown"
		pidNum := 0
		if m := opsProcRe.FindStringSubmatch(line); len(m) > 1 {
			procName = m[1]
		}
		if m := opsPidRe.FindStringSubmatch(line); len(m) > 1 {
			pidNum, _ = strconv.Atoi(m[1])
		}
		if pidNum == 0 && len(fields) >= 7 && strings.Contains(fields[len(fields)-1], "/") {
			parts := strings.SplitN(fields[len(fields)-1], "/", 2)
			pidNum, _ = strconv.Atoi(parts[0])
			if len(parts) > 1 && parts[1] != "" {
				procName = parts[1]
			}
		}
		k := fmt.Sprintf("%s:%s:%d:%d", protoShort, addr, portNum, pidNum)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, ListeningPort{
			Proto:   protoShort,
			Address: addr,
			Port:    portNum,
			Process: procName,
			PID:     pidNum,
		})
	}
	return out
}

func (h *Handler) handleServerPorts(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	cmd := `ss -tulpnH 2>/dev/null | head -n 80 || netstat -tulpn 2>/dev/null | head -n 80
echo "___MC_FW_SPLIT___"
if command -v ufw >/dev/null 2>&1; then ufw status numbered 2>/dev/null | head -n 35; elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then firewall-cmd --list-all 2>/dev/null | head -n 35; else iptables -S INPUT 2>/dev/null | head -n 35 || echo "Firewall info unavailable"; fi`
	res := h.runOnServer(srv, cmd, 20*time.Second)
	parts := strings.SplitN(res.Output, "___MC_FW_SPLIT___", 2)
	portsRaw := parts[0]
	fwRaw := ""
	if len(parts) > 1 {
		fwRaw = strings.TrimSpace(parts[1])
	}
	ports := parseListeningPorts(portsRaw)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       res.Err == nil,
		"ports":    ports,
		"firewall": fwRaw,
		"output":   res.Output,
	})
}

func (h *Handler) handleServerPortKill(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		PID     int    `json:"pid"`
		Process string `json:"process"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.PID <= 1 {
		fail(w, http.StatusBadRequest, "invalid or protected PID")
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	cmd := fmt.Sprintf(`PID=%d
if [ ! -d "/proc/$PID" ]; then echo "Process $PID is already stopped."; exit 0; fi
COMM=$(cat "/proc/$PID/comm" 2>/dev/null || true)
if [ "$COMM" = "sshd" ] || [ "$COMM" = "systemd" ]; then
  echo "BLOCKED: Refusing to kill critical system process ($COMM)" >&2
  exit 1
fi
kill -TERM "$PID" 2>/dev/null || true
sleep 0.4
if [ -d "/proc/$PID" ]; then kill -9 "$PID" 2>/dev/null || true; fi
echo "Killed PID $PID ($COMM)."`, req.PID)
	res := h.runOnServer(srv, cmd, 15*time.Second)
	if res.Err != nil {
		fail(w, http.StatusBadRequest, strings.TrimSpace(res.Output))
		return
	}
	h.logAudit(r.Header.Get("X-MC-User"), "POST", r.URL.Path, fmt.Sprintf("Killed PID %d (%s) on %s", req.PID, req.Process, srv.Name))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": strings.TrimSpace(res.Output)})
}

var safeFwTokRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{4,40}$`)

func (h *Handler) handleServerFirewall(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Port            int    `json:"port"`
		Proto           string `json:"proto"`
		Action          string `json:"action"`
		CommitConfirmed bool   `json:"commit_confirmed"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.Port < 1 || req.Port > 65535 {
		fail(w, http.StatusBadRequest, "invalid port (1-65535)")
		return
	}
	if req.Proto != "tcp" && req.Proto != "udp" {
		req.Proto = "tcp"
	}
	if req.Action != "allow" && req.Action != "deny" {
		fail(w, http.StatusBadRequest, "action must be allow or deny")
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	var applyCmd, revertCmd string
	if req.Action == "allow" {
		applyCmd = fmt.Sprintf(`if command -v ufw >/dev/null 2>&1 && ufw status | grep -qi active; then ufw allow %d/%s; else iptables -C INPUT -p %s --dport %d -j ACCEPT 2>/dev/null || iptables -I INPUT -p %s --dport %d -j ACCEPT; fi; echo "Port %d/%s allowed."`, req.Port, req.Proto, req.Proto, req.Port, req.Proto, req.Port, req.Port, req.Proto)
		revertCmd = fmt.Sprintf(`if command -v ufw >/dev/null 2>&1 && ufw status | grep -qi active; then ufw delete allow %d/%s >/dev/null 2>&1 || true; else iptables -D INPUT -p %s --dport %d -j ACCEPT >/dev/null 2>&1 || true; fi`, req.Port, req.Proto, req.Proto, req.Port)
	} else {
		applyCmd = fmt.Sprintf(`if command -v ufw >/dev/null 2>&1 && ufw status | grep -qi active; then ufw deny %d/%s; else iptables -C INPUT -p %s --dport %d -j DROP 2>/dev/null || iptables -I INPUT -p %s --dport %d -j DROP; fi; echo "Port %d/%s blocked."`, req.Port, req.Proto, req.Proto, req.Port, req.Proto, req.Port, req.Port, req.Proto)
		revertCmd = fmt.Sprintf(`if command -v ufw >/dev/null 2>&1 && ufw status | grep -qi active; then ufw delete deny %d/%s >/dev/null 2>&1 || true; else iptables -D INPUT -p %s --dport %d -j DROP >/dev/null 2>&1 || true; fi`, req.Port, req.Proto, req.Proto, req.Port)
	}

	confirmToken := ""
	if req.CommitConfirmed {
		confirmToken = fmt.Sprintf("fw_%d_%d", id, time.Now().UnixNano())
		flagFile := "/tmp/mc_" + confirmToken + ".pending"
		applyCmd = fmt.Sprintf(`touch %s && (%s) && nohup bash -c 'sleep 60; if [ -f %s ]; then %s; rm -f %s; fi' >/dev/null 2>&1 &`, flagFile, applyCmd, flagFile, revertCmd, flagFile)
	}
	res := h.runOnServer(srv, applyCmd, 20*time.Second)
	h.logAudit(r.Header.Get("X-MC-User"), "POST", r.URL.Path, fmt.Sprintf("%s %d/%s (commit_confirmed=%v)", req.Action, req.Port, req.Proto, req.CommitConfirmed))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               res.Err == nil,
		"output":           strings.TrimSpace(res.Output),
		"confirm_token":    confirmToken,
		"rollback_seconds": func() int { if req.CommitConfirmed { return 60 }; return 0 }(),
	})
}

func (h *Handler) handleServerFirewallConfirm(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	tok := strings.TrimSpace(req.Token)
	if !safeFwTokRe.MatchString(tok) {
		fail(w, http.StatusBadRequest, "invalid confirm token")
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	flagFile := "/tmp/mc_" + tok + ".pending"
	cmd := fmt.Sprintf(`if [ -f %s ]; then rm -f %s && echo "CONFIRMED"; else echo "EXPIRED"; fi`, flagFile, flagFile)
	res := h.runOnServer(srv, cmd, 12*time.Second)
	if res.Err != nil {
		fail(w, http.StatusBadGateway, "failed to reach server to confirm firewall rule: "+res.Err.Error())
		return
	}
	out := strings.TrimSpace(res.Output)
	if strings.Contains(out, "CONFIRMED") {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Firewall change confirmed & locked in!"})
	} else {
		fail(w, http.StatusGone, "60s window already expired — previous rule was auto-restored")
	}
}

var safeUnitRe = regexp.MustCompile(`^[A-Za-z0-9@._-]{1,64}$`)

func (h *Handler) handleServerServices(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	key := fmt.Sprintf("srv_services_%d", id)
	if r.Method == http.MethodPost {
		var req struct {
			Services []string `json:"services"`
			Action   string   `json:"action"`
			Unit     string   `json:"unit"`
		}
		if !readJSON(w, r, &req) {
			return
		}
		if req.Action == "restart" || req.Action == "start" || req.Action == "stop" {
			if !safeUnitRe.MatchString(req.Unit) {
				fail(w, http.StatusBadRequest, "invalid service name")
				return
			}
			res := h.runOnServer(srv, fmt.Sprintf("systemctl %s %s 2>&1; systemctl is-active %s 2>&1", req.Action, req.Unit, req.Unit), 20*time.Second)
			writeJSON(w, http.StatusOK, map[string]any{"ok": res.Err == nil, "output": strings.TrimSpace(res.Output)})
			return
		}
		clean := []string{}
		for _, s := range req.Services {
			s = strings.TrimSpace(s)
			if safeUnitRe.MatchString(s) {
				clean = append(clean, s)
			}
		}
		b, _ := json.Marshal(clean)
		_ = h.store.SetSetting(key, string(b))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "services": clean})
		return
	}

	raw := h.getSettingDef(key, `["x-ui","xray","nginx"]`)
	var units []string
	_ = json.Unmarshal([]byte(raw), &units)
	if len(units) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "statuses": []any{}})
		return
	}
	var sb strings.Builder
	for _, u := range units {
		if safeUnitRe.MatchString(u) {
			sb.WriteString(fmt.Sprintf(`echo "%s=$(systemctl is-active %s 2>/dev/null || echo inactive)"`+"\n", u, u))
		}
	}
	res := h.runOnServer(srv, sb.String(), 15*time.Second)
	kv := parseKV(res.Output)
	type svcSt struct {
		Name   string `json:"name"`
		Status string `json:"status"`
	}
	out := make([]svcSt, 0, len(units))
	for _, u := range units {
		st := kv[u]
		if st == "" {
			st = "unknown"
		}
		out = append(out, svcSt{Name: u, Status: st})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "statuses": out})
}

type SchedJob struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	TargetID    int64  `json:"target_id"`
	Task        string `json:"task"`
	Command     string `json:"command,omitempty"`
	IntervalMin int    `json:"interval_min"`
	Enabled     bool   `json:"enabled"`
	LastRun     int64  `json:"last_run"`
}

type FailoverRule struct {
	ID              int64  `json:"id"`
	PrimaryServerID int64  `json:"primary_server_id"`
	BackupServerID  int64  `json:"backup_server_id"`
	ZoneID          string `json:"zone_id"`
	RecordID        string `json:"record_id"`
	RecordName      string `json:"record_name"`
	RecordType      string `json:"record_type"`
	Enabled         bool   `json:"enabled"`
	ActiveOnBackup  bool   `json:"active_on_backup"`
}

type OpsAutomationCfg struct {
	AlertEnabled  bool           `json:"alert_enabled"`
	CPUThreshold  int            `json:"cpu_threshold"`
	RAMThreshold  int            `json:"ram_threshold"`
	FailoverRules []FailoverRule `json:"failover_rules"`
}

var opsMu sync.Mutex

func (h *Handler) loadSchedJobs() []SchedJob {
	raw := h.getSettingDef("sched_jobs_json", "[]")
	var list []SchedJob
	_ = json.Unmarshal([]byte(raw), &list)
	if list == nil {
		list = []SchedJob{}
	}
	return list
}

func (h *Handler) saveSchedJobs(list []SchedJob) {
	b, _ := json.Marshal(list)
	_ = h.store.SetSetting("sched_jobs_json", string(b))
}

func (h *Handler) handleScheduler(w http.ResponseWriter, r *http.Request) {
	opsMu.Lock()
	defer opsMu.Unlock()
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "jobs": h.loadSchedJobs()})
		return
	}
	if r.Method == http.MethodDelete {
		idStr := r.URL.Query().Get("id")
		id, _ := strconv.ParseInt(idStr, 10, 64)
		list := h.loadSchedJobs()
		kept := []SchedJob{}
		for _, j := range list {
			if j.ID != id {
				kept = append(kept, j)
			}
		}
		h.saveSchedJobs(kept)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "jobs": kept})
		return
	}
	var req SchedJob
	if !readJSON(w, r, &req) {
		return
	}
	user := r.Header.Get("X-MC-User")
	if req.TargetID == 0 && (strings.HasPrefix(user, "tenant:") || strings.HasPrefix(user, "viewer:") || strings.HasPrefix(user, "operator:")) {
		fail(w, http.StatusForbidden, "master host scheduled tasks require SuperAdmin privileges")
		return
	}
	if req.IntervalMin < 5 {
		req.IntervalMin = 60
	}
	if req.Name == "" {
		req.Name = req.Task
	}
	req.ID = time.Now().UnixNano() / 1e6
	req.Enabled = true
	list := append(h.loadSchedJobs(), req)
	h.saveSchedJobs(list)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "jobs": list})
}

func (h *Handler) loadOpsAuto() OpsAutomationCfg {
	raw := h.getSettingDef("ops_auto_json", "")
	cfg := OpsAutomationCfg{CPUThreshold: 90, RAMThreshold: 90, FailoverRules: []FailoverRule{}}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	if cfg.CPUThreshold <= 0 {
		cfg.CPUThreshold = 90
	}
	if cfg.RAMThreshold <= 0 {
		cfg.RAMThreshold = 90
	}
	if cfg.FailoverRules == nil {
		cfg.FailoverRules = []FailoverRule{}
	}
	return cfg
}

func (h *Handler) saveOpsAuto(cfg OpsAutomationCfg) {
	b, _ := json.Marshal(cfg)
	_ = h.store.SetSetting("ops_auto_json", string(b))
}

func (h *Handler) handleOpsAutomation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		if err := h.checkLicenseFeature("fleet_ops"); err != nil {
			fail(w, http.StatusPaymentRequired, err.Error())
			return
		}
	}
	opsMu.Lock()
	defer opsMu.Unlock()
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": h.loadOpsAuto()})
		return
	}
	var req OpsAutomationCfg
	if !readJSON(w, r, &req) {
		return
	}
	h.saveOpsAuto(req)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": req, "message": "Automation settings saved."})
}

func (h *Handler) sendOpsAlert(msg string) {
	tg := h.loadTelegramCfg()
	if !tg.Enabled || strings.TrimSpace(tg.BotToken) == "" || strings.TrimSpace(tg.AdminIDs) == "" {
		return
	}
	for _, rawID := range strings.Split(tg.AdminIDs, ",") {
		cid, err := strconv.ParseInt(strings.TrimSpace(rawID), 10, 64)
		if err == nil && cid != 0 {
			_ = h.tgSendMessage(tg.BotToken, cid, msg, nil)
		}
	}
}

func (h *Handler) switchDNSRecordIP(zoneID, recID, recType, recName, newIP string) error {
	cfg := h.loadCFConfig()
	if strings.HasPrefix(zoneID, "arvan:") {
		domain := strings.TrimPrefix(zoneID, "arvan:")
		sub := arvanSubName(recName, domain)
		ttl := 120
		proxied := false
		for _, r := range h.loadCFCache().Records {
			if r.ZoneID == zoneID && r.ID == recID {
				proxied = r.Proxied
				if r.TTL >= 120 {
					ttl = r.TTL
				}
				break
			}
		}
		u := fmt.Sprintf("https://napi.arvancloud.ir/cdn/4.0/domains/%s/dns-records/%s", url.PathEscape(domain), url.PathEscape(recID))
		_, code, err := h.arvanHTTPDo("PUT", u, cfg.ArvanAPIKey, buildArvanPayload(recType, sub, newIP, ttl, proxied))
		if err != nil {
			return err
		}
		if code < 200 || code >= 300 {
			return fmt.Errorf("ArvanCloud HTTP %d", code)
		}
		return nil
	}
	u := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records/%s", url.PathEscape(zoneID), url.PathEscape(recID))
	raw, err := h.cfHTTPDo("PATCH", u, cfg, map[string]any{
		"content": newIP,
	})
	if err != nil {
		return err
	}
	if ok, msg := parseCFError(raw); !ok {
		return fmt.Errorf("%s", msg)
	}
	return nil
}

func (h *Handler) StartOpsDaemon() {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[ops-daemon] panic recovered: %v", r)
			}
		}()
		lastAlert := map[string]time.Time{}
		cpuHighStreak := 0
		ramHighStreak := 0
		diskHighStreak := 0
		offlineStreak := map[int64]int{}
		onlineStreak := map[int64]int{}
		lastSwitch := map[int64]time.Time{}
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-h.stopCh:
				return
			case <-ticker.C:
			}
			if h.isStopped() {
				return
			}
			now := time.Now()

			opsMu.Lock()
			jobs := h.loadSchedJobs()
			changed := false
			for i := range jobs {
				j := &jobs[i]
				if !j.Enabled || j.IntervalMin < 5 {
					continue
				}
				if now.Unix()-j.LastRun < int64(j.IntervalMin*60) {
					continue
				}
				j.LastRun = now.Unix()
				changed = true
				var cmd string
				switch j.Task {
				case "clean_ram":
					cmd = "sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true"
				case "reboot":
					cmd = "nohup sh -c 'sleep 2 && reboot' >/dev/null 2>&1 &"
				case "restart_tunnels":
					cmd = "systemctl restart 'mcontrol-tun-*.service' 2>/dev/null || true"
				default:
					cmd = j.Command
				}
				if cmd == "" {
					continue
				}
				if j.TargetID == 0 {
					go func(c string) { _, _ = runBashWithTimeout(60*time.Second, c) }(cmd)
				} else if srv, err := h.store.GetServerWithSecret(j.TargetID); err == nil {
					go func(s *db.Server, c string) { _ = h.runOnServer(s, c, 30*time.Second) }(srv, cmd)
				}
			}
			if changed {
				h.saveSchedJobs(jobs)
			}

			auto := h.loadOpsAuto()
			opsMu.Unlock()

			if auto.AlertEnabled {
				tgCfg := h.loadTelegramCfg()
				if tgCfg.Enabled && tgCfg.AlertServers {
					st := sysinfo.Collect()
					if int(st.CPUPercent) >= auto.CPUThreshold {
						cpuHighStreak++
					} else {
						cpuHighStreak = 0
					}
					if cpuHighStreak >= 3 && time.Since(lastAlert["master_cpu"]) > 45*time.Minute {
						lastAlert["master_cpu"] = now
						h.sendOpsAlert(fmt.Sprintf("⚠️ <b>High CPU Alert (Master)</b>\nCPU usage stayed at <b>%.1f%%</b> for %d min (threshold: %d%%).", st.CPUPercent, cpuHighStreak, auto.CPUThreshold))
					}
					if int(st.RAMPercent) >= auto.RAMThreshold {
						ramHighStreak++
					} else {
						ramHighStreak = 0
					}
					if ramHighStreak >= 3 && time.Since(lastAlert["master_ram"]) > 45*time.Minute {
						lastAlert["master_ram"] = now
						h.sendOpsAlert(fmt.Sprintf("⚠️ <b>High RAM Alert (Master)</b>\nRAM usage stayed at <b>%.1f%%</b> for %d min (threshold: %d%%).", st.RAMPercent, ramHighStreak, auto.RAMThreshold))
					}
					if int(st.DiskPercent) >= 92 {
						diskHighStreak++
					} else {
						diskHighStreak = 0
					}
					if diskHighStreak >= 3 && time.Since(lastAlert["master_disk"]) > 6*time.Hour {
						lastAlert["master_disk"] = now
						h.sendOpsAlert(fmt.Sprintf("⚠️ <b>High Disk Alert (Master)</b>\nDisk usage stayed at <b>%.1f%%</b> (threshold: 92%%).", st.DiskPercent))
					}
				} else {
					cpuHighStreak = 0
					ramHighStreak = 0
					diskHighStreak = 0
				}
			} else {
				cpuHighStreak = 0
				ramHighStreak = 0
				diskHighStreak = 0
			}

			if len(auto.FailoverRules) > 0 {
				srvs, _ := h.store.ListServers()
				srvMap := map[int64]db.Server{}
				for _, s := range srvs {
					srvMap[s.ID] = s
				}
				foChanged := false
				updatedBackup := map[int64]bool{}
				for i := range auto.FailoverRules {
					rule := &auto.FailoverRules[i]
					if !rule.Enabled {
						continue
					}
					pri, ok1 := srvMap[rule.PrimaryServerID]
					bak, ok2 := srvMap[rule.BackupServerID]
					if !ok1 || !ok2 {
						continue
					}
					if pri.Status == "offline" && !rule.ActiveOnBackup && bak.Status == "online" {
						onlineStreak[rule.ID] = 0
						offlineStreak[rule.ID]++
						if offlineStreak[rule.ID] >= 3 && now.Sub(lastSwitch[rule.ID]) >= 10*time.Minute {
							newIP := effectiveServerIPv4(&bak)
							if rule.RecordType == "AAAA" {
								if strings.Contains(bak.IPv6, ":") && bak.IPv6 != "N/A" {
									newIP = strings.TrimSpace(bak.IPv6)
								} else {
									continue
								}
							}
							if err := h.switchDNSRecordIP(rule.ZoneID, rule.RecordID, rule.RecordType, rule.RecordName, newIP); err == nil {
								updatedBackup[rule.ID] = true
								foChanged = true
								lastSwitch[rule.ID] = now
								offlineStreak[rule.ID] = 0
								h.sendOpsAlert(fmt.Sprintf("🔄 <b>DNS Auto-Failover Triggered</b>\nPrimary <b>%s</b> went offline (3 checks).\nSwitched <code>%s</code> (%s) ➔ <code>%s</code> (%s).", pri.Name, rule.RecordName, rule.RecordType, newIP, bak.Name))
							}
						}
					} else if pri.Status == "online" && rule.ActiveOnBackup {
						offlineStreak[rule.ID] = 0
						onlineStreak[rule.ID]++
						if onlineStreak[rule.ID] >= 2 && now.Sub(lastSwitch[rule.ID]) >= 10*time.Minute {
							newIP := effectiveServerIPv4(&pri)
							if rule.RecordType == "AAAA" {
								if strings.Contains(pri.IPv6, ":") && pri.IPv6 != "N/A" {
									newIP = strings.TrimSpace(pri.IPv6)
								} else {
									continue
								}
							}
							if err := h.switchDNSRecordIP(rule.ZoneID, rule.RecordID, rule.RecordType, rule.RecordName, newIP); err == nil {
								updatedBackup[rule.ID] = false
								foChanged = true
								lastSwitch[rule.ID] = now
								onlineStreak[rule.ID] = 0
								h.sendOpsAlert(fmt.Sprintf("✅ <b>DNS Failback Restored</b>\nPrimary <b>%s</b> is back online.\nRestored <code>%s</code> (%s) ➔ <code>%s</code>.", pri.Name, rule.RecordName, rule.RecordType, newIP))
							}
						}
					} else {
						if pri.Status != "offline" {
							offlineStreak[rule.ID] = 0
						}
						if pri.Status != "online" {
							onlineStreak[rule.ID] = 0
						}
					}
				}
				if foChanged {
					opsMu.Lock()
					fresh := h.loadOpsAuto()
					for i := range fresh.FailoverRules {
						if v, ok := updatedBackup[fresh.FailoverRules[i].ID]; ok {
							fresh.FailoverRules[i].ActiveOnBackup = v
						}
					}
					h.saveOpsAuto(fresh)
					opsMu.Unlock()
				}
			}
		}
	}()
}

// ── Live Tweak Status (IPv6 / BBR / Firewall) ────────────────────────────────

const tweakStatusCmd = `IPV6_DIS=$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null || echo 0)
BBR_CUR=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo cubic)
FW_ON=0
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then FW_ON=1; fi
if systemctl is-active --quiet firewalld 2>/dev/null; then FW_ON=1; fi
echo "IPV6_DIS=$IPV6_DIS"
echo "BBR_CUR=$BBR_CUR"
echo "FW_ON=$FW_ON"`

func parseTweakStatus(out string) map[string]any {
	kv := parseKV(out)
	return map[string]any{
		"ok":   true,
		"ipv6": kv["IPV6_DIS"] != "1",
		"bbr":  strings.EqualFold(kv["BBR_CUR"], "bbr"),
		"fw":   kv["FW_ON"] == "1",
	}
}

func (h *Handler) handleLocalTweakStatus(w http.ResponseWriter, r *http.Request) {
	b, _ := runBashWithTimeout(10*time.Second, tweakStatusCmd)
	writeJSON(w, http.StatusOK, parseTweakStatus(string(b)))
}

func (h *Handler) handleServerTweakStatus(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	res := h.runOnServer(srv, tweakStatusCmd, 12*time.Second)
	writeJSON(w, http.StatusOK, parseTweakStatus(res.Output))
}

// ── Terminal Remember-Once Credentials (Custom or Saved SSH Profile) ─────────

func (h *Handler) handleServerTermAuth(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"has_secret": srv.Password != "",
			"username":   srv.Username,
			"port":       srv.Port,
			"auth_mode":  srv.AuthMode,
		})
		return
	}
	var req struct {
		Mode         string `json:"mode"` // "custom" | "saved"
		SSHProfileID int64  `json:"ssh_profile_id"`
		Username     string `json:"username"`
		Port         int    `json:"port"`
		Password     string `json:"password"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	user := strings.TrimSpace(req.Username)
	if user == "" {
		user = srv.Username
	}
	if user == "" {
		user = "root"
	}
	port := req.Port
	if port <= 0 {
		port = srv.Port
	}
	if port <= 0 {
		port = 22
	}
	pass := req.Password
	if req.Mode == "saved" {
		if req.SSHProfileID <= 0 {
			fail(w, http.StatusBadRequest, "select a saved SSH profile")
			return
		}
		prof, err := h.store.GetSSHProfileWithSecret(req.SSHProfileID)
		if err != nil {
			fail(w, http.StatusNotFound, "saved SSH profile not found")
			return
		}
		user = prof.Username
		port = prof.Port
		pass = prof.Password
	}
	if pass == "" {
		fail(w, http.StatusBadRequest, "SSH password is required")
		return
	}
	testTarget := sshclient.Target{
		Host:       srv.Host,
		Port:       port,
		User:       user,
		Secret:     pass,
		AuthType:   "password",
		KnownKey:   srv.HostKey,
		SocksProxy: h.serverSocksProxy(srv),
	}
	cli, fp, derr := sshclient.Dial(testTarget, 10*time.Second)
	if derr != nil {
		msg := derr.Error()
		if strings.Contains(strings.ToLower(msg), "unable to authenticate") || strings.Contains(strings.ToLower(msg), "permission denied") {
			fail(w, http.StatusUnauthorized, "Wrong SSH username or password")
			return
		}
		fail(w, http.StatusBadGateway, "SSH connection failed: "+msg)
		return
	}
	_ = cli.Close()
	if fp != "" && srv.HostKey == "" {
		_ = h.store.SetHostKey(id, fp)
	}
	if err := h.store.UpdateServerCredentials(id, user, port, pass); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Terminal credentials verified & saved!"})
}


// handleServerFirewallLockMaster restricts SSH & Peer Agent ports on a server so ONLY the Master server IP can connect.
func (h *Handler) handleServerFirewallLockMaster(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	if h.serverSocksProxy(srv) != "" {
		fail(w, http.StatusBadRequest, "cannot lock firewall to Master IP while server is routed via Master Outbound proxy (egress IP differs from Master IP)")
		return
	}
	masterIP := strings.TrimSpace(h.masterPublicIP())
	if !isPublicIPv4Addr(masterIP) {
		masterIP = strings.TrimSpace(sysinfo.Collect().IPv4)
	}
	if masterIP == "" || masterIP == "N/A" {
		fail(w, http.StatusBadRequest, "could not detect Master server public IPv4")
		return
	}
	sshPort := srv.Port
	if sshPort <= 0 {
		sshPort = 22
	}
	agPort := srv.AgentPort
	if agPort <= 0 {
		agPort = 2054
	}
	cmd := fmt.Sprintf(`set -e
MASTER_IP=%s
SSH_P=%d
AG_P=%d
if command -v ufw >/dev/null 2>&1 && ufw status | grep -qi active; then
  ufw allow from "$MASTER_IP" to any port "$SSH_P" proto tcp
  ufw allow from "$MASTER_IP" to any port "$AG_P" proto tcp
  ufw --force delete allow "$SSH_P"/tcp 2>/dev/null || true
  ufw --force delete allow "$AG_P"/tcp 2>/dev/null || true
  echo "UFW locked: SSH ($SSH_P) & Agent ($AG_P) now accept connections ONLY from Master $MASTER_IP"
else
  for P in "$SSH_P" "$AG_P"; do
    iptables -C INPUT -p tcp -s "$MASTER_IP" --dport "$P" -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p tcp -s "$MASTER_IP" --dport "$P" -j ACCEPT
    iptables -C INPUT -p tcp -s 127.0.0.1 --dport "$P" -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p tcp -s 127.0.0.1 --dport "$P" -j ACCEPT
    iptables -C INPUT -p tcp --dport "$P" -j DROP 2>/dev/null || iptables -A INPUT -p tcp --dport "$P" -j DROP
  done
  echo "iptables locked: SSH ($SSH_P) & Agent ($AG_P) now accept connections ONLY from Master $MASTER_IP"
fi`, sshclient.ShQuote(masterIP), sshPort, agPort)

	res := h.runOnServer(srv, cmd, 20*time.Second)
	if res.Err != nil {
		fail(w, http.StatusBadGateway, res.Err.Error()+": "+res.Output)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"master_ip": masterIP,
		"output":    strings.TrimSpace(res.Output),
	})
}
