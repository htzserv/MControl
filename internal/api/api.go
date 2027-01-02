package api

import (

	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/htzserv/MControl/internal/db"
	"github.com/htzserv/MControl/internal/geo"
	"github.com/htzserv/MControl/internal/license"
	"github.com/htzserv/MControl/internal/sshclient"
	"github.com/htzserv/MControl/internal/sysinfo"
	"github.com/htzserv/MControl/internal/updater"
	"github.com/htzserv/MControl/internal/version"
)

const tokenTTL = 12 * time.Hour

var (
	validWebPathRe = regexp.MustCompile(`^[A-Za-z0-9_-]{3,48}$`)
	validURLRe     = regexp.MustCompile(`^https?://[A-Za-z0-9._~:/@%+-]{1,300}$`)
	validServiceRe = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,64}$`)
	validHostRe    = regexp.MustCompile(`^[A-Za-z0-9.:_-]{1,253}$`)
	validUserRe    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)
)

type saasUserCtxKey struct{}

// WithSaasUser marks an HTTP request as pre-authenticated by the in-process SaaS router.
func WithSaasUser(r *http.Request, username string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), saasUserCtxKey{}, username))
}

type probeFlight struct {
	done chan struct{}
	res  *sshclient.ProbeResult
	err  error
}

type Handler struct {
	store         *db.Store
	tenantMode    bool
	currentPort   string
	limiter       *limiter
	distMu        sync.Mutex
	distTokens    map[string]time.Time
	stopCh        chan struct{}
	stopOnce      sync.Once
	tgRT          *tgRuntime
	benchMu       sync.Mutex
	benchJob      BenchJob
	benchStop     bool
	monMu            sync.Mutex
	monInFlight      map[int64]bool
	monSSLAlerted    map[int64]time.Time
	monLatAlerted    map[int64]time.Time
	monDownLastAlert map[int64]int64
	monOKStreak      map[int64]int
	monCacheMu       sync.RWMutex
	monBuildMu       sync.Mutex
	monCacheJSON     []byte
	monCacheAt       time.Time
	cfCacheMu        sync.RWMutex
	cfCacheJSON      []byte
	cfCacheAt        time.Time
	lic             *license.Client
	licTunMu        sync.Mutex
	binCacheMu      sync.Mutex
	binStatusCache  map[int64]ServerBinInfo
	liveSetupMu     sync.Mutex
	liveSetupJobs   map[int64]*ServerLiveSetupJob
	srvReplaceMu    sync.Mutex
	srvReplaceJobs  map[int64]*ServerReplaceJob
	probeAllMu      sync.Mutex
	probeAllBusy    bool
	probeAllLast    time.Time
	tunLiveRunMu    sync.Mutex
	tunLiveRunning  bool
	tunLiveSrvMu    sync.Mutex
	tunLiveSrvBusy  map[int64]bool
	tunTrafficMu    sync.Mutex
	tunTrafficCache map[int64]tunTrafficSample
	tunLiveCacheMu  sync.RWMutex
	tunLiveCache    map[int64]tunnelLivePing
	tunLiveCacheAt  map[int64]time.Time
	tunFailStreak   map[int64]int
	tunFailLastAt   map[int64]time.Time
	tunOKStreak     map[int64]int
	peerCodeCacheMu   sync.RWMutex
	peerCodeCache     map[int64]string
	peerCodeCacheAt   time.Time
	peerCodeMissAt    time.Time
	outboundMu        sync.RWMutex
	outboundCfgCache  *outboundConfig
	probeStateMu      sync.Mutex
	probeInFlight     map[int64]*probeFlight
	lastFullProbeAt   map[int64]time.Time
	toolsProbeAt      map[int64]time.Time
	peerHeartbeatAt   map[int64]time.Time
	peerOfflineTryAt  map[int64]time.Time
	peerHostKeyTryAt  map[int64]time.Time
	srvFailStreak     map[int64]int
	srvFailLastAt     map[int64]time.Time
	srvOKStreak       map[int64]int
	tunHealerMu       sync.Mutex
	tunHealerLast      map[int64]time.Time
	tunHealerPeriodic  map[int64]time.Time
	tunMaintGrace      map[int64]time.Time
	tunHealerInFlight  map[int64]bool
	tunAlertDown      map[int64]bool
	tunAlertLast      map[int64]time.Time
	tunWdDownStreak   map[int64]int
	tunWdOKStreak     map[int64]int
	tunHealerLog      []TunnelHealEvent
	tunDeletingMu     sync.RWMutex
	tunDeleting       map[int64]bool
	srvSpeedJobsMu    sync.Mutex
	srvSpeedJobs      map[int64]*srvSpeedJob
	protoTestMu       sync.Mutex
	protoTestSeq      int64
	protoTestSess     map[string]*protoTestSession
	smartMu           sync.Mutex
	smartJob          SmartTunnelJob
	smartStop         bool
	msmartSingleMu    sync.Mutex
	msmartSingleSeq   int64
	msmartSingleSess  map[string]*msmartSingleSession
	certJobMu         sync.Mutex
	certJobCur        *certIssueJob
	agentPinMu        sync.Mutex
	shutdownMu        sync.Mutex
	shutdownFn        func()
	beforeRestoreMu   sync.Mutex
	beforeRestoreFn   func()
	restoreMu         sync.Mutex
	liveMu            sync.Mutex
	live              *liveHub
	iranUnreachMu     sync.Mutex
	iranUnreach       map[int64]int
}

func New(store *db.Store, currentPort string) *Handler {
	h := &Handler{
		store:         store,
		currentPort:   currentPort,
		limiter:       newLimiter(),
		stopCh:        make(chan struct{}),
		tgRT:          newTgRuntime(),
		benchJob:      BenchJob{Logs: []string{}, Results: []BenchResult{}},
		monInFlight:      map[int64]bool{},
		monSSLAlerted:    map[int64]time.Time{},
		monLatAlerted:    map[int64]time.Time{},
		monDownLastAlert: map[int64]int64{},
		monOKStreak:      map[int64]int{},
		lic:             license.NewClient(store),
		binStatusCache:  map[int64]ServerBinInfo{},
		liveSetupJobs:   map[int64]*ServerLiveSetupJob{},
		srvReplaceJobs:  map[int64]*ServerReplaceJob{},
		tunLiveSrvBusy:  map[int64]bool{},
		tunTrafficCache: map[int64]tunTrafficSample{},
		tunLiveCache:      map[int64]tunnelLivePing{},
		tunLiveCacheAt:    map[int64]time.Time{},
		tunFailStreak:     map[int64]int{},
		tunFailLastAt:     map[int64]time.Time{},
		tunOKStreak:       map[int64]int{},
		peerCodeCache:     map[int64]string{},
		probeInFlight:     map[int64]*probeFlight{},
		lastFullProbeAt:   map[int64]time.Time{},
		toolsProbeAt:      map[int64]time.Time{},
		peerHeartbeatAt:   map[int64]time.Time{},
		peerOfflineTryAt:  map[int64]time.Time{},
		peerHostKeyTryAt:  map[int64]time.Time{},
		srvFailStreak:     map[int64]int{},
		srvFailLastAt:     map[int64]time.Time{},
		srvOKStreak:       map[int64]int{},
		tunHealerLast:      map[int64]time.Time{},
		tunHealerPeriodic:  map[int64]time.Time{},
		tunMaintGrace:      map[int64]time.Time{},
		tunHealerInFlight:  map[int64]bool{},
		tunAlertDown:       map[int64]bool{},
		tunAlertLast:       map[int64]time.Time{},
		tunWdDownStreak:    map[int64]int{},
		tunWdOKStreak:      map[int64]int{},
		tunDeleting:        map[int64]bool{},
		srvSpeedJobs:       map[int64]*srvSpeedJob{},
		protoTestSess:      map[string]*protoTestSession{},
		msmartSingleSess:   map[string]*msmartSingleSession{},
		iranUnreach:        map[int64]int{},
		smartJob:           SmartTunnelJob{Candidates: []string{}, Results: []BenchResult{}},
	}
	h.loadAgentCertPins()
	return h
}

func (h *Handler) markTunnelDeleting(id int64, active bool) {
	if h == nil || id <= 0 {
		return
	}
	h.tunDeletingMu.Lock()
	if h.tunDeleting == nil {
		h.tunDeleting = map[int64]bool{}
	}
	if active {
		h.tunDeleting[id] = true
	} else {
		delete(h.tunDeleting, id)
	}
	h.tunDeletingMu.Unlock()
}

func (h *Handler) isTunnelDeleting(id int64) bool {
	if h == nil || id <= 0 {
		return false
	}
	h.tunDeletingMu.RLock()
	v := h.tunDeleting[id]
	h.tunDeletingMu.RUnlock()
	return v
}

func (h *Handler) isServerReplacing(serverID int64) bool {
	if h == nil || serverID <= 0 {
		return false
	}
	h.srvReplaceMu.Lock()
	j := h.srvReplaceJobs[serverID]
	running := j != nil && j.Running
	h.srvReplaceMu.Unlock()
	return running
}


func (h *Handler) panelInstanceID() string {
	if h == nil || h.store == nil {
		return ""
	}
	pid := strings.TrimSpace(h.store.GetSetting("panel_instance_id"))
	if pid != "" {
		rememberMPulsePanelID(pid)
		return pid
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	pid = "mcp-" + hex.EncodeToString(b)
	_ = h.store.SetSetting("panel_instance_id", pid)
	rememberMPulsePanelID(pid)
	return pid
}

func (h *Handler) Stop() {
	if h.stopCh == nil {
		return
	}
	h.stopOnce.Do(func() { close(h.stopCh) })
}

func (h *Handler) isStopped() bool {
	if h.stopCh == nil {
		return false
	}
	select {
	case <-h.stopCh:
		return true
	default:
		return false
	}
}

func (h *Handler) Store() *db.Store { return h.store }

func (h *Handler) VerifyToken(token string) (string, bool) { return h.verifyToken(token) }

func (h *Handler) MakeToken(username string) string { return h.makeToken(username) }

func randomPath() string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return "mc_" + hex.EncodeToString(b)
}

// ---------------------------------------------------------------------------
// Login throttling
// ---------------------------------------------------------------------------

type attempt struct {
	fails int
	until time.Time
	seen  time.Time
}

type limiter struct {
	mu sync.Mutex
	m  map[string]*attempt
}

func newLimiter() *limiter {
	return &limiter{m: map[string]*attempt{}}
}

func (l *limiter) wait(ip string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.m[ip]
	if a == nil {
		return 0
	}
	if d := time.Until(a.until); d > 0 {
		return d
	}
	return 0
}

func (l *limiter) fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if len(l.m) > 5000 {
		for k, v := range l.m {
			if now.Sub(v.seen) > time.Hour {
				delete(l.m, k)
			}
		}
		if len(l.m) > 5000 {
			for k := range l.m {
				delete(l.m, k)
				if len(l.m) <= 4000 {
					break
				}
			}
		}
	}
	a := l.m[ip]
	if a == nil {
		a = &attempt{}
		l.m[ip] = a
	} else if !a.seen.IsZero() && now.Sub(a.seen) > 30*time.Minute && now.After(a.until) {
		a.fails = 0
	}
	a.fails++
	if a.fails > 30 {
		a.fails = 30
	}
	a.seen = now
	if a.fails >= 5 {
		d := (30 * time.Second) << uint(a.fails-5)
		if d <= 0 || d > 15*time.Minute {
			d = 15 * time.Minute
		}
		a.until = now.Add(d)
	}
}

func (l *limiter) ok(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.m, ip)
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return proxiedClientIP(host, r.Header)
}

// ---------------------------------------------------------------------------
// Session tokens: HMAC-signed, expiring, bound to the current password
// ---------------------------------------------------------------------------

type claims struct {
	U string `json:"u"`
	E int64  `json:"e"`
	T string `json:"t"`
}

func (h *Handler) sign(payload string) string {
	mac := hmac.New(sha256.New, h.store.SignKey())
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

func (h *Handler) rolePasswordTag(username string) (string, bool) {
	if strings.HasPrefix(username, "tg:") {
		idStr := strings.TrimPrefix(username, "tg:")
		tgID, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil || tgID == 0 {
			return "", false
		}
		cfg := h.loadTelegramCfg()
		if !cfg.Enabled || strings.TrimSpace(cfg.BotToken) == "" || !parseAdminIDs(cfg.AdminIDs)[tgID] {
			return "", false
		}
		admTag, ok := h.store.PasswordTag(h.store.PrimaryAdminUsername())
		if !ok {
			return "", false
		}
		sum := sha256.Sum256([]byte(fmt.Sprintf("tg:%d:%s:%s", tgID, admTag, strings.TrimSpace(cfg.BotToken))))
		return hex.EncodeToString(sum[:8]), true
	}
	role := ""
	bareUser := ""
	switch {
	case strings.HasPrefix(username, "viewer:"):
		role = "viewer"
		bareUser = strings.TrimPrefix(username, "viewer:")
	case strings.HasPrefix(username, "operator:"):
		role = "operator"
		bareUser = strings.TrimPrefix(username, "operator:")
	default:
		return h.store.PasswordTag(username)
	}
	vc := h.loadViewerCfg()
	cfgRole := vc.Role
	if cfgRole != "operator" {
		cfgRole = "viewer"
	}
	if !vc.Enabled || vc.Password == "" || cfgRole != role {
		return "", false
	}
	if !strings.EqualFold(strings.TrimSpace(vc.Username), strings.TrimSpace(bareUser)) {
		return "", false
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%s:%d", cfgRole, strings.ToLower(strings.TrimSpace(vc.Username)), vc.Password, vc.TokenVersion)))
	return hex.EncodeToString(sum[:8]), true
}

func (h *Handler) makeToken(username string) string {
	tag, _ := h.rolePasswordTag(username)
	raw, _ := json.Marshal(claims{U: username, E: time.Now().Add(tokenTTL).Unix(), T: tag})
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return payload + "." + h.sign(payload)
}

func (h *Handler) verifyToken(token string) (string, bool) {
	parts := strings.SplitN(token, ".", 2)
	if len(parts) != 2 {
		return "", false
	}
	if !hmac.Equal([]byte(parts[1]), []byte(h.sign(parts[0]))) {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", false
	}
	var c claims
	if json.Unmarshal(raw, &c) != nil {
		return "", false
	}
	if c.E < time.Now().Unix() {
		return "", false
	}
	tag, ok := h.rolePasswordTag(c.U)
	if !ok || subtle.ConstantTimeCompare([]byte(tag), []byte(c.T)) != 1 {
		return "", false
	}
	return c.U, true
}

func (h *Handler) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var user string
		var ok bool
		if su, has := r.Context().Value(saasUserCtxKey{}).(string); has && su != "" {
			user, ok = su, true
		} else {
			authHdr := r.Header.Get("Authorization")
			token := strings.TrimPrefix(authHdr, "Bearer ")
			user, ok = h.verifyToken(token)
		}
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
			return
		}
		r.Header.Set("X-MC-User", user)
		if h.lic != nil && !strings.HasPrefix(r.URL.Path, "/api/license/") && r.URL.Path != "/api/logout" {
			if locked, lmsg := h.lic.IsLocked(); locked {
				writeJSON(w, http.StatusLocked, map[string]any{"ok": false, "locked": true, "error": lmsg})
				return
			}
		}
		if isRestrictedRole(user) && (r.Method == http.MethodGet || r.Method == http.MethodHead) && !restrictedGETAllowed(r.URL.Path) {
			fail(w, http.StatusForbidden, "admin privileges required to access sensitive data")
			return
		}
		if strings.HasPrefix(user, "viewer:") && r.Method != http.MethodGet && r.URL.Path != "/api/logout" && r.URL.Path != "/api/live/ticket" {
			fail(w, http.StatusForbidden, "read-only viewer account cannot modify resources")
			return
		}
		if strings.HasPrefix(user, "operator:") && r.Method != http.MethodGet && r.URL.Path != "/api/logout" && r.URL.Path != "/api/live/ticket" {
			p := r.URL.Path
			opAllowed := strings.HasSuffix(p, "/probe") || strings.HasSuffix(p, "/ping") ||
				(strings.HasPrefix(p, "/api/tunnels/") && strings.HasSuffix(p, "/action")) ||
				((strings.HasPrefix(p, "/api/servers/") || strings.HasPrefix(p, "/api/tunnels/")) && strings.HasSuffix(p, "/speedtest")) ||
				strings.HasSuffix(p, "/check") ||
				strings.HasSuffix(p, "/edge-scan")
			if !opAllowed {
				fail(w, http.StatusForbidden, "operator account can only probe, ping, or restart tunnels")
				return
			}
		}
		if r.Method != http.MethodGet && r.URL.Path != "/api/login" && r.URL.Path != "/api/logout" {
			h.logAudit(user, r.Method, r.URL.Path, "")
		}
		next(w, r)
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"ok": false, "error": msg})
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		fail(w, http.StatusBadRequest, "invalid json")
		return false
	}
	return true
}

func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		fail(w, http.StatusBadRequest, "invalid id")
		return 0, false
	}
	return id, true
}

func (h *Handler) serverWantsOutbound(srv *db.Server, cfg *outboundConfig) bool {
	if srv == nil {
		return false
	}
	if srv.UseOutbound {
		return true
	}
	isForeign := srv.Role == "foreign" || (srv.Role != "iran" && !strings.EqualFold(srv.CountryCode, "IR"))
	if isForeign && cfg != nil && cfg.Enabled && cfg.UseForeign {
		return true
	}
	return false
}

func (h *Handler) enrichServersOutbound(list []db.Server) {
	cfg := h.loadOutboundCfg()
	obActive := isOutboundActive()
	for i := range list {
		wants := h.serverWantsOutbound(&list[i], &cfg)
		list[i].OutboundConfigured = wants
		list[i].EffectiveOutbound = wants && obActive
	}
}

func (h *Handler) serverSocksProxy(srv *db.Server) string {
	if srv == nil || h.tenantMode {
		return ""
	}
	cfg := h.loadOutboundCfg()
	if h.serverWantsOutbound(srv, &cfg) && isOutboundActive() {
		return fmt.Sprintf("127.0.0.1:%d", outboundSocksPort)
	}
	return ""
}

func (h *Handler) targetOfSrv(srv *db.Server) sshclient.Target {
	t := targetOf(srv)
	t.SocksProxy = h.serverSocksProxy(srv)
	t.PublicOnly = h.tenantMode
	return t
}

func resolveServerPublicIPv4(probed, host, existing string) string {
	v := pickServerPublicIPv4(probed, host, existing)
	if isPublicIPv4Addr(v) {
		return v
	}
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if h != "" && net.ParseIP(h) == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if ips, err := net.DefaultResolver.LookupIPAddr(ctx, h); err == nil {
			for _, a := range ips {
				if ip4 := a.IP.To4(); ip4 != nil && isPublicIPv4Addr(ip4.String()) {
					return ip4.String()
				}
			}
		}
	}
	return v
}

func targetOf(srv *db.Server) sshclient.Target {
	return sshclient.Target{
		Host:     srv.Host,
		Port:     srv.Port,
		User:     srv.Username,
		Secret:   srv.Password,
		AuthType: srv.AuthType,
		KnownKey: srv.HostKey,
	}
}

// applyProbe stores the probe outcome and pins the host key on first successful contact.
// measureReversePing measures RTT from the remote server BACK to the Master server IP.
func (h *Handler) measureReversePing(srv *db.Server) string {
	if srv == nil {
		return ""
	}
	masterIP := strings.TrimSpace(h.masterPublicIP())
	if masterIP == "" || masterIP == "N/A" || strings.EqualFold(masterIP, strings.TrimSpace(srv.Host)) {
		return ""
	}
	panelPort := strings.TrimSpace(h.store.GetSettings().PanelPort)
	if panelPort == "" {
		panelPort = h.currentPort
	}
	if panelPort == "" {
		panelPort = "2053"
	}
	cmd := fmt.Sprintf(`P=$(ping -c 1 -W 2 %s 2>/dev/null | sed -n 's/.*time=\([0-9.]*\).*/\1/p' | head -n1)
if [ -n "$P" ]; then echo "${P} ms"; exit 0; fi
if command -v python3 >/dev/null 2>&1; then
  python3 -c 'import socket,time; t=time.monotonic(); s=socket.create_connection((%q,%s),2.5); s.close(); print(f"{(time.monotonic()-t)*1000:.1f} ms")' 2>/dev/null || echo "N/A"
else
  echo "N/A"
fi`, sshclient.ShQuote(masterIP), masterIP, panelPort)
	res := h.runOnServer(srv, cmd, 6*time.Second)
	if res.Err != nil {
		return "N/A"
	}
	lines := strings.Split(strings.TrimSpace(res.Output), "\n")
	if len(lines) == 0 {
		return "N/A"
	}
	last := strings.TrimSpace(lines[len(lines)-1])
	if last == "" {
		return "N/A"
	}
	return last
}

func (h *Handler) handleResolveIPv6(w http.ResponseWriter, r *http.Request) {
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	if host == "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ipv6": ""})
		return
	}
	// 1) If user typed an IPv6 literal directly
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ipv6": ip.String()})
		return
	}
	// 2) Check if we already have this host in our servers DB with a known IPv6
	if list, err := h.store.ListServers(); err == nil {
		for _, s := range list {
			if (strings.EqualFold(s.Host, host) || strings.EqualFold(s.IPv4, host)) && s.IPv6 != "" && s.IPv6 != "N/A" {
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ipv6": s.IPv6})
				return
			}
		}
	}
	// 3) DNS lookup: if domain -> AAAA; if IPv4 -> reverse PTR -> AAAA
	ctx, cancel := context.WithTimeout(r.Context(), 2500*time.Millisecond)
	defer cancel()
	found := ""
	if net.ParseIP(host) == nil {
		if ips, err := net.DefaultResolver.LookupIP(ctx, "ip6", host); err == nil && len(ips) > 0 {
			found = ips[0].String()
		}
	} else {
		if ptrs, err := net.DefaultResolver.LookupAddr(ctx, host); err == nil {
			for _, ptr := range ptrs {
				ptr = strings.TrimSuffix(ptr, ".")
				if ips, e2 := net.DefaultResolver.LookupIP(ctx, "ip6", ptr); e2 == nil && len(ips) > 0 {
					found = ips[0].String()
					break
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ipv6": found})
}


func (h *Handler) handleGetNavTabs(w http.ResponseWriter, r *http.Request) {
	raw := h.store.GetSetting("ui_nav_tabs_json")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "tabs_json": raw})
}

func (h *Handler) handleSaveNavTabs(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TabsJSON string `json:"tabs_json"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if err := h.store.SetSetting("ui_nav_tabs_json", req.TabsJSON); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) handleGetUIMode(w http.ResponseWriter, r *http.Request) {
	mode := strings.ToLower(strings.TrimSpace(h.store.GetSetting("ui_mode")))
	if mode == "advanced_v2" || mode == "advanced_2" {
		mode = "advanced"
	}
	if mode != "simple" && mode != "advanced" && mode != "test" {
		mode = "advanced"
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "mode": mode})
}

func (h *Handler) handleSaveUIMode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode string `json:"mode"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "advanced_v2" || mode == "advanced_2" {
		mode = "advanced"
	}
	if mode != "simple" && mode != "advanced" && mode != "test" {
		fail(w, http.StatusBadRequest, "mode must be 'simple', 'advanced', or 'test'")
		return
	}
	if err := h.store.SetSetting("ui_mode", mode); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "mc_ui_mode",
		Value:    mode,
		Path:     "/",
		MaxAge:   31536000,
		SameSite: http.SameSiteLaxMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "mode": mode})
}

func (h *Handler) handleGetTabPrefs(w http.ResponseWriter, r *http.Request) {
	raw := h.store.GetSetting("ui_tab_prefs_json")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "prefs_json": raw})
}

func (h *Handler) handleSaveTabPrefs(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PrefsJSON string `json:"prefs_json"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if err := h.store.SetSetting("ui_tab_prefs_json", req.PrefsJSON); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) handleGetServerGroups(w http.ResponseWriter, r *http.Request) {
	raw := h.store.GetSetting("ui_server_groups_json")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "groups_json": raw})
}

func (h *Handler) handleSaveServerGroups(w http.ResponseWriter, r *http.Request) {
	var req struct {
		GroupsJSON string `json:"groups_json"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if len(req.GroupsJSON) > 65536 {
		fail(w, http.StatusBadRequest, "server groups payload too large")
		return
	}
	if err := h.store.SetSetting("ui_server_groups_json", req.GroupsJSON); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) handleGetUITheme(w http.ResponseWriter, r *http.Request) {
	raw := h.store.GetSetting("ui_theme_json")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "theme_json": raw})
}

func (h *Handler) handleSaveUITheme(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ThemeJSON string `json:"theme_json"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if len(req.ThemeJSON) > 65536 {
		fail(w, http.StatusBadRequest, "theme payload too large")
		return
	}
	if err := h.store.SetSetting("ui_theme_json", req.ThemeJSON); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) handleIranReachabilityCheck(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	targetSrv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	all, err := h.store.ListServers()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	var iranNodes []db.Server
	for _, s := range all {
		if s.ID == targetSrv.ID {
			continue
		}
		if s.Role == "iran" || strings.EqualFold(s.CountryCode, "IR") {
			iranNodes = append(iranNodes, s)
		}
	}
	type checkRow struct {
		IranID     int64  `json:"iran_id"`
		IranName   string `json:"iran_name"`
		IranHost   string `json:"iran_host"`
		Datacenter string `json:"datacenter"`
		Reachable  bool   `json:"reachable"`
		PingMs     string `json:"ping_ms"`
		TCPStatus  string `json:"tcp_status"`
	}
	results := make([]checkRow, len(iranNodes))
	checkPort := targetSrv.Port
	if checkPort <= 0 {
		checkPort = 22
	}
	cmd := fmt.Sprintf(`P=$(ping -c 2 -W 2 %s 2>/dev/null | sed -n 's/.*time=\([0-9.]*\).*/\1/p' | tail -n1)
[ -z "$P" ] && P="N/A" || P="${P} ms"
T="BLOCKED"
if timeout 3 bash -c "cat < /dev/null > /dev/tcp/%s/%d" 2>/dev/null; then T="OPEN"; fi
echo "${P}|${T}"`, sshclient.ShQuote(targetSrv.Host), targetSrv.Host, checkPort)

	var wg sync.WaitGroup
	for idx, ir := range iranNodes {
		wg.Add(1)
		go func(i int, node db.Server) {
			defer wg.Done()
			row := checkRow{
				IranID: node.ID, IranName: node.Name, IranHost: node.Host,
				Datacenter: node.Datacenter, PingMs: "N/A", TCPStatus: "OFFLINE",
			}
			full, e := h.store.GetServerWithSecret(node.ID)
			if e != nil {
				results[i] = row
				return
			}
			res := h.runOnServer(full, cmd, 10*time.Second)
			if res.Err == nil {
				lines := strings.Split(strings.TrimSpace(res.Output), "\n")
				if len(lines) > 0 {
					parts := strings.SplitN(strings.TrimSpace(lines[len(lines)-1]), "|", 2)
					if len(parts) == 2 {
						row.PingMs = strings.TrimSpace(parts[0])
						row.TCPStatus = strings.TrimSpace(parts[1])
						row.Reachable = (row.PingMs != "N/A" || row.TCPStatus == "OPEN")
					}
				}
			}
			results[i] = row
		}(idx, ir)
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"target_name": targetSrv.Name,
		"target_host": targetSrv.Host,
		"check_port":  checkPort,
		"results":     results,
	})
}

func (h *Handler) applyProbe(srv *db.Server, p sshclient.ProbeResult) {
	h.applyProbeOpts(srv, p, true)
}

func (h *Handler) applyProbeOpts(srv *db.Server, p sshclient.ProbeResult, immediate bool) {
	now := time.Now()
	h.probeStateMu.Lock()
	if h.srvFailStreak == nil {
		h.srvFailStreak = map[int64]int{}
	}
	if h.srvFailLastAt == nil {
		h.srvFailLastAt = map[int64]time.Time{}
	}
	if h.srvOKStreak == nil {
		h.srvOKStreak = map[int64]int{}
	}
	status := "offline"
	scheduleFastConfirm := false
	if p.Online {
		h.srvFailStreak[srv.ID] = 0
		delete(h.srvFailLastAt, srv.ID)
		h.srvOKStreak[srv.ID]++
		status = "online"
	} else {
		h.srvOKStreak[srv.ID] = 0
		if !immediate && srv.AuthMode == "peer" {
			if hbAt, ok := h.peerHeartbeatAt[srv.ID]; ok && !hbAt.IsZero() && now.Sub(hbAt) < 20*time.Second && srv.Status == "online" {
				// Fresh Agent heartbeat received within 20s (agent pushes every 10s): ignore inbound firewall/NAT probe timeout
				h.probeStateMu.Unlock()
				return
			}
		}
		hostKeyChanged := strings.Contains(p.Error, "HOST KEY CHANGED")
		if lastFail, ok := h.srvFailLastAt[srv.ID]; !ok || now.Sub(lastFail) >= 2*time.Second || h.srvFailStreak[srv.ID] == 0 {
			h.srvFailStreak[srv.ID]++
			h.srvFailLastAt[srv.ID] = now
		}
		if !immediate && !hostKeyChanged && srv.Status == "online" && h.srvFailStreak[srv.ID] < 2 {
			// Fast 2-strike anti-flap: verify immediately in 2.5s instead of waiting 30s-5m!
			scheduleFastConfirm = true
			h.probeStateMu.Unlock()
			if scheduleFastConfirm {
				go func(sid int64) {
					select {
					case <-h.stopCh:
						return
					case <-time.After(2500 * time.Millisecond):
					}
					if !h.isStopped() {
						_, _ = h.probeServerBg(sid)
					}
				}(srv.ID)
			}
			return
		}
	}
	h.probeStateMu.Unlock()
	socksPx := h.serverSocksProxy(srv)
	var pingMs, obPingMs, revPingMs string
	if p.Online {
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			pingMs = sshclient.MeasurePingSmart(srv.Host, srv.Port, srv.AgentPort, "")
		}()
		if socksPx != "" {
			if p.PingMs != "" {
				obPingMs = p.PingMs
			} else {
				wg.Add(1)
				go func() {
					defer wg.Done()
					obPingMs = sshclient.MeasureOutboundPing(srv.Host, srv.Port, srv.AgentPort, srv.PeerCode, socksPx)
				}()
			}
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			revPingMs = h.measureReversePing(srv)
		}()
		wg.Wait()
	} else {
		pingMs = "N/A"
		if socksPx != "" {
			obPingMs = "N/A"
		}
		p.CPU = "---"
		p.RAM = "---"
		p.Uptime = "---"
		p.NetRx = "0 B/s"
		p.NetTx = "0 B/s"
	}
	ipv4 := resolveServerPublicIPv4(p.IPv4, srv.Host, srv.IPv4)
	if ipv4 == "" {
		ipv4 = srv.IPv4
	}
	ipv6 := p.IPv6
	if ipv6 == "" {
		ipv6 = srv.IPv6
	}
	tools := p.InstalledTools
	if tools == "" {
		tools = srv.InstalledTools
	}
	coreVer := p.CoreVersion
	if coreVer == "" {
		coreVer = srv.CoreVersion
	}
	_ = h.store.UpdateServerRuntime(srv.ID, status, p.CPU, p.RAM, p.Uptime, ipv4, ipv6, p.NetRx, p.NetTx, tools, pingMs, p.CoreInstalled, coreVer, p.Error)
	_ = h.store.UpdateServerPings(srv.ID, pingMs, obPingMs, revPingMs)
	if srv.HostKey == "" && p.HostKey != "" && p.Online {
		_ = h.store.SetHostKey(srv.ID, p.HostKey)
	}
	h.broadcastLive("servers")
	if status == "offline" {
		h.markServerTunnelsOffline(srv.ID, srv.Name)
	}
}

func (h *Handler) applyHeartbeat(srv *db.Server, p sshclient.ProbeResult) {
	now := time.Now()
	status := "online"
	h.probeStateMu.Lock()
	if h.peerHeartbeatAt == nil {
		h.peerHeartbeatAt = map[int64]time.Time{}
	}
	if h.srvFailStreak == nil {
		h.srvFailStreak = map[int64]int{}
	}
	if h.srvFailLastAt == nil {
		h.srvFailLastAt = map[int64]time.Time{}
	}
	if h.srvOKStreak == nil {
		h.srvOKStreak = map[int64]int{}
	}
	h.peerHeartbeatAt[srv.ID] = now
	h.srvFailStreak[srv.ID] = 0
	delete(h.srvFailLastAt, srv.ID)
	h.srvOKStreak[srv.ID]++
	h.probeStateMu.Unlock()

	ipv4 := resolveServerPublicIPv4(p.IPv4, srv.Host, srv.IPv4)
	if ipv4 == "" {
		ipv4 = srv.IPv4
	}
	ipv6 := p.IPv6
	if ipv6 == "" {
		ipv6 = srv.IPv6
	}
	tools := p.InstalledTools
	if tools == "" {
		tools = srv.InstalledTools
	}
	coreVer := p.CoreVersion
	if coreVer == "" || (srv.CoreVersion != "" && strings.HasPrefix(strings.ToLower(coreVer), "agent-")) {
		coreVer = srv.CoreVersion
	}
	pingMs := srv.PingMs
	if pingMs == "" || pingMs == "N/A" {
		pingMs = p.PingMs
	}
	_ = h.store.UpdateServerRuntime(srv.ID, status, p.CPU, p.RAM, p.Uptime, ipv4, ipv6, p.NetRx, p.NetTx, tools, pingMs, p.CoreInstalled, coreVer, "")
	h.broadcastLive("servers")
}

func (h *Handler) probeServerFresh(id int64) (*sshclient.ProbeResult, error) {
	h.probeStateMu.Lock()
	fl := h.probeInFlight[id]
	h.probeStateMu.Unlock()
	if fl != nil {
		<-fl.done
	}
	return h.probeServer(id)
}

func (h *Handler) probeServer(id int64) (*sshclient.ProbeResult, error) {
	return h.probeServerOpts(id, true)
}

func (h *Handler) probeServerBg(id int64) (*sshclient.ProbeResult, error) {
	return h.probeServerOpts(id, false)
}

func (h *Handler) probeServerOpts(id int64, immediate bool) (*sshclient.ProbeResult, error) {
	h.probeStateMu.Lock()
	if h.probeInFlight == nil {
		h.probeInFlight = map[int64]*probeFlight{}
	}
	if fl, ok := h.probeInFlight[id]; ok {
		h.probeStateMu.Unlock()
		<-fl.done
		if fl.res != nil {
			cp := *fl.res
			return &cp, fl.err
		}
		return nil, fl.err
	}
	fl := &probeFlight{done: make(chan struct{})}
	h.probeInFlight[id] = fl
	h.probeStateMu.Unlock()
	defer func() {
		h.probeStateMu.Lock()
		delete(h.probeInFlight, id)
		if h.lastFullProbeAt == nil {
			h.lastFullProbeAt = map[int64]time.Time{}
		}
		h.lastFullProbeAt[id] = time.Now()
		h.probeStateMu.Unlock()
		close(fl.done)
	}()

	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fl.err = err
		return nil, err
	}
	var p sshclient.ProbeResult
	if srv.AuthMode == "peer" && srv.PeerCode != "" {
		px := h.serverSocksProxy(srv)
		p = sshclient.ProbePeer(srv.Host, srv.AgentPort, srv.PeerCode, px)
		if !p.Online && srv.HostKey != "" {
			// Peer Agent is unreachable: check SSH host key without attempting authentication
			// (avoids empty-password SSH auth attempts that trigger Fail2Ban), throttled to once per 5m.
			h.probeStateMu.Lock()
			canCheckHK := time.Since(h.peerHostKeyTryAt[id]) >= 5*time.Minute
			if canCheckHK {
				h.peerHostKeyTryAt[id] = time.Now()
			}
			h.probeStateMu.Unlock()
			if canCheckHK {
				if fp, ferr := sshclient.FetchHostKey(srv.Host, srv.Port, px, 5*time.Second); ferr == nil && fp != "" && fp != srv.HostKey {
					p.Error = sshclient.ErrHostKeyChanged.Error()
				}
			}
		}
		if p.Online && p.InstalledTools == "" {
			h.probeStateMu.Lock()
			needToolsProbe := srv.InstalledTools == "" || time.Since(h.toolsProbeAt[id]) >= 15*time.Minute
			if needToolsProbe {
				h.toolsProbeAt[id] = time.Now()
			}
			h.probeStateMu.Unlock()
			if needToolsProbe {
				tr := sshclient.PeerExec(srv.Host, srv.AgentPort, srv.PeerCode, sshclient.ToolsVersionProbeScript, 8*time.Second, px)
				if tr.Err == nil {
					for _, ln := range strings.Split(tr.Output, "\n") {
						ln = strings.TrimSpace(ln)
						if strings.HasPrefix(ln, "TOOLS|") {
							pts := strings.SplitN(ln, "|", 3)
							if len(pts) >= 2 {
								p.InstalledTools = strings.TrimSpace(pts[1])
							}
							if len(pts) >= 3 && strings.TrimSpace(pts[2]) != "" {
								p.CoreVersion = strings.TrimSpace(pts[2])
							}
						}
					}
				}
			}
		}
	} else {
		p = sshclient.Probe(h.targetOfSrv(srv))
	}
	h.applyProbeOpts(srv, p, immediate)
	cp := p
	fl.res = &cp
	return &p, nil
}

func (h *Handler) probeAll() {
	h.probeAllOpts(false)
}

func (h *Handler) probeAllOpts(skipFreshHeartbeat bool) {
	h.probeAllMu.Lock()
	if h.probeAllBusy || time.Since(h.probeAllLast) < 4*time.Second {
		h.probeAllMu.Unlock()
		return
	}
	h.probeAllBusy = true
	h.probeAllMu.Unlock()
	defer func() {
		h.probeAllMu.Lock()
		h.probeAllBusy = false
		h.probeAllLast = time.Now()
		h.probeAllMu.Unlock()
	}()

	list, err := h.store.ListServers()
	if err != nil {
		return
	}
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for _, item := range list {
		if skipFreshHeartbeat && item.AuthMode == "peer" && item.Status == "online" && item.PingMs != "" && item.PingMs != "N/A" && item.InstalledTools != "" {
			h.probeStateMu.Lock()
			hbAt := h.peerHeartbeatAt[item.ID]
			fullAt := h.lastFullProbeAt[item.ID]
			h.probeStateMu.Unlock()
			if !hbAt.IsZero() && time.Since(hbAt) < 18*time.Second && !fullAt.IsZero() && time.Since(fullAt) < 2*time.Minute {
				continue
			}
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(id int64) {
			defer wg.Done()
			defer func() { <-sem }()
			_, _ = h.probeServerOpts(id, !skipFreshHeartbeat)
		}(item.ID)
	}
	wg.Wait()
}

// StartAutoProbe keeps every server's online/offline status and live telemetry continuously fresh (~10-15s).
func (h *Handler) StartAutoProbe() {
	// Note: legacy autoPurgeLegacyGostRealm disabled to guarantee active GOST/Realm tunnels are never interrupted.
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[auto-probe] panic recovered: %v", r)
			}
		}()
		select {
		case <-h.stopCh:
			return
		case <-time.After(3 * time.Second):
		}
		if h.isStopped() {
			return
		}
		h.probeAllOpts(true)
		last := time.Now()
		ticker := time.NewTicker(5 * time.Second)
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
			iv := h.store.GetSettings().ProbeInterval
			period := 12 * time.Second
			if iv > 0 {
				period = time.Duration(iv) * time.Minute
			}
			if time.Since(last) >= period {
				last = time.Now()
				h.probeAllOpts(true)
				continue
			}
			// Fast liveness sweep every 5s:
			// - Online Peer nodes whose 10s heartbeat went silent (>=18s) -> probe immediately!
			// - Online SSH nodes not probed in >=15s (even when ProbeInterval > 0) -> probe!
			// - Offline nodes (Peer or SSH) -> retry every 15s for fast reboot recovery!
			if list, err := h.store.ListServers(); err == nil {
				sem := make(chan struct{}, 5)
				var wg sync.WaitGroup
				now := time.Now()
				for _, item := range list {
					h.probeStateMu.Lock()
					hbAt := h.peerHeartbeatAt[item.ID]
					fullAt := h.lastFullProbeAt[item.ID]
					offAt := h.peerOfflineTryAt[item.ID]
					needProbe := false
					if item.Status != "online" {
						if now.Sub(offAt) >= 15*time.Second && now.Sub(fullAt) >= 12*time.Second {
							h.peerOfflineTryAt[item.ID] = now
							needProbe = true
						}
					} else if item.AuthMode == "peer" {
						// Agent pushes heartbeat every 10s; if silent >=18s, actively probe it now!
						if (hbAt.IsZero() || now.Sub(hbAt) >= 18*time.Second) && now.Sub(fullAt) >= 10*time.Second {
							needProbe = true
						}
					} else {
						if now.Sub(fullAt) >= 15*time.Second {
							needProbe = true
						}
					}
					h.probeStateMu.Unlock()
					if !needProbe {
						continue
					}
					wg.Add(1)
					sem <- struct{}{}
					go func(id int64) {
						defer wg.Done()
						defer func() { <-sem }()
						_, _ = h.probeServerBg(id)
					}(item.ID)
				}
				wg.Wait()
			}
		}
	}()
}

func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/setup/status", h.handleSetupStatus)
	mux.HandleFunc("POST /api/setup/complete", h.handleSetupComplete)
	mux.HandleFunc("POST /api/setup/inspect-backup", h.handleSetupInspectBackup)
	mux.HandleFunc("POST /api/setup/restore", h.handleSetupRestore)
	mux.HandleFunc("POST /api/login", h.handleLogin)
	mux.HandleFunc("POST /api/miniapp/auth", h.handleMiniAppAuth)
	mux.HandleFunc("POST /api/logout", h.auth(h.handleLogout))
	mux.HandleFunc("GET /api/local/stats", h.auth(h.handleLocalStats))
	mux.HandleFunc("GET /api/local/logs", h.auth(h.handleLocalLogs))
	mux.HandleFunc("POST /api/local/speedtest", h.auth(h.handleLocalSpeedtest))
	mux.HandleFunc("GET /api/local/tweak/status", h.auth(h.handleLocalTweakStatus))
	mux.HandleFunc("POST /api/local/tweak", h.auth(h.handleLocalTweak))
	mux.HandleFunc("POST /api/local/clean-cache", h.auth(h.handleLocalCleanCache))
	mux.HandleFunc("POST /api/local/restart", h.auth(h.handleLocalRestart))
	mux.HandleFunc("GET /api/backup/db", h.auth(h.handleBackupDB))
	mux.HandleFunc("POST /api/backup/dl-ticket", h.auth(h.handleBackupDLTicket))
	mux.HandleFunc("GET /api/backup/download", h.handleBackupDownloadGet)
	mux.HandleFunc("GET /api/backup/passphrase", h.auth(h.handleBackupPassphrase))
	mux.HandleFunc("POST /api/backup/passphrase", h.auth(h.handleBackupPassphrase))
	mux.HandleFunc("POST /api/backup/restore", h.auth(h.handleRestoreDB))
	mux.HandleFunc("POST /api/backup/inspect", h.auth(h.handleInspectBackup))
	mux.HandleFunc("GET /api/servers", h.auth(h.handleListServers))
	mux.HandleFunc("POST /api/servers", h.auth(h.handleAddServer))
	mux.HandleFunc("POST /api/servers/test", h.auth(h.handleTestServer))
	mux.HandleFunc("PUT /api/servers/{id}", h.auth(h.handleUpdateServer))
	mux.HandleFunc("POST /api/servers/{id}/replace/live", h.auth(h.handleServerReplaceLiveStart))
	mux.HandleFunc("GET /api/servers/{id}/replace/live", h.auth(h.handleServerReplaceLiveStatus))
	mux.HandleFunc("DELETE /api/servers/{id}", h.auth(h.handleDeleteServer))
	mux.HandleFunc("POST /api/servers/{id}/probe", h.auth(h.handleProbeServer))
	mux.HandleFunc("POST /api/servers/{id}/geo", h.auth(h.handleRefreshServerGeo))
	mux.HandleFunc("POST /api/servers/{id}/ping", h.auth(h.handlePingServer))
	mux.HandleFunc("POST /api/servers/probe-all", h.auth(h.handleProbeAll))
	mux.HandleFunc("POST /api/servers/ping-all", h.auth(h.handlePingAllServers))
	mux.HandleFunc("GET /api/servers/resolve-ipv6", h.auth(h.handleResolveIPv6))
	mux.HandleFunc("POST /api/servers/{id}/iran-check", h.auth(h.handleIranReachabilityCheck))
	mux.HandleFunc("GET /api/ui/nav-tabs", h.auth(h.handleGetNavTabs))
	mux.HandleFunc("POST /api/ui/nav-tabs", h.auth(h.handleSaveNavTabs))
	mux.HandleFunc("GET /api/ui/tab-prefs", h.auth(h.handleGetTabPrefs))
	mux.HandleFunc("POST /api/ui/tab-prefs", h.auth(h.handleSaveTabPrefs))
	mux.HandleFunc("GET /api/ui/server-groups", h.auth(h.handleGetServerGroups))
	mux.HandleFunc("POST /api/ui/server-groups", h.auth(h.handleSaveServerGroups))
	mux.HandleFunc("GET /api/ui/theme", h.auth(h.handleGetUITheme))
	mux.HandleFunc("POST /api/ui/theme", h.auth(h.handleSaveUITheme))
	mux.HandleFunc("GET /api/ui/mode", h.auth(h.handleGetUIMode))
	mux.HandleFunc("POST /api/ui/mode", h.auth(h.handleSaveUIMode))
	mux.HandleFunc("POST /api/servers/{id}/pair", h.auth(h.handlePairPeer))
	mux.HandleFunc("POST /api/servers/{id}/outbound", h.auth(h.handleToggleServerOutbound))
	mux.HandleFunc("POST /api/servers/{id}/unpair", h.auth(h.handleUnpairPeer))
	mux.HandleFunc("POST /api/servers/{id}/agent/update", h.auth(h.handleUpdatePeerAgent))
	mux.HandleFunc("POST /api/servers/{id}/agent/rotate-key", h.auth(h.handleRotatePeerKey))
	mux.HandleFunc("POST /api/agents/canary-rollout", h.auth(h.handleCanaryAgentRollout))
	mux.HandleFunc("POST /api/agents/sync-master-url", h.auth(h.handleSyncAgentsMasterURL))
	mux.HandleFunc("POST /api/servers/{id}/speedtest", h.auth(h.handleServerSpeedtest))
	mux.HandleFunc("GET /api/servers/{id}/speedtest", h.auth(h.handleServerSpeedtestStatus))
	mux.HandleFunc("POST /api/servers/{id}/service", h.auth(h.handleService))
	mux.HandleFunc("POST /api/servers/{id}/exec", h.auth(h.handleExec))
	mux.HandleFunc("POST /api/local/exec", h.auth(h.handleLocalExec))
	mux.HandleFunc("GET /api/servers/{id}/ws-term", h.handleServerWSTerm)
	mux.HandleFunc("GET /api/local/ws-term", h.handleLocalWSTerm)
	mux.HandleFunc("POST /api/ws-custom-ticket", h.auth(h.handleWSCustomTicket))
	mux.HandleFunc("GET /api/custom/ws-term", h.handleCustomWSTerm)
	mux.HandleFunc("POST /api/ws-ticket", h.auth(h.handleWSTicket))
	mux.HandleFunc("POST /api/ws-term/close", h.auth(h.handleWSTermClose))
	mux.HandleFunc("POST /api/live/ticket", h.auth(h.handleLiveTicket))
	mux.HandleFunc("GET /api/live/events", h.handleLiveEvents)
	mux.HandleFunc("POST /api/local/files", h.auth(h.handleLocalFiles))
	mux.HandleFunc("GET /api/local/files/download", h.auth(h.handleLocalFileDownload))
	mux.HandleFunc("POST /api/local/files/upload", h.auth(h.handleLocalFileUpload))
	mux.HandleFunc("POST /api/sftp/ops", h.auth(h.handleSFTPOps))
	mux.HandleFunc("POST /api/sftp/upload", h.auth(h.handleSFTPUpload))
	mux.HandleFunc("POST /api/sftp/download", h.auth(h.handleSFTPDownloadPost))
	mux.HandleFunc("POST /api/sftp/dl-ticket", h.auth(h.handleSFTPDLTicket))
	mux.HandleFunc("GET /api/sftp/download", h.handleSFTPDownloadGet)
	mux.HandleFunc("POST /api/sftp/transfer", h.auth(h.handleSFTPTransfer))
	mux.HandleFunc("POST /api/servers/{id}/hostkey/reset", h.auth(h.handleResetHostKey))
	mux.HandleFunc("GET /api/settings", h.auth(h.handleGetSettings))
	mux.HandleFunc("POST /api/settings", h.auth(h.handleSaveSettings))
	mux.HandleFunc("POST /api/password", h.auth(h.handleChangePassword))
	mux.HandleFunc("POST /api/settings/address", h.auth(h.handleSaveAddress))
	mux.HandleFunc("POST /api/settings/security", h.auth(h.handleSaveSecurity))
	mux.HandleFunc("POST /api/settings/defaults", h.auth(h.handleSaveDefaults))
	mux.HandleFunc("GET /api/profiles/ssh", h.auth(h.handleListSSHProfiles))
	mux.HandleFunc("POST /api/profiles/ssh", h.auth(h.handleAddSSHProfile))
	mux.HandleFunc("DELETE /api/profiles/ssh/{id}", h.auth(h.handleDeleteSSHProfile))
	mux.HandleFunc("GET /api/profiles/ports", h.auth(h.handleListPortProfiles))
	mux.HandleFunc("POST /api/profiles/ports", h.auth(h.handleAddPortProfile))
	mux.HandleFunc("PUT /api/profiles/ssh/{id}", h.auth(h.handleUpdateSSHProfile))
	mux.HandleFunc("PUT /api/profiles/ports/{id}", h.auth(h.handleUpdatePortProfile))
	mux.HandleFunc("DELETE /api/profiles/ports/{id}", h.auth(h.handleDeletePortProfile))
	mux.HandleFunc("GET /api/settings/tls", h.auth(h.handleGetTLS))
	mux.HandleFunc("POST /api/settings/tls", h.auth(h.handleSaveTLS))
	mux.HandleFunc("POST /api/settings/tls/acme", h.auth(h.handleIssueACME))
	mux.HandleFunc("DELETE /api/settings/tls", h.auth(h.handleDeleteTLS))
	mux.HandleFunc("POST /api/settings/panel-name", h.auth(h.handleSavePanelName))
	// Hidden Owner-only Mirror Relay Pool & GitHub Self-Hosted Runner management
	mux.HandleFunc("GET /api/owner/mirror/config", h.auth(h.handleOwnerMirrorGetConfig))
	mux.HandleFunc("POST /api/owner/mirror/config", h.auth(h.handleOwnerMirrorSaveConfig))
	mux.HandleFunc("POST /api/owner/mirror/sync", h.auth(h.handleOwnerMirrorManualSync))
	mux.HandleFunc("GET /api/owner/mirror/sync/live", h.auth(h.handleOwnerMirrorLive))
	mux.HandleFunc("POST /api/owner/mirror/runner", h.auth(h.handleOwnerMirrorRunner))
	mux.HandleFunc("POST /api/owner/mirror/webhook", h.handleOwnerMirrorWebhook)
	mux.HandleFunc("GET /api/servers/{id}/tweak/status", h.auth(h.handleServerTweakStatus))
	mux.HandleFunc("POST /api/servers/{id}/tweak", h.auth(h.handleServerTweak))
	mux.HandleFunc("GET /api/servers/{id}/term-auth", h.auth(h.handleServerTermAuth))
	mux.HandleFunc("POST /api/servers/{id}/term-auth", h.auth(h.handleServerTermAuth))
	mux.HandleFunc("GET /api/servers/{id}/setup/status", h.auth(h.handleServerSetupStatus))
	mux.HandleFunc("POST /api/servers/{id}/setup/run", h.auth(h.handleServerSetupRun))
	mux.HandleFunc("POST /api/servers/{id}/setup/live", h.auth(h.handleServerSetupLiveStart))
	mux.HandleFunc("GET /api/servers/{id}/setup/live", h.auth(h.handleServerSetupLiveStatus))
	mux.HandleFunc("POST /api/servers/{id}/setup/live/control", h.auth(h.handleServerSetupLiveControl))
	mux.HandleFunc("POST /api/servers/{id}/rebuild-recover", h.auth(h.handleServerRebuildRecover))
	mux.HandleFunc("GET /api/servers/{id}/mcontrol/scan", h.auth(h.handleScanMControl))
	mux.HandleFunc("POST /api/servers/{id}/mcontrol/adopt", h.auth(h.handleAdoptMControl))
	mux.HandleFunc("POST /api/servers/{id}/mcontrol/delete", h.auth(h.handleDeleteDetectedMControl))
	mux.HandleFunc("PUT /api/tunnels/{id}", h.auth(h.handleUpdateTunnel))
	mux.HandleFunc("POST /api/tunnels/{id}/confirm", h.auth(h.handleConfirmTunnelUpdate))
	mux.HandleFunc("GET /api/tunnels/{id}/metrics", h.auth(h.handleTunnelMetrics))
	mux.HandleFunc("POST /api/tunnels/multihop", h.auth(h.handleCreateMultiHopTunnel))
	mux.HandleFunc("POST /api/tunnels/smart/start", h.auth(h.handleSmartTunnelStart))
	mux.HandleFunc("GET /api/tunnels/smart/status", h.auth(h.handleSmartTunnelStatus))
	mux.HandleFunc("POST /api/tunnels/smart/stop", h.auth(h.handleSmartTunnelStop))
	mux.HandleFunc("POST /api/tunnels/pair-ping", h.auth(h.handleTunnelPairPing))
	mux.HandleFunc("POST /api/tunnels/route-profile", h.auth(h.handleTunnelRouteProfile))
	mux.HandleFunc("POST /api/tunnels/msmart-test", h.auth(h.handleMSmartSingleTest))
	mux.HandleFunc("GET /api/tunnels/smart/autofailover", h.auth(h.handleSmartAutoFailoverList))
	mux.HandleFunc("POST /api/tunnels/smart/autofailover", h.auth(h.handleSmartAutoFailoverToggle))
	mux.HandleFunc("POST /api/files/copy-between", h.auth(h.handleCopyFileBetweenServers))
	mux.HandleFunc("POST /api/pro/edge-scan", h.auth(h.handleEdgeIPScan))
	mux.HandleFunc("POST /api/servers/{id}/fw/lock-master", h.auth(h.handleServerFirewallLockMaster))
	mux.HandleFunc("POST /api/fleet/exec", h.auth(h.handleFleetExec))
	mux.HandleFunc("GET /api/servers/{id}/ports", h.auth(h.handleServerPorts))
	mux.HandleFunc("POST /api/servers/{id}/ports/kill", h.auth(h.handleServerPortKill))
	mux.HandleFunc("POST /api/servers/{id}/firewall", h.auth(h.handleServerFirewall))
	mux.HandleFunc("POST /api/servers/{id}/firewall/confirm", h.auth(h.handleServerFirewallConfirm))
	mux.HandleFunc("GET /api/servers/{id}/services", h.auth(h.handleServerServices))
	mux.HandleFunc("POST /api/servers/{id}/services", h.auth(h.handleServerServices))
	mux.HandleFunc("GET /api/scheduler", h.auth(h.handleScheduler))
	mux.HandleFunc("POST /api/scheduler", h.auth(h.handleScheduler))
	mux.HandleFunc("DELETE /api/scheduler", h.auth(h.handleScheduler))
	mux.HandleFunc("GET /api/ops/automation", h.auth(h.handleOpsAutomation))
	mux.HandleFunc("POST /api/ops/automation", h.auth(h.handleOpsAutomation))
	mux.HandleFunc("GET /api/ops/doctor", h.auth(h.handleOpsDoctor))
	mux.HandleFunc("POST /api/ops/doctor/fix", h.auth(h.handleOpsDoctorFix))
	mux.HandleFunc("GET /api/toolbox/catalog", h.auth(h.handleToolboxCatalog))
	mux.HandleFunc("POST /api/toolbox/status", h.auth(h.handleToolboxStatus))
	mux.HandleFunc("POST /api/toolbox/dns/bench", h.auth(h.handleToolboxDNSBench))
	mux.HandleFunc("POST /api/toolbox/dns/apply", h.auth(h.handleToolboxDNSApply))
	mux.HandleFunc("POST /api/toolbox/mirror/bench", h.auth(h.handleToolboxMirrorBench))
	mux.HandleFunc("POST /api/toolbox/mirror/apply", h.auth(h.handleToolboxMirrorApply))
	mux.HandleFunc("POST /api/toolbox/autopilot", h.auth(h.handleToolboxAutoPilotStart))
	mux.HandleFunc("GET /api/toolbox/autopilot/status", h.auth(h.handleToolboxAutoPilotStatus))
	mux.HandleFunc("GET /api/audit", h.auth(h.handleAuditList))
	mux.HandleFunc("GET /api/users/viewer", h.auth(h.handleViewerGet))
	mux.HandleFunc("POST /api/users/viewer", h.auth(h.handleViewerSave))
	mux.HandleFunc("GET /api/monitors", h.auth(h.handleMonitorsList))
	mux.HandleFunc("POST /api/monitors", h.auth(h.handleMonitorCreate))
	mux.HandleFunc("PUT /api/monitors/{id}", h.auth(h.handleMonitorUpdate))
	mux.HandleFunc("DELETE /api/monitors/{id}", h.auth(h.handleMonitorDelete))
	mux.HandleFunc("POST /api/monitors/{id}/check", h.auth(h.handleMonitorCheckNow))
	mux.HandleFunc("POST /api/monitors/import", h.auth(h.handleMonitorImport))
	mux.HandleFunc("GET /api/monitors/incidents", h.auth(h.handleMonitorIncidents))
	mux.HandleFunc("DELETE /api/monitors/incidents", h.auth(h.handleMonitorIncidentsClear))
	mux.HandleFunc("POST /api/monitors/incidents/clear", h.auth(h.handleMonitorIncidentsClear))
	mux.HandleFunc("GET /api/monitors/config", h.auth(h.handleMonitorConfig))
	mux.HandleFunc("POST /api/monitors/config", h.auth(h.handleMonitorConfig))
	mux.HandleFunc("POST /api/monitors/test-notify", h.auth(h.handleMonitorTestNotify))
	mux.HandleFunc("POST /api/servers/{id}/replace", h.auth(h.handleReplaceServer))
	mux.HandleFunc("POST /api/servers/{id}/files", h.auth(h.handleServerFiles))
	mux.HandleFunc("GET /api/servers/{id}/files/download", h.auth(h.handleServerFileDownload))
	mux.HandleFunc("POST /api/servers/{id}/files/upload", h.auth(h.handleServerFileUpload))
	mux.HandleFunc("GET /api/tunnels/{id}/mikrotik", h.auth(h.handleTunnelMikrotik))
	mux.HandleFunc("POST /api/tunnels/{id}/pmtu", h.auth(h.handleTunnelPMTU))
	mux.HandleFunc("GET /api/tunnels/free-port", h.auth(h.handleFindFreePort))
	mux.HandleFunc("POST /api/servers/{id}/guard/scan", h.auth(h.handleGuardScan))
	mux.HandleFunc("POST /api/servers/{id}/guard/apply", h.auth(h.handleGuardApply))
	mux.HandleFunc("POST /api/servers/{id}/guard/confirm", h.auth(h.handleGuardConfirm))
	mux.HandleFunc("POST /api/servers/{id}/guard/disable", h.auth(h.handleGuardDisable))
	mux.HandleFunc("GET /api/pro/topology", h.auth(h.handleTopology))
	mux.HandleFunc("POST /api/pro/matrix", h.auth(h.handleReachabilityMatrix))
	mux.HandleFunc("GET /api/pro/scripts", h.auth(h.handleScriptVault))
	mux.HandleFunc("POST /api/pro/scripts", h.auth(h.handleScriptVault))
	mux.HandleFunc("DELETE /api/pro/scripts", h.auth(h.handleScriptVault))
	mux.HandleFunc("GET /api/pro/tags", h.auth(h.handleServerTags))
	mux.HandleFunc("POST /api/pro/tags", h.auth(h.handleServerTags))
	mux.HandleFunc("GET /api/pro/quotas", h.auth(h.handleQuotas))
	mux.HandleFunc("POST /api/pro/quotas", h.auth(h.handleQuotas))
	mux.HandleFunc("POST /api/pro/failover/test", h.auth(h.handleFailoverTest))
	mux.HandleFunc("POST /api/pro/ssl-sync", h.auth(h.handleSSLSync))
	mux.HandleFunc("POST /api/pro/panel-sync", h.auth(h.handlePanelPortSync))
	mux.HandleFunc("GET /api/pro/metrics", h.auth(h.handleMetricsHistory))
	mux.HandleFunc("GET /api/cache/list", h.auth(h.handleCacheList))
	mux.HandleFunc("GET /api/setup/bundle-manifest", h.auth(h.handleBundleManifest))
	mux.HandleFunc("GET /api/servers/binaries-status", h.auth(h.handleServersBinariesStatus))
	mux.HandleFunc("POST /api/setup/sync-master", h.auth(h.handleSyncMasterBundle))
	mux.HandleFunc("POST /api/cache/upload", h.auth(h.handleCacheUpload))
	mux.HandleFunc("POST /api/cache/delete", h.auth(h.handleCacheDelete))
	mux.HandleFunc("GET /api/outbound/status", h.auth(h.handleOutboundStatus))
	mux.HandleFunc("POST /api/outbound/save", h.auth(h.handleOutboundSave))
	mux.HandleFunc("POST /api/outbound/stop", h.auth(h.handleOutboundStop))
	mux.HandleFunc("POST /api/outbound/test", h.auth(h.handleOutboundTest))
	mux.HandleFunc("GET /api/outbound/logs", h.auth(h.handleOutboundLogs))
	mux.HandleFunc("POST /api/outbound/install", h.auth(h.handleOutboundInstallCore))
	mux.HandleFunc("POST /api/outbound/reinstall", h.auth(h.handleOutboundReinstallCore))
	mux.HandleFunc("POST /api/outbound/uninstall", h.auth(h.handleOutboundUninstallCore))
	mux.HandleFunc("POST /api/outbound/sub/fetch", h.auth(h.handleOutboundFetchSub))
	mux.HandleFunc("POST /api/outbound/realdelay", h.auth(h.handleOutboundRealDelay))
	mux.HandleFunc("GET /api/telegram/status", h.auth(h.handleTelegramStatus))
	mux.HandleFunc("POST /api/telegram/save", h.auth(h.handleTelegramSave))
	mux.HandleFunc("POST /api/telegram/test", h.auth(h.handleTelegramTest))
	mux.HandleFunc("POST /api/telegram/backup", h.auth(h.handleTelegramBackupNow))
	mux.HandleFunc("POST /api/telegram/sync-commands", h.auth(h.handleTelegramSyncCommands))
	mux.HandleFunc("GET /api/cloudflare/status", h.auth(h.handleCFStatus))
	mux.HandleFunc("POST /api/cloudflare/save", h.auth(h.handleCFSave))
	mux.HandleFunc("POST /api/cloudflare/sync", h.auth(h.handleCFSync))
	mux.HandleFunc("POST /api/cloudflare/record", h.auth(h.handleCFCreateRecord))
	mux.HandleFunc("PUT /api/cloudflare/record", h.auth(h.handleCFUpdateRecord))
	mux.HandleFunc("DELETE /api/cloudflare/record", h.auth(h.handleCFDeleteRecord))
	mux.HandleFunc("POST /api/cloudflare/bulk-delete", h.auth(h.handleCFBulkDelete))
	mux.HandleFunc("POST /api/cloudflare/bulk-proxy", h.auth(h.handleCFBulkProxy))
	mux.HandleFunc("GET /api/cloudflare/expiry", h.auth(h.handleCFDomainExpiry))
	mux.HandleFunc("POST /api/cloudflare/cert/issue", h.auth(h.handleCertIssueStart))
	mux.HandleFunc("GET /api/cloudflare/cert/status", h.auth(h.handleCertIssueStatus))
	mux.HandleFunc("GET /api/cloudflare/cert/download", h.auth(h.handleCertDownloadZip))
	mux.HandleFunc("GET /api/storage-box/list", h.auth(h.handleStorageBoxList))
	mux.HandleFunc("POST /api/storage-box/upload", h.auth(h.handleStorageBoxUpload))
	mux.HandleFunc("GET /api/storage-box/download", h.auth(h.handleStorageBoxDownload))
	mux.HandleFunc("DELETE /api/storage-box/file", h.auth(h.handleStorageBoxDelete))
	mux.HandleFunc("POST /api/storage-box/push", h.auth(h.handleStorageBoxPush))
	mux.HandleFunc("GET /api/tunnels", h.auth(h.handleListTunnels))
	mux.HandleFunc("GET /api/tunnels/live-pings", h.auth(h.handleTunnelLivePings))
	mux.HandleFunc("GET /api/tunnels/healer", h.auth(h.handleGetTunnelHealer))
	mux.HandleFunc("POST /api/tunnels/healer", h.auth(h.handleSaveTunnelHealer))
	mux.HandleFunc("POST /api/tunnels/healer/run", h.auth(h.handleRunTunnelHealerNow))
	mux.HandleFunc("GET /api/terminal/hosts", h.auth(h.handleListTermCustomHosts))
	mux.HandleFunc("POST /api/terminal/hosts", h.auth(h.handleSaveTermCustomHost))
	mux.HandleFunc("DELETE /api/terminal/hosts", h.auth(h.handleDeleteTermCustomHost))
	mux.HandleFunc("POST /api/tunnels/{id}/traffic/reset", h.auth(h.handleTunnelTrafficReset))
	mux.HandleFunc("POST /api/tunnels/{id}/test-protocol", h.auth(h.handleTestTunnelProtocol))
	mux.HandleFunc("POST /api/tunnels", h.auth(h.handleCreateTunnel))
	mux.HandleFunc("POST /api/tunnels/check-ports", h.auth(h.handleCheckTunnelPorts))
	mux.HandleFunc("POST /api/tunnels/force-kill-ports", h.auth(h.handleForceKillTunnelPorts))
	mux.HandleFunc("POST /api/tunnels/{id}/action", h.auth(h.handleTunnelAction))
	mux.HandleFunc("POST /api/tunnels/{id}/rebuild", h.auth(h.handleRebuildTunnel))
	mux.HandleFunc("POST /api/tunnels/rebuild-all", h.auth(h.handleRebuildAllTunnels))
	mux.HandleFunc("POST /api/tunnels/{id}/speedtest", h.auth(h.handleTunnelSpeedtest))
	mux.HandleFunc("DELETE /api/tunnels/{id}", h.auth(h.handleDeleteTunnel))
	mux.HandleFunc("POST /api/tunnels/linktest", h.auth(h.handleLinkTest))
	mux.HandleFunc("POST /api/tunnels/ping8", h.auth(h.handleTunnelPing8))
	mux.HandleFunc("POST /api/tunnels/benchmark", h.auth(h.handleBenchmarkStart))
	mux.HandleFunc("POST /api/tunnels/benchmark/stop", h.auth(h.handleBenchmarkStop))
	mux.HandleFunc("POST /api/tunnels/benchmark/clear", h.auth(h.handleBenchmarkClear))
	mux.HandleFunc("GET /api/tunnels/benchmark/status", h.auth(h.handleBenchmarkStatus))
	mux.HandleFunc("GET /api/tunnels/benchmark/history", h.auth(h.handleBenchmarkHistory))
	mux.HandleFunc("GET /api/license/status", h.auth(h.handleLicenseStatus))
	mux.HandleFunc("POST /api/license/activate", h.auth(h.handleLicenseActivate))
	mux.HandleFunc("POST /api/license/sync", h.auth(h.handleLicenseSync))
	mux.HandleFunc("POST /api/license/clear", h.auth(h.handleLicenseClear))
	mux.HandleFunc("POST /api/license/owner/rpc", h.auth(h.handleLicenseOwnerRPC))
	mux.HandleFunc("GET /api/update/check", h.auth(h.handleUpdateCheck))
	mux.HandleFunc("POST /api/update/remote", h.auth(h.handleUpdateRemote))
	mux.HandleFunc("POST /api/update/upload", h.auth(h.handleUpdateUpload))
	mux.HandleFunc("GET /api/update/status", h.auth(h.handleUpdateStatus))
	mux.HandleFunc("GET /api/datacenters/status", h.auth(h.handleDCStatus))
	mux.HandleFunc("POST /api/datacenters/config", h.auth(h.handleDCSaveConfig))
	mux.HandleFunc("GET /api/datacenters/servers", h.auth(h.handleDCListServers))
	mux.HandleFunc("GET /api/datacenters/options", h.auth(h.handleDCOptions))
	mux.HandleFunc("POST /api/datacenters/create", h.auth(h.handleDCCreateServer))
	mux.HandleFunc("POST /api/datacenters/action", h.auth(h.handleDCAction))
	mux.HandleFunc("POST /api/datacenters/import", h.auth(h.handleDCImportServer))
}

// ---------------------------------------------------------------------------
// Setup & login
// ---------------------------------------------------------------------------

func (h *Handler) handleSetupStatus(w http.ResponseWriter, r *http.Request) {
	done := h.store.IsSetupDone()
	resp := map[string]any{
		"ok":         true,
		"setup_done": done,
	}
	if !done {
		resp["suggested_path"] = randomPath()
		resp["current_port"] = h.currentPort
		resp["token_required"] = true
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleSetupComplete(w http.ResponseWriter, r *http.Request) {
	if h.store.IsSetupDone() {
		fail(w, http.StatusForbidden, "setup already completed")
		return
	}
	if !h.requireSetupToken(w, r) {
		return
	}
	var req struct {
		Username   string `json:"username"`
		Password   string `json:"password"`
		WebPath    string `json:"web_path"`
		Port       int    `json:"port"`
		Domain     string `json:"domain"`
		IssueSSL   bool   `json:"issue_ssl"`
		CustomCert string `json:"custom_cert"`
		CustomKey  string `json:"custom_key"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	ip := clientIP(r)
	if d := h.limiter.wait(ip); d > 0 {
		fail(w, http.StatusTooManyRequests, "too many attempts, retry later")
		return
	}
	req.WebPath = strings.Trim(strings.TrimSpace(req.WebPath), "/")
	if req.WebPath == "" {
		req.WebPath = randomPath()
	}
	if !validWebPathRe.MatchString(req.WebPath) {
		fail(w, http.StatusBadRequest, "web path must be 3-48 chars (letters, numbers, _ or -)")
		return
	}
	if req.Port <= 0 {
		p, _ := strconv.Atoi(h.currentPort)
		if p <= 0 {
			p = 2053
		}
		req.Port = p
	}
	domain := strings.ToLower(strings.TrimSpace(req.Domain))
	domain = strings.TrimPrefix(domain, "https://")
	domain = strings.TrimPrefix(domain, "http://")
	if idx := strings.IndexAny(domain, "/:"); idx >= 0 {
		domain = domain[:idx]
	}
	if domain != "" && !validHostRe.MatchString(domain) {
		fail(w, http.StatusBadRequest, "invalid domain or address")
		return
	}
	customCert := strings.TrimSpace(req.CustomCert)
	customKey := strings.TrimSpace(req.CustomKey)
	if customCert != "" || customKey != "" {
		if customCert == "" || customKey == "" {
			fail(w, http.StatusBadRequest, "both certificate (.crt/.pem) and private key (.key/.pem) files are required")
			return
		}
		if _, err := tls.X509KeyPair([]byte(customCert), []byte(customKey)); err != nil {
			fail(w, http.StatusBadRequest, "invalid SSL certificate/key pair: "+err.Error())
			return
		}
	} else if req.IssueSSL {
		if domain == "" || !validDomainRe.MatchString(domain) {
			fail(w, http.StatusBadRequest, "a valid domain name (e.g. panel.example.com) is required to issue SSL")
			return
		}
	}

	req.Username = strings.TrimSpace(req.Username)
	if err := h.store.CompleteSetup(req.Username, req.Password, req.WebPath, req.Port); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if domain != "" {
		_ = h.store.SetListenDomain(domain)
	}

	sslIssued := false
	sslWarning := ""
	if customCert != "" && customKey != "" {
		dir := h.store.DataDir()
		certPath := filepath.Join(dir, "tls.crt")
		keyPath := filepath.Join(dir, "tls.key")
		if err := os.WriteFile(certPath, []byte(customCert), 0600); err != nil {
			sslWarning = "Failed to save uploaded tls.crt: " + err.Error()
		} else if err := os.WriteFile(keyPath, []byte(customKey), 0600); err != nil {
			sslWarning = "Failed to save uploaded tls.key: " + err.Error()
		} else {
			exportCertToRootCer(domain, []byte(customCert), []byte(customKey))
			_, _ = h.exportCertToStorageBox(domain, []byte(customCert), []byte(customKey))
			sslIssued = true
		}
	} else if req.IssueSSL && domain != "" {
		dir := h.store.DataDir()
		certPath := filepath.Join(dir, "tls.crt")
		keyPath := filepath.Join(dir, "tls.key")
		mail := "admin@" + domain
		script := fmt.Sprintf(`set -e
DOM=%s
MAIL=%s
CRT=%s
KEY=%s
if ! command -v certbot >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq certbot >/dev/null
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q certbot >/dev/null
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q certbot >/dev/null
  fi
fi
if command -v certbot >/dev/null 2>&1; then
  certbot certonly --standalone --non-interactive --agree-tos --email "$MAIL" -d "$DOM" --keep-until-expiring --preferred-challenges http
  cp -f "/etc/letsencrypt/live/$DOM/fullchain.pem" "$CRT"
  cp -f "/etc/letsencrypt/live/$DOM/privkey.pem" "$KEY"
  chmod 600 "$CRT" "$KEY"
else
  if [ ! -x /root/.acme.sh/acme.sh ]; then
    curl -fsSL https://get.acme.sh | sh -s email="$MAIL"
  fi
  /root/.acme.sh/acme.sh --set-default-ca --server letsencrypt
  /root/.acme.sh/acme.sh --issue --standalone -d "$DOM" --force
  /root/.acme.sh/acme.sh --install-cert -d "$DOM" --fullchain-file "$CRT" --key-file "$KEY"
  chmod 600 "$CRT" "$KEY"
fi`, sshclient.ShQuote(domain), sshclient.ShQuote(mail), sshclient.ShQuote(certPath), sshclient.ShQuote(keyPath))
		sslCtx, sslCancel := context.WithTimeout(r.Context(), 180*time.Second)
		defer sslCancel()
		cmd := exec.CommandContext(sslCtx, "bash", "-c", script)
		if out, err := cmd.CombinedOutput(); err != nil {
			sslWarning = "SSL issuance failed (ensure port 80 is free & DNS points to this server): " + strings.TrimSpace(string(out))
		} else if _, kerr := tls.LoadX509KeyPair(certPath, keyPath); kerr != nil {
			_ = os.Remove(certPath)
			_ = os.Remove(keyPath)
			sslWarning = "Issued TLS certificate failed keypair validation: " + kerr.Error()
		} else {
			exportCertFilesToRootCer(domain, certPath, keyPath)
			h.exportCertFilesToStorageBox(domain, certPath, keyPath)
			sslIssued = true
		}
	}

	h.limiter.ok(ip)

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"web_path":    req.WebPath,
		"port":        req.Port,
		"domain":      domain,
		"ssl_issued":  sslIssued,
		"ssl_warning": sslWarning,
		"token":       h.makeToken(req.Username),
	})

	// Reconcile host firewall & systemd -port before relaunching MControl on the configured port.
	reconcileRestoredMasterHost(strconv.Itoa(req.Port))
	h.triggerRestart(1200 * time.Millisecond)
}

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !h.store.IsSetupDone() {
		fail(w, http.StatusForbidden, "initial setup required")
		return
	}
	ip := clientIP(r)
	if d := h.limiter.wait(ip); d > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(d.Seconds())+1))
		fail(w, http.StatusTooManyRequests, "too many failed attempts, retry in "+d.Round(time.Second).String())
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if !h.store.VerifyUser(req.Username, req.Password) {
		if h.verifyViewerLogin(req.Username, req.Password) {
			h.limiter.ok(ip)
			vc := h.loadViewerCfg()
			role := "viewer"
			if vc.Role == "operator" {
				role = "operator"
			}
			principal := role + ":" + req.Username
			tok := h.makeToken(principal)
			h.logAudit(principal, "POST", "/api/login", role+" login")
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "token": tok, "role": role, "expires_in": int(tokenTTL.Seconds())})
			return
		}
		h.limiter.fail(ip)
		time.Sleep(400 * time.Millisecond)
		fail(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	st := h.store.GetSettings()
	if st.TwoFAEnabled && st.TwoFASecret != "" {
		code := strings.TrimSpace(req.TOTPCode)
		if code == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "require_2fa": true, "error": "2FA code required"})
			return
		}
		if !verifyTOTP(st.TwoFASecret, code) {
			h.limiter.fail(ip)
			time.Sleep(400 * time.Millisecond)
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "require_2fa": true, "error": "invalid 2FA code"})
			return
		}
	}
	h.limiter.ok(ip)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "token": h.makeToken(req.Username), "expires_in": int(tokenTTL.Seconds())})
}

// ---------------------------------------------------------------------------
// Servers
// ---------------------------------------------------------------------------

type serverReq struct {
	Name     string `json:"name"`
	Role     string `json:"role"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	AuthType string `json:"auth_type"`
	Secret       string `json:"secret"`
	SSHProfileID int64  `json:"ssh_profile_id"`
	UseOutbound  bool   `json:"use_outbound"`
	IPv6         string `json:"ipv6"`
}

// normalize validates and cleans a server request, returning an error message ("" when fine).
func (req *serverReq) normalize() string {
	req.Host = strings.TrimSpace(req.Host)
	req.Name = strings.TrimSpace(req.Name)
	req.Username = strings.TrimSpace(req.Username)
	if req.Host == "" || !validHostRe.MatchString(req.Host) {
		return "a valid host (IP or domain) is required"
	}
	if req.Name == "" {
		req.Name = req.Host
	}
	if len(req.Name) > 64 {
		return "server name is too long (max 64)"
	}
	if req.Port <= 0 {
		req.Port = 22
	}
	if req.Port > 65535 {
		return "invalid SSH port"
	}
	if req.Username == "" {
		req.Username = "root"
	}
	if !validUserRe.MatchString(req.Username) {
		return "invalid SSH username"
	}
	if req.Role != "iran" && req.Role != "foreign" && req.Role != "auto" && req.Role != "" {
		req.Role = "auto"
	}
	if req.AuthType != "key" {
		req.AuthType = "password"
		req.Secret = strings.TrimSpace(req.Secret)
	}
	if len(req.Secret) > 16*1024 {
		return "secret is too long"
	}
	return ""
}

func (h *Handler) handleListServers(w http.ResponseWriter, r *http.Request) {
	list, err := h.store.ListServers()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	for i := range list {
		if pub := pickServerPublicIPv4(list[i].IPv4, list[i].Host, ""); pub != "" {
			list[i].IPv4 = pub
		}
	}
	h.enrichServersOutbound(list)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "servers": list, "outbound_active": !h.tenantMode && isOutboundActive()})
}

func (h *Handler) handleAddServer(w http.ResponseWriter, r *http.Request) {
	if err := h.checkLicenseQuota("servers"); err != nil {
		fail(w, http.StatusPaymentRequired, err.Error())
		return
	}
	var req serverReq
	if !readJSON(w, r, &req) {
		return
	}
	if req.SSHProfileID > 0 {
		if prof, err := h.store.GetSSHProfileWithSecret(req.SSHProfileID); err == nil {
			req.Username = prof.Username
			req.Port = prof.Port
			req.AuthType = "password"
			req.Secret = prof.Password
		}
	}

	if msg := req.normalize(); msg != "" {
		fail(w, http.StatusBadRequest, msg)
		return
	}
	if h.tenantMode {
		if _, rerr := resolvePublic(req.Host, 5*time.Second); rerr != nil {
			fail(w, http.StatusForbidden, rerr.Error())
			return
		}
		req.UseOutbound = false
	}
	if req.Secret == "" {
		fail(w, http.StatusBadRequest, "an SSH password or private key is required")
		return
	}
	if req.AuthType == "key" {
		if err := sshclient.ValidateKey(req.Secret); err != nil {
			fail(w, http.StatusBadRequest, "invalid private key (unencrypted OpenSSH/PEM key required): "+err.Error())
			return
		}
	}

	obCfg := h.loadOutboundCfg()
	obActive := !h.tenantMode && isOutboundActive()
	if req.UseOutbound && !obActive {
		fail(w, http.StatusBadRequest, "Master Outbound (Xray) is not running on 127.0.0.1:10808 — start Outbound first or select Direct Connection")
		return
	}
	reqProxy := ""
	if req.UseOutbound && obActive {
		reqProxy = fmt.Sprintf("127.0.0.1:%d", outboundSocksPort)
	} else if !req.UseOutbound && req.Role == "foreign" && obCfg.UseForeign && obActive {
		reqProxy = fmt.Sprintf("127.0.0.1:%d", outboundSocksPort)
	}
	var (
		g      geo.Info
		pingMs string
		authR  sshclient.Result
		addWG  sync.WaitGroup
	)
	addWG.Add(3)
	go func() { defer addWG.Done(); g = geo.LookupWithProxy(req.Host, h.geoSocksProxy()) }()
	go func() { defer addWG.Done(); pingMs = sshclient.MeasurePingFromMaster(req.Host, req.Port) }()
	go func() {
		defer addWG.Done()
		authR = sshclient.Run(sshclient.Target{Host: req.Host, Port: req.Port, User: req.Username, Secret: req.Secret, AuthType: req.AuthType, SocksProxy: reqProxy, PublicOnly: h.tenantMode}, "true", 6*time.Second, 6*time.Second)
	}()
	addWG.Wait()
	// If role was auto-detected as foreign and global Foreign Outbound is active, retry via Outbound if Direct failed
	if authR.Err != nil && reqProxy == "" && obActive && obCfg.UseForeign && !strings.EqualFold(g.CountryCode, "IR") {
		reqProxy = fmt.Sprintf("127.0.0.1:%d", outboundSocksPort)
		authR = sshclient.Run(sshclient.Target{Host: req.Host, Port: req.Port, User: req.Username, Secret: req.Secret, AuthType: req.AuthType, SocksProxy: reqProxy, PublicOnly: h.tenantMode}, "true", 8*time.Second, 8*time.Second)
	}
	if req.Role == "" || req.Role == "auto" {
		if strings.EqualFold(g.CountryCode, "IR") {
			req.Role = "iran"
		} else {
			req.Role = "foreign"
		}
	}
	if authR.Err != nil {
		errStr := authR.Err.Error()
		lowErr := strings.ToLower(errStr)
		isAuthErr := strings.Contains(lowErr, "unable to authenticate") ||
			strings.Contains(lowErr, "permission denied") ||
			strings.Contains(lowErr, "no supported methods remain") ||
			strings.Contains(lowErr, "authenticate") ||
			strings.Contains(lowErr, "auth") ||
			strings.Contains(lowErr, "incorrect password") ||
			strings.Contains(lowErr, "invalid password")
		if isAuthErr {
			fail(w, http.StatusBadRequest, "SSH authentication failed (wrong password or key) — server not added: "+errStr)
			return
		}
		fail(w, http.StatusBadGateway, "SSH connection failed — server not added: "+errStr)
		return
	}

	srv := &db.Server{
		Name:        req.Name,
		Role:        req.Role,
		Host:        req.Host,
		Port:        req.Port,
		Username:    req.Username,
		Password:    req.Secret,
		AuthType:    req.AuthType,
		HostKey:     authR.HostKey,
		Country:     g.Country,
		CountryCode: g.CountryCode,
		Datacenter:  g.Datacenter,
		Status:      "online",
		CPU:         "---",
		RAM:         "---",
		Uptime:      "---",
		IPv4:        req.Host,
		IPv6:        strings.TrimSpace(req.IPv6),
		PingMs:      pingMs,
		UseOutbound: req.UseOutbound,
	}
	id, err := h.store.AddServer(srv)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	srv.ID = id
	srv.HasPassword = strings.TrimSpace(srv.Password) != ""
	srv.Password = ""
	srv.OutboundConfigured = h.serverWantsOutbound(srv, &obCfg)
	srv.EffectiveOutbound = srv.OutboundConfigured && obActive
	// Hardware check (CPU/RAM/Uptime/Net) runs asynchronously AFTER adding the server
	h.invalidateCFStatusCache()
	go func(sid int64) {
		_, _ = h.probeServer(sid)
	}(id)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id, "server": srv})
}

func (h *Handler) handleUpdateServer(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	old, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	var req serverReq
	if !readJSON(w, r, &req) {
		return
	}
	if req.SSHProfileID > 0 {
		if prof, err := h.store.GetSSHProfileWithSecret(req.SSHProfileID); err == nil {
			req.Username = prof.Username
			req.Port = prof.Port
			req.AuthType = "password"
			req.Secret = prof.Password
		}
	}
	if msg := req.normalize(); msg != "" {
		fail(w, http.StatusBadRequest, msg)
		return
	}
	if h.tenantMode {
		if _, rerr := resolvePublic(req.Host, 5*time.Second); rerr != nil {
			fail(w, http.StatusForbidden, rerr.Error())
			return
		}
		req.UseOutbound = false
	}
	if req.AuthType == "key" && req.Secret == "" && old.AuthType != "key" {
		fail(w, http.StatusBadRequest, "paste the private key to switch to key authentication")
		return
	}
	if req.AuthType == "key" && req.Secret != "" {
		if err := sshclient.ValidateKey(req.Secret); err != nil {
			fail(w, http.StatusBadRequest, "invalid private key (unencrypted OpenSSH/PEM key required): "+err.Error())
			return
		}
	}
	var newGeo *geo.Info
	if req.Host != old.Host {
		g := geo.LookupWithProxy(req.Host, h.geoSocksProxy())
		newGeo = &g
	}
	if req.Role == "" || req.Role == "auto" {
		if newGeo != nil && newGeo.CountryCode != "" {
			if strings.EqualFold(newGeo.CountryCode, "IR") {
				req.Role = "iran"
			} else {
				req.Role = "foreign"
			}
		} else if old.Role == "iran" || old.Role == "foreign" {
			req.Role = old.Role
		} else {
			req.Role = "foreign"
		}
	}
	hostChanged := req.Host != old.Host
	endpointChanged := hostChanged || req.Port != old.Port
	reinstallReset := endpointChanged ||
		strings.Contains(old.LastError, "HOST KEY CHANGED") ||
		(old.AuthMode == "peer" && old.Status != "online" && (req.Secret != "" || req.Username != old.Username))
	if endpointChanged && req.Secret == "" && strings.TrimSpace(old.Password) == "" {
		fail(w, http.StatusBadRequest, "SSH password (or Saved Profile) is required when changing the server IP")
		return
	}
	if hostChanged {
		oldSnap := *old
		if allTuns, terr := h.store.ListTunnels(); terr == nil {
			var oldTIDs []int64
			for _, tu := range allTuns {
				if tu.Status != "deleted" && (tu.IranServerID == id || tu.ForeignServerID == id) {
					oldTIDs = append(oldTIDs, tu.ID)
				}
			}
			go func(srvSnap db.Server, tids []int64) {
				for _, tid := range tids {
					h.cleanupTunnelOnServers(tid, 8*time.Second, &srvSnap)
				}
				if srvSnap.AgentPort > 0 {
					sshclient.SetAgentCertPin(srvSnap.Host, srvSnap.AgentPort, "")
					h.saveAgentCertPin(srvSnap.Host, srvSnap.AgentPort, "")
				}
			}(oldSnap, oldTIDs)
		} else if old.AgentPort > 0 {
			sshclient.SetAgentCertPin(old.Host, old.AgentPort, "")
			h.saveAgentCertPin(old.Host, old.AgentPort, "")
		}
		h.invalidateServerBinCache(id)
	} else if reinstallReset {
		if old.AgentPort > 0 {
			sshclient.SetAgentCertPin(old.Host, old.AgentPort, "")
			h.saveAgentCertPin(old.Host, old.AgentPort, "")
		}
		h.invalidateServerBinCache(id)
	}
	if err := h.store.UpdateServer(id, req.Name, req.Role, req.Host, req.Port, req.Username, req.AuthType, req.Secret, reinstallReset, req.UseOutbound); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	manualV6 := strings.TrimSpace(req.IPv6)
	if manualV6 != "" && net.ParseIP(manualV6) != nil && strings.Contains(manualV6, ":") {
		_ = h.store.SetServerIPv6(id, manualV6)
	} else {
		manualV6 = ""
	}
	if newGeo != nil {
		_ = h.store.SetGeo(id, newGeo.Country, newGeo.CountryCode, newGeo.Datacenter)
	}
	p, _ := h.probeServerFresh(id)
	if manualV6 != "" && (p == nil || strings.TrimSpace(p.IPv6) == "") {
		_ = h.store.SetServerIPv6(id, manualV6)
	}
	perr := ""
	online := false
	if p != nil {
		perr = p.Error
		online = p.Online
	}
	h.invalidateCFStatusCache()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "online": online, "probe_error": perr, "endpoint_changed": endpointChanged})
}

func (h *Handler) clearServerRuntimeState(id int64) {
	if h == nil || id <= 0 {
		return
	}
	h.probeStateMu.Lock()
	delete(h.lastFullProbeAt, id)
	delete(h.toolsProbeAt, id)
	delete(h.peerHeartbeatAt, id)
	delete(h.peerOfflineTryAt, id)
	delete(h.peerHostKeyTryAt, id)
	delete(h.srvFailStreak, id)
	delete(h.srvFailLastAt, id)
	delete(h.srvOKStreak, id)
	h.probeStateMu.Unlock()
	h.invalidateServerBinCache(id)
	rt := h.tg()
	rt.mu.Lock()
	delete(rt.srvPrevStatus, id)
	delete(rt.srvAlertedDown, id)
	rt.mu.Unlock()
}

func (h *Handler) handleDeleteServer(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	mode := strings.TrimSpace(r.URL.Query().Get("mode"))
	if mode == "" {
		mode = "panel_only"
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}

	agentPort := srv.AgentPort
	if agentPort <= 0 {
		agentPort = 2054
	}
	remoteNote := ""

	// Build safe background remote cleanup command (sleep 1 so PeerExec returns HTTP 200 before stopping itself)
	switch mode {
	case "unpair_keep_tunnels", "unpair_only":
		if srv.AuthMode == "peer" || srv.PeerCode != "" {
			peerCode := srv.PeerCode
			inner := fmt.Sprintf(`sleep 1
PORT=%d
CODE=%s
PF="/etc/mcontrol-agent/peers-${PORT}.txt"
if [ -f "$PF" ] && [ -n "$CODE" ]; then
  awk -F'|' -v c="$CODE" '$0 != c && $2 != c {print}' "$PF" > "$PF.tmp" 2>/dev/null || true
  mv -f "$PF.tmp" "$PF"
fi
REMAIN=0
if [ -f "$PF" ]; then
  REMAIN=$(grep -cve '^[[:space:]]*$' -e '^[[:space:]]*#' "$PF" 2>/dev/null || echo 0)
fi
if [ "$REMAIN" -eq 0 ]; then
  SVC="mcontrol-agent-${PORT}.service"
  systemctl disable --now "$SVC" >/dev/null 2>&1 || true
  rm -f "/etc/systemd/system/$SVC" "$PF"
  [ "$PORT" = "2054" ] && systemctl disable --now mcontrol-agent.service >/dev/null 2>&1 || true
  [ "$PORT" = "2054" ] && rm -f /etc/systemd/system/mcontrol-agent.service
  systemctl daemon-reload >/dev/null 2>&1 || true
fi`, agentPort, sshclient.ShQuote(peerCode))
			bg := fmt.Sprintf("nohup bash -c %s >/dev/null 2>&1 & echo 'UNPAIR_QUEUED'", sshclient.ShQuote(inner))
			res := h.runOnServer(srv, bg, 12*time.Second)
			if res.Err != nil {
				remoteNote = " (server unreachable during remote unpair)"
			}
		}
		sshclient.SetAgentCertPin(srv.Host, agentPort, "")
		h.saveAgentCertPin(srv.Host, agentPort, "")
		if mode == "unpair_only" {
			if err := h.store.UnpairServer(id); err != nil {
				fail(w, http.StatusInternalServerError, err.Error())
				return
			}
			h.logAudit(r.Header.Get("X-MC-User"), "DELETE", r.URL.Path, "Unpaired server "+srv.Name+" (kept in panel + tunnels intact)")
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":      true,
				"mode":    mode,
				"message": "Server unpaired & switched to SSH mode (tunnels untouched)" + remoteNote,
			})
			return
		}
		if err := h.store.DeleteServer(id); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		h.clearServerRuntimeState(id)
		h.invalidateCFStatusCache()
		h.logAudit(r.Header.Get("X-MC-User"), "DELETE", r.URL.Path, "Unpaired & removed server "+srv.Name+" (tunnels kept on node)")
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"mode":    mode,
			"message": "Server unpaired & removed from panel (active tunnels kept running)" + remoteNote,
		})
		return

	case "uninstall_all":
		inner := `sleep 1
for svc in /etc/systemd/system/mcontrol-tun-*.service /etc/systemd/system/mcontrol-agent*.service; do
  [ -e "$svc" ] || continue
  name=$(basename "$svc")
  systemctl disable --now "$name" >/dev/null 2>&1 || true
  rm -f "$svc"
done
systemctl daemon-reload >/dev/null 2>&1 || true
rm -rf /etc/mcontrol/tunnels /etc/mcontrol-agent
rm -f /usr/local/bin/mcontrol-agent /usr/local/bin/mcontrol-agent.py
for ifc in $(ip -o link show 2>/dev/null | awk -F': ' '{sub(/@.*/,"",$2); if($2 ~ /^(mctun[0-9]+|mcvip[0-9]+|sit_mctun[0-9]+|mpl3_[0-9a-f]+|mpmsh_[0-9a-f]+)$/) print $2}'); do
  ip link del "$ifc" >/dev/null 2>&1 || true
  ip tunnel del "$ifc" >/dev/null 2>&1 || true
  ip -6 tunnel del "$ifc" >/dev/null 2>&1 || true
done
for tbl in nat raw mangle filter; do
  for ipt in iptables ip6tables; do
    command -v "$ipt" >/dev/null 2>&1 || continue
    if "$ipt"-save -t "$tbl" 2>/dev/null | grep -qE 'mc_tun_|mpulse_'; then
      "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE 'mc_tun_|mpulse_' | "$ipt"-restore -c -w 5 -T "$tbl" >/dev/null 2>&1 || true
    fi
  done
done`
		bg := fmt.Sprintf("nohup bash -c %s >/dev/null 2>&1 & echo 'UNINSTALL_QUEUED'", sshclient.ShQuote(inner))
		res := h.runOnServer(srv, bg, 15*time.Second)
		if res.Err != nil {
			remoteNote = " (server unreachable during remote uninstall)"
		}
		sshclient.SetAgentCertPin(srv.Host, agentPort, "")
		h.saveAgentCertPin(srv.Host, agentPort, "")
		if allTuns, terr := h.store.ListTunnels(); terr == nil {
			for _, tu := range allTuns {
				if tu.Status == "deleted" || (tu.IranServerID != id && tu.ForeignServerID != id) {
					continue
				}
				h.markTunnelDeleting(tu.ID, true)
				otherID := tu.ForeignServerID
				if tu.ForeignServerID == id {
					otherID = tu.IranServerID
				}
				if otherSrv, oerr := h.store.GetServerWithSecret(otherID); oerr == nil && otherSrv != nil {
					h.cleanupTunnelOnServers(tu.ID, 12*time.Second, otherSrv)
				}
				h.clearTunnelRuntimeState(tu.ID, true)
				h.markTunnelDeleting(tu.ID, false)
			}
		}
		_ = h.store.DeleteTunnelsByServer(id)
		if err := h.store.DeleteServer(id); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		h.clearServerRuntimeState(id)
		h.invalidateCFStatusCache()
		h.logAudit(r.Header.Get("X-MC-User"), "DELETE", r.URL.Path, "Full uninstall (agent + tunnels) & removed server "+srv.Name)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"mode":    mode,
			"message": "Peer Agent & all MControl tunnels uninstalled from server" + remoteNote,
		})
		return

	default: // panel_only
		sshclient.SetAgentCertPin(srv.Host, agentPort, "")
		h.saveAgentCertPin(srv.Host, agentPort, "")
		if err := h.store.DeleteServer(id); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		h.clearServerRuntimeState(id)
		h.invalidateCFStatusCache()
		h.logAudit(r.Header.Get("X-MC-User"), "DELETE", r.URL.Path, "Removed server "+srv.Name+" from panel only")
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"mode":    "panel_only",
			"message": "Server removed from panel database only.",
		})
		return
	}
}

func (h *Handler) handleRefreshServerGeo(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	g := geo.ForceLookupWithProxy(srv.Host, h.geoSocksProxy())
	if err := h.store.UpdateServerGeo(id, g.Country, g.CountryCode, g.Datacenter); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"country":      g.Country,
		"country_code": g.CountryCode,
		"datacenter":   g.Datacenter,
	})
}

func (h *Handler) handleProbeServer(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	p, err := h.probeServer(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "probe": p})
}

func (h *Handler) measureAllPingsForServer(srv *db.Server) (string, string, string) {
	socksPx := h.serverSocksProxy(srv)
	var pingMs, obPingMs, revPingMs string
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		pingMs = sshclient.MeasurePingSmart(srv.Host, srv.Port, srv.AgentPort, "")
	}()
	go func() {
		defer wg.Done()
		revPingMs = h.measureReversePing(srv)
	}()
	if socksPx != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			obPingMs = sshclient.MeasureOutboundPing(srv.Host, srv.Port, srv.AgentPort, srv.PeerCode, socksPx)
		}()
	}
	wg.Wait()
	return pingMs, obPingMs, revPingMs
}

func (h *Handler) handlePingServer(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	pingMs, obPingMs, revPingMs := h.measureAllPingsForServer(srv)
	_ = h.store.UpdateServerPings(id, pingMs, obPingMs, revPingMs)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ping_ms": pingMs, "outbound_ping_ms": obPingMs, "reverse_ping_ms": revPingMs})
}

func (h *Handler) handlePingAllServers(w http.ResponseWriter, r *http.Request) {
	list, err := h.store.ListServers()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, item := range list {
		wg.Add(1)
		sem <- struct{}{}
		go func(id int64) {
			defer wg.Done()
			defer func() { <-sem }()
			srv, e := h.store.GetServerWithSecret(id)
			if e != nil {
				return
			}
			pingMs, obPingMs, revPingMs := h.measureAllPingsForServer(srv)
			_ = h.store.UpdateServerPings(id, pingMs, obPingMs, revPingMs)
		}(item.ID)
	}
	wg.Wait()
	updated, _ := h.store.ListServers()
	h.enrichServersOutbound(updated)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "servers": updated})
}

func (h *Handler) handleProbeAll(w http.ResponseWriter, r *http.Request) {
	h.probeAll()
	updated, _ := h.store.ListServers()
	h.enrichServersOutbound(updated)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "servers": updated})
}

func (h *Handler) handleResetHostKey(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if oldSrv, gerr := h.store.GetServerWithSecret(id); gerr == nil && oldSrv != nil {
		if oldSrv.AgentPort > 0 {
			sshclient.SetAgentCertPin(oldSrv.Host, oldSrv.AgentPort, "")
			h.saveAgentCertPin(oldSrv.Host, oldSrv.AgentPort, "")
		}
		if oldSrv.AuthMode == "peer" {
			_ = h.store.UnpairServer(id)
		}
		h.invalidateServerBinCache(id)
	}
	if err := h.store.SetHostKey(id, ""); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	p, _ := h.probeServerFresh(id)
	perr := ""
	if p != nil {
		perr = p.Error
	}
	log.Printf("host key reset for server %d by %s", id, r.Header.Get("X-MC-User"))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "probe_error": perr})
}

func (h *Handler) handleService(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	switch req.Action {
	case "status", "start", "stop", "restart", "logs":
	default:
		fail(w, http.StatusBadRequest, "unsupported action")
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	svc := h.store.GetSettings().ServiceName
	if !validServiceRe.MatchString(svc) {
		fail(w, http.StatusBadRequest, "invalid service name in Settings")
		return
	}
	if req.Action != "status" && req.Action != "logs" {
		log.Printf("service %s %s on server %d by %s", req.Action, svc, id, r.Header.Get("X-MC-User"))
	}
	var svcCmd string
	svcQ := sshclient.ShQuote(svc)
	switch req.Action {
	case "logs":
		svcCmd = "journalctl -u " + svcQ + " -n 120 --no-pager 2>&1"
	case "status":
		svcCmd = "systemctl status " + svcQ + " --no-pager -l 2>&1 | head -n 40"
	default:
		svcCmd = "systemctl " + req.Action + " " + svcQ + " 2>&1; echo; systemctl is-active " + svcQ + " 2>&1"
	}
	res := h.runOnServer(srv, svcCmd, 40*time.Second)
	if res.Err != nil && !sshclient.IsExitError(res.Err) {
		fail(w, http.StatusBadGateway, res.Err.Error())
		return
	}
	if srv.HostKey == "" && res.HostKey != "" {
		_ = h.store.SetHostKey(srv.ID, res.HostKey)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": res.Output})
}

func (h *Handler) handleExec(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Command string `json:"command"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	req.Command = strings.ReplaceAll(req.Command, "\r\n", "\n")
	req.Command = strings.TrimSpace(req.Command)
	if req.Command == "" || len(req.Command) > 32000 {
		fail(w, http.StatusBadRequest, "command is empty or too long (max 32000 chars)")
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	log.Printf("remote exec on server %d by %s: %q", id, r.Header.Get("X-MC-User"), req.Command)
	res := h.runOnServer(srv, "export TERM=xterm-256color COLORTERM=truecolor; "+req.Command, 60*time.Second)
	exit := ""
	if res.Err != nil {
		if !sshclient.IsExitError(res.Err) {
			fail(w, http.StatusBadGateway, res.Err.Error())
			return
		}
		exit = res.Err.Error()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": res.Output, "exit": exit})
}

// ---------------------------------------------------------------------------
// Settings & password
// ---------------------------------------------------------------------------


func (h *Handler) handleLocalExec(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Command string `json:"command"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	cmdStr := strings.TrimSpace(req.Command)
	if cmdStr == "" {
		fail(w, http.StatusBadRequest, "command is empty")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "-c", cmdStr)
	cmd.Env = append(os.Environ(), "TERM=xterm-256color", "COLORTERM=truecolor", "CLICOLOR_FORCE=1")
	out, err := cmd.CombinedOutput()
	if len(out) > 200000 {
		out = out[:200000]
	}
	exitCode := 0
	errMsg := ""
	if ctx.Err() == context.DeadlineExceeded {
		exitCode = 124
		errMsg = "command timed out (30s)"
	} else if err != nil {
		exitCode = 1
		if ee, ok := err.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		} else {
			errMsg = err.Error()
		}
	}
	logCmd := cmdStr
	if len(logCmd) > 80 {
		logCmd = logCmd[:80] + "..."
	}
	h.logAudit(r.Header.Get("X-MC-User"), "POST", r.URL.Path, "Local Master Exec: "+logCmd)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"output": string(out),
		"exit":   exitCode,
		"error":  errMsg,
	})
}

func (h *Handler) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	st := h.store.GetSettings()
	user := r.Header.Get("X-MC-User")
	if st.TwoFAEnabled {
		st.TwoFASecret = ""
	}
	if strings.HasPrefix(user, "viewer:") || strings.HasPrefix(user, "operator:") {
		st.TwoFASecret = ""
		st.DefaultSSHPass = ""
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": st, "version": version.Current})
}

func (h *Handler) handleSaveSettings(w http.ResponseWriter, r *http.Request) {
	var st db.Settings
	if !readJSON(w, r, &st) {
		return
	}
	for _, u := range []string{st.GitHubRepoURL, st.IranMirrorURL, st.PanelGitHubURL, st.PanelMirrorURL} {
		u = strings.TrimSpace(u)
		if u != "" && !validURLRe.MatchString(strings.TrimRight(u, "/")) {
			fail(w, http.StatusBadRequest, "invalid URL: only http(s) URLs with letters, digits and . _ ~ : / @ % + - are allowed")
			return
		}
	}
	st.GitHubRepoURL = strings.TrimSpace(st.GitHubRepoURL)
	st.IranMirrorURL = strings.TrimSpace(st.IranMirrorURL)
	st.PanelGitHubURL = strings.TrimSpace(st.PanelGitHubURL)
	st.PanelMirrorURL = strings.TrimSpace(st.PanelMirrorURL)
	st.ServiceName = strings.TrimSpace(st.ServiceName)
	if st.ServiceName != "" && !validServiceRe.MatchString(st.ServiceName) {
		fail(w, http.StatusBadRequest, "invalid service name")
		return
	}
	if st.ProbeInterval < 0 {
		st.ProbeInterval = 0
	}
	if st.ProbeInterval > 1440 {
		st.ProbeInterval = 1440
	}
	if err := h.store.SaveSettings(st); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) resolveAdminUser(user string) string {
	if user == "" || strings.HasPrefix(user, "tg:") {
		if u := h.store.PrimaryAdminUsername(); u != "" {
			return u
		}
		return "admin"
	}
	return user
}

func (h *Handler) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	user := h.resolveAdminUser(r.Header.Get("X-MC-User"))
	ip := clientIP(r)
	if d := h.limiter.wait(ip); d > 0 {
		fail(w, http.StatusTooManyRequests, "too many attempts, retry later")
		return
	}
	if !h.store.VerifyUser(user, req.CurrentPassword) {
		h.limiter.fail(ip)
		fail(w, http.StatusForbidden, "current password is incorrect")
		return
	}
	h.limiter.ok(ip)
	if len(req.NewPassword) < db.MinPasswordLen {
		fail(w, http.StatusBadRequest, "password must be at least 8 characters")
		return
	}
	if err := h.store.UpdateUserPassword(user, req.NewPassword); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	// All previously issued tokens are now invalid (they embed the old password tag); hand out a fresh one.
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "token": h.makeToken(user)})
}

// ---------------------------------------------------------------------------
// Updates
// ---------------------------------------------------------------------------

func (h *Handler) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	st := h.store.GetSettings()
	res := updater.CheckAll(st.PanelGitHubURL, st.PanelMirrorURL, h.githubSocksProxy(), st.BetaBuilds, st.InstalledBetaBuild)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "check": res})
}

func (h *Handler) handleUpdateStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": updater.GetJobStatus()})
}

func (h *Handler) handleUpdateRemote(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Source string `json:"source"` // "github", "mirror", "beta", "beta_mirror"
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
	req.Source = strings.TrimSpace(strings.ToLower(req.Source))
	if req.Source != "mirror" && req.Source != "beta" && req.Source != "beta_mirror" {
		req.Source = "github"
	}
	st := h.store.GetSettings()
	log.Printf("remote update requested from %s by %s", req.Source, r.Header.Get("X-MC-User"))

	// Run optional Telegram pre-update backup IN PARALLEL with the download so HTTP responds immediately
	// and pre-update backup adds zero extra latency to panel updates.
	bakDone := make(chan struct{})
	go func(src string) {
		defer close(bakDone)
		h.maybeSendPreUpdateBackup(src)
	}(req.Source)

	err := updater.StartRemoteUpdate(req.Source, st.PanelGitHubURL, st.PanelMirrorURL, h.githubSocksProxy(), st.AllowUnverified, func(build int) {
		_ = h.store.SetInstalledBetaBuild(build)
		if build > 0 {
			_ = h.store.SetSetting("beta_builds", "1")
		} else {
			_ = h.store.SetSetting("beta_builds", "0")
		}
	}, func() {
		select {
		case <-bakDone:
		case <-time.After(8 * time.Second):
			log.Printf("[telegram] pre-update backup still running after 8s; proceeding with panel restart")
		}
		time.Sleep(1000 * time.Millisecond)
		h.requestShutdown()
	})
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "started": true, "source": req.Source})
}

func (h *Handler) handleUpdateUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 350<<20)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		fail(w, http.StatusBadRequest, "failed to parse upload (max 350MB)")
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		fail(w, http.StatusBadRequest, "update package (.tar.gz / .zip) is required")
		return
	}
	defer file.Close()

	origName := "offline-package.tar.gz"
	if hdr != nil && strings.TrimSpace(hdr.Filename) != "" {
		origName = filepath.Base(strings.TrimSpace(hdr.Filename))
	}
	suffix := ".pkg"
	lowName := strings.ToLower(origName)
	switch {
	case strings.HasSuffix(lowName, ".tar.gz"):
		suffix = ".tar.gz"
	case strings.HasSuffix(lowName, ".tgz"):
		suffix = ".tgz"
	case strings.HasSuffix(lowName, ".tar"):
		suffix = ".tar"
	case strings.HasSuffix(lowName, ".zip"):
		suffix = ".zip"
	}

	tmpFile, err := os.CreateTemp("", "mcontrol-offline-*"+suffix)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	tmpPath := tmpFile.Name()

	if _, err := io.Copy(tmpFile, file); err != nil {
		tmpFile.Close()
		os.Remove(tmpPath)
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	tmpFile.Close()

	log.Printf("offline update uploaded by %s (file=%s)", r.Header.Get("X-MC-User"), origName)
	h.logAudit(r.Header.Get("X-MC-User"), r.Method, r.URL.Path, "offline-upload="+origName)
	bakDone := make(chan struct{})
	go func() {
		defer close(bakDone)
		h.maybeSendPreUpdateBackup("offline-pkg")
	}()
	err = updater.StartOfflinePackageUpdate(tmpPath, origName, func() {
		select {
		case <-bakDone:
		case <-time.After(8 * time.Second):
		}
		time.Sleep(1000 * time.Millisecond)
		h.requestShutdown()
	})
	if err != nil {
		os.Remove(tmpPath)
		fail(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "started": true})
}

// ---------------------------------------------------------------------------
// Local info, backup & restore
// ---------------------------------------------------------------------------

func (h *Handler) handleLocalStats(w http.ResponseWriter, r *http.Request) {
	st := sysinfo.Collect()
	if !isPublicIPv4Addr(st.IPv4) {
		if pub := strings.TrimSpace(h.masterPublicIP()); isPublicIPv4Addr(pub) {
			st.IPv4 = pub
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "stats": st})
}

func (h *Handler) handleLocalLogs(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "journalctl", "-u", "mcontrol.service", "-n", "80", "--no-pager").CombinedOutput()
	if err != nil && len(out) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "logs": "journalctl unavailable or no logs yet."})
		return
	}
	logs := string(out)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "logs": logs})
}

// handleBackupDB returns a ZIP with a consistent database snapshot AND the encryption key,
// because the stored SSH credentials cannot be decrypted without the key.
type backupMeta struct {
	Version                string              `json:"version"`
	Full                   bool                `json:"full"`
	Sections               []string            `json:"sections"`
	CreatedAt              int64               `json:"created_at"`
	SHA256DB               string              `json:"sha256_db,omitempty"`
	SHA256Key              string              `json:"sha256_key,omitempty"`
	HasPanelSSL            bool                `json:"has_panel_ssl,omitempty"`
	StorageBoxFiles        int                 `json:"storage_box_files,omitempty"`
	TenantsCount           int                 `json:"tenants_count,omitempty"`
	OmittedStorageBox      bool                `json:"omitted_storage_box,omitempty"`
	OmittedTenants         bool                `json:"omitted_tenants,omitempty"`
	SkippedStorageBoxFiles int                 `json:"skipped_storage_box_files,omitempty"`
	SkippedTenantFiles     int                 `json:"skipped_tenant_files,omitempty"`
	Summary                *db.BackupDBSummary `json:"summary,omitempty"`
}

func parseBackupSections(raw string) (map[string]bool, []string, bool) {
	raw = strings.TrimSpace(strings.ToLower(raw))
	allList := []string{"servers", "tunnels", "monitors", "settings", "ssl", "tenants"}
	if raw == "" || raw == "full" || raw == "all" {
		m := map[string]bool{}
		for _, k := range allList {
			m[k] = true
		}
		return m, allList, true
	}
	valid := map[string]bool{"servers": true, "tunnels": true, "monitors": true, "settings": true, "ssl": true, "tenants": true}
	m := map[string]bool{}
	var list []string
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if valid[p] && !m[p] {
			m[p] = true
			list = append(list, p)
		}
	}
	if len(list) == 0 {
		for _, k := range allList {
			m[k] = true
		}
		return m, allList, true
	}
	isFull := len(list) == len(allList)
	return m, list, isFull
}

type backupZipBlob struct {
	name string
	data []byte
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func writeFileAtomic(dest string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0750); err != nil {
		return err
	}
	tmp := dest + ".restore.tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dest); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (h *Handler) collectStorageBoxZipEntries(maxTotalBytes, maxFileBytes int64) ([]backupZipBlob, int) {
	sbDir := h.storageBoxDir()
	info, err := os.Stat(sbDir)
	if err != nil || !info.IsDir() {
		return nil, 0
	}
	var out []backupZipBlob
	var acc int64
	skipped := 0
	_ = filepath.Walk(sbDir, func(p string, fi os.FileInfo, werr error) error {
		if werr != nil || fi == nil || fi.IsDir() {
			return nil
		}
		if strings.HasPrefix(fi.Name(), ".") || strings.HasSuffix(fi.Name(), ".tmp") {
			return nil
		}
		if (maxFileBytes > 0 && fi.Size() > maxFileBytes) || (maxTotalBytes > 0 && acc+fi.Size() > maxTotalBytes) {
			skipped++
			return nil
		}
		rel, rerr := filepath.Rel(sbDir, p)
		if rerr != nil {
			skipped++
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			skipped++
			return nil
		}
		acc += int64(len(raw))
		out = append(out, backupZipBlob{
			name: "storage-box/" + filepath.ToSlash(rel),
			data: raw,
		})
		return nil
	})
	return out, skipped
}

func (h *Handler) restoreStorageBoxZipEntries(blobs []backupZipBlob, cleanFirst bool) int {
	sbDir := h.storageBoxDir()
	if cleanFirst {
		_ = os.RemoveAll(sbDir)
	}
	if len(blobs) == 0 {
		return 0
	}
	_ = os.MkdirAll(sbDir, 0750)
	baseAbs, _ := filepath.Abs(sbDir)
	restored := 0
	for _, b := range blobs {
		rel := strings.TrimPrefix(filepath.ToSlash(b.name), "storage-box/")
		clean, err := sanitizeStorageBoxPath(rel)
		if err != nil {
			continue
		}
		dest := filepath.Join(sbDir, filepath.FromSlash(clean))
		absDest, aerr := filepath.Abs(dest)
		if aerr != nil || !strings.HasPrefix(absDest, baseAbs+string(filepath.Separator)) {
			continue
		}
		perm := os.FileMode(0640)
		if strings.HasSuffix(clean, "privkey.pem") || strings.HasSuffix(clean, "pem.key") {
			perm = 0600
		}
		if err := writeFileAtomic(dest, b.data, perm); err == nil {
			restored++
		}
	}
	return restored
}

// mirrorStorageBoxCertsToRootCer mirrors restored Storage Box cert/<domain> bundles
// back into /root/cer/<domain>/ on Linux so external services (Xray, 3x-ui, Nginx) keep working.
func (h *Handler) mirrorStorageBoxCertsToRootCer() {
	if runtime.GOOS != "linux" {
		return
	}
	certRoot := filepath.Join(h.storageBoxDir(), "cert")
	entries, err := os.ReadDir(certRoot)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dom := e.Name()
		domDir := filepath.Join(certRoot, dom)
		certBytes, e1 := os.ReadFile(filepath.Join(domDir, "fullchain.pem"))
		if e1 != nil {
			certBytes, e1 = os.ReadFile(filepath.Join(domDir, "fullchain.key"))
		}
		keyBytes, e2 := os.ReadFile(filepath.Join(domDir, "privkey.pem"))
		if e2 != nil {
			keyBytes, e2 = os.ReadFile(filepath.Join(domDir, "pem.key"))
		}
		if e1 == nil && e2 == nil && len(certBytes) > 0 && len(keyBytes) > 0 {
			exportCertToRootCer(dom, certBytes, keyBytes)
		}
	}
}

func snapshotSQLiteReliable(srcPath, dstPath string) ([]byte, error) {
	err := db.SnapshotFile(srcPath, dstPath)
	if err != nil {
		time.Sleep(250 * time.Millisecond)
		err = db.SnapshotFile(srcPath, dstPath)
	}
	if err != nil {
		return nil, fmt.Errorf("consistent SQLite snapshot of %s failed: %w", filepath.Base(srcPath), err)
	}
	return os.ReadFile(dstPath)
}

// collectSaaSTenantZipEntries snapshots saas_master.db and all tenants/u_<id>/* databases, keys, SSL, and storage-box files.
// It fails loudly if any SaaS SQLite database cannot be snapshotted cleanly or exceeds maxTotalBytes,
// so a backup never contains a half-migrated or WAL-inconsistent SaaS tenant set.
func (h *Handler) collectSaaSTenantZipEntries(maxTotalBytes, maxSBFileBytes int64) ([]backupZipBlob, int, int, error) {
	dataDir := h.store.DataDir()
	masterPath := filepath.Join(dataDir, "saas_master.db")
	tenantsRoot := filepath.Join(dataDir, "tenants")

	tmpDir, err := os.MkdirTemp("", "mcontrol-saasbak-*")
	if err != nil {
		return nil, 0, 0, err
	}
	defer os.RemoveAll(tmpDir)

	var out []backupZipBlob
	var acc int64
	tenantDirs := 0
	skippedFiles := 0

	if fi, serr := os.Stat(masterPath); serr == nil && !fi.IsDir() && fi.Size() > 0 {
		snapM := filepath.Join(tmpDir, "saas_master.db")
		b, serr := snapshotSQLiteReliable(masterPath, snapM)
		if serr != nil {
			return nil, 0, 0, serr
		}
		if len(b) > 0 {
			if maxTotalBytes > 0 && acc+int64(len(b)) > maxTotalBytes {
				return nil, 0, 0, fmt.Errorf("saas_master.db exceeds backup tenant size limit (%d MB)", maxTotalBytes>>20)
			}
			acc += int64(len(b))
			out = append(out, backupZipBlob{name: "saas/saas_master.db", data: b})
		}
	}

	entries, err := os.ReadDir(tenantsRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return out, 0, 0, nil
		}
		return nil, 0, 0, err
	}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "u_") {
			continue
		}
		tenantDirs++
		tDir := filepath.Join(tenantsRoot, e.Name())
		// Snapshot tenant SQLite cleanly (WAL-safe, no silent raw fallback)
		tDB := filepath.Join(tDir, "mcontrol.db")
		if fi, serr := os.Stat(tDB); serr == nil && !fi.IsDir() && fi.Size() > 0 {
			snapT := filepath.Join(tmpDir, e.Name()+"_mcontrol.db")
			b, serr := snapshotSQLiteReliable(tDB, snapT)
			if serr != nil {
				return nil, 0, 0, fmt.Errorf("tenant %s: %w", e.Name(), serr)
			}
			if len(b) > 0 {
				if maxTotalBytes > 0 && acc+int64(len(b)) > maxTotalBytes {
					return nil, 0, 0, fmt.Errorf("tenant %s database exceeds backup tenant size limit (%d MB)", e.Name(), maxTotalBytes>>20)
				}
				acc += int64(len(b))
				out = append(out, backupZipBlob{name: "saas/tenants/" + e.Name() + "/mcontrol.db", data: b})
			}
		}
		// Copy tenant encryption key & TLS certs
		for _, fname := range []string{".secret.key", "tls.crt", "tls.key"} {
			fp := filepath.Join(tDir, fname)
			b, rerr := os.ReadFile(fp)
			if rerr != nil {
				if os.IsNotExist(rerr) {
					continue
				}
				if fname == ".secret.key" {
					return nil, 0, 0, fmt.Errorf("tenant %s: failed reading .secret.key: %w", e.Name(), rerr)
				}
				continue
			}
			if len(b) > 0 {
				if maxTotalBytes > 0 && acc+int64(len(b)) > maxTotalBytes {
					return nil, 0, 0, fmt.Errorf("tenant %s/%s exceeds backup tenant size limit (%d MB)", e.Name(), fname, maxTotalBytes>>20)
				}
				acc += int64(len(b))
				out = append(out, backupZipBlob{name: "saas/tenants/" + e.Name() + "/" + fname, data: b})
			}
		}
		// Copy tenant storage-box files
		tSB := filepath.Join(tDir, "cache", "storage-box")
		if sfi, serr := os.Stat(tSB); serr == nil && sfi.IsDir() {
			_ = filepath.Walk(tSB, func(p string, fi os.FileInfo, werr error) error {
				if werr != nil || fi == nil || fi.IsDir() || strings.HasPrefix(fi.Name(), ".") || strings.HasSuffix(fi.Name(), ".tmp") {
					return nil
				}
				if (maxSBFileBytes > 0 && fi.Size() > maxSBFileBytes) || (maxTotalBytes > 0 && acc+fi.Size() > maxTotalBytes) {
					skippedFiles++
					return nil
				}
				rel, rerr := filepath.Rel(tSB, p)
				if rerr != nil {
					skippedFiles++
					return nil
				}
				if raw, rerr := os.ReadFile(p); rerr == nil {
					acc += int64(len(raw))
					out = append(out, backupZipBlob{
						name: "saas/tenants/" + e.Name() + "/cache/storage-box/" + filepath.ToSlash(rel),
						data: raw,
					})
				} else {
					skippedFiles++
				}
				return nil
			})
		}
	}
	return out, tenantDirs, skippedFiles, nil
}

func (h *Handler) restoreSaaSTenantZipEntries(blobs []backupZipBlob, cleanFirst bool) int {
	dataDir := h.store.DataDir()
	baseAbs, _ := filepath.Abs(dataDir)
	if cleanFirst {
		_ = os.RemoveAll(filepath.Join(dataDir, "tenants"))
		_ = os.Remove(filepath.Join(dataDir, "saas_master.db"))
		_ = os.Remove(filepath.Join(dataDir, "saas_master.db-wal"))
		_ = os.Remove(filepath.Join(dataDir, "saas_master.db-shm"))
	}
	if len(blobs) == 0 {
		return 0
	}
	restored := 0
	for _, b := range blobs {
		rel := strings.TrimPrefix(filepath.ToSlash(b.name), "saas/")
		rel = strings.TrimLeft(rel, "/")
		if rel == "" || strings.Contains(rel, "..") || strings.Contains(rel, "\x00") {
			continue
		}
		if rel != "saas_master.db" && !strings.HasPrefix(rel, "tenants/u_") {
			continue
		}
		dest := filepath.Join(dataDir, filepath.FromSlash(rel))
		absDest, aerr := filepath.Abs(dest)
		if aerr != nil || !strings.HasPrefix(absDest, baseAbs+string(filepath.Separator)) {
			continue
		}
		_ = os.MkdirAll(filepath.Dir(dest), 0700)
		perm := os.FileMode(0600)
		if strings.Contains(rel, "/cache/storage-box/") {
			perm = 0640
		}
		tmpDest := dest + ".restore.tmp"
		if err := os.WriteFile(tmpDest, b.data, perm); err == nil {
			if strings.HasSuffix(dest, ".db") {
				_ = os.Remove(dest + "-wal")
				_ = os.Remove(dest + "-shm")
			}
			if os.Rename(tmpDest, dest) == nil {
				restored++
			} else {
				_ = os.Remove(tmpDest)
			}
		}
	}
	return restored
}

// reconcileRestoredMasterHost opens the restored panel port in the host firewall (ufw/firewalld/iptables)
// and syncs -port in /etc/systemd/system/mcontrol.service so cloning onto a fresh server never locks out the admin.
func reconcileRestoredMasterHost(portStr string) {
	if runtime.GOOS != "linux" {
		return
	}
	p, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || p < 1 || p > 65535 {
		return
	}
	cmd := fmt.Sprintf(`PORT=%d
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi '^Status: active'; then
  ufw allow "${PORT}/tcp" >/dev/null 2>&1 || true
fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --add-port="${PORT}/tcp" --permanent >/dev/null 2>&1 || true
  firewall-cmd --reload >/dev/null 2>&1 || true
fi
for ipt in iptables ip6tables; do
  command -v "$ipt" >/dev/null 2>&1 || continue
  "$ipt" -w 2 -C INPUT -p tcp --dport "$PORT" -j ACCEPT 2>/dev/null || "$ipt" -w 2 -I INPUT -p tcp --dport "$PORT" -j ACCEPT 2>/dev/null || true
done
if [ -f /etc/systemd/system/mcontrol.service ]; then
  sed -i -E "s/-port [0-9]+/-port ${PORT}/" /etc/systemd/system/mcontrol.service 2>/dev/null || true
  systemctl daemon-reload 2>/dev/null || true
fi`, p)
	_, _ = runBashWithTimeout(20*time.Second, cmd)
}

type backupDLTicketEntry struct {
	handler  *Handler
	sections string
	expires  time.Time
}

var (
	backupDLTicketMu sync.Mutex
	backupDLTickets  = map[string]backupDLTicketEntry{}
)

// HasBackupDLTicket reports whether tok is a valid, unexpired backup download ticket owned by h.
func (h *Handler) HasBackupDLTicket(tok string) bool {
	tok = strings.TrimSpace(tok)
	if h == nil || tok == "" {
		return false
	}
	now := time.Now()
	backupDLTicketMu.Lock()
	ent, ok := backupDLTickets[tok]
	backupDLTicketMu.Unlock()
	return ok && ent.handler == h && !now.After(ent.expires)
}

func (h *Handler) handleBackupDLTicket(w http.ResponseWriter, r *http.Request) {
	if isRestrictedRole(r.Header.Get("X-MC-User")) {
		fail(w, http.StatusForbidden, "admin privileges required")
		return
	}
	var req struct {
		Sections string `json:"sections"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		fail(w, http.StatusInternalServerError, "failed to create download ticket")
		return
	}
	tok := hex.EncodeToString(b[:])
	now := time.Now()
	backupDLTicketMu.Lock()
	for k, v := range backupDLTickets {
		if now.After(v.expires) {
			delete(backupDLTickets, k)
		}
	}
	backupDLTickets[tok] = backupDLTicketEntry{
		handler:  h,
		sections: strings.TrimSpace(req.Sections),
		expires:  now.Add(60 * time.Second),
	}
	backupDLTicketMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ticket": tok, "expires_in": 60})
}

func (h *Handler) handleBackupDownloadGet(w http.ResponseWriter, r *http.Request) {
	if h.lic != nil {
		if locked, _ := h.lic.IsLocked(); locked {
			fail(w, http.StatusLocked, "panel license is locked")
			return
		}
	}
	tok := strings.TrimSpace(r.URL.Query().Get("ticket"))
	if tok == "" {
		fail(w, http.StatusUnauthorized, "missing download ticket")
		return
	}
	now := time.Now()
	backupDLTicketMu.Lock()
	ent, ok := backupDLTickets[tok]
	if ok && ent.handler == h {
		delete(backupDLTickets, tok)
	}
	backupDLTicketMu.Unlock()
	if !ok || ent.handler != h || now.After(ent.expires) {
		fail(w, http.StatusUnauthorized, "invalid or expired download ticket")
		return
	}
	payload, fname, code, err := h.buildBackupArchive(ent.sections)
	if err != nil {
		fail(w, code, err.Error())
		return
	}
	ctype := "application/zip"
	if strings.HasSuffix(fname, ".mcbak") {
		ctype = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", "attachment; filename=\""+fname+"\"")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(payload)
}

// WriteCLIBackup writes a WAL-safe, panel-restorable full backup archive to outPath (adjusting suffix to .mcbak if encrypted).
func (h *Handler) WriteCLIBackup(outPath string) (string, error) {
	payload, fname, _, err := h.buildBackupArchive("full")
	if err != nil {
		return "", err
	}
	dest := strings.TrimSpace(outPath)
	if dest == "" {
		dest = fmt.Sprintf("/root/mcontrol-backup-%s.zip", time.Now().Format("20060102-150405"))
	}
	if strings.HasSuffix(fname, ".mcbak") && !strings.HasSuffix(strings.ToLower(dest), ".mcbak") {
		dest = strings.TrimSuffix(dest, ".zip") + ".mcbak"
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
		return "", err
	}
	tmp := dest + ".tmp"
	if err := os.WriteFile(tmp, payload, 0600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, dest); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return dest, nil
}

type backupArchiveOpts struct {
	skipStorageBox  bool
	skipTenants     bool
	maxSBTotal      int64
	maxSBFile       int64
	maxTenantsTotal int64
	maxTenantSBFile int64
	skipProtect     bool
}

func (h *Handler) buildBackupArchive(sectionsRaw string) ([]byte, string, int, error) {
	return h.buildBackupArchiveOpts(sectionsRaw, backupArchiveOpts{
		maxSBTotal:      512 << 20,
		maxSBFile:       100 << 20,
		maxTenantsTotal: 512 << 20,
		maxTenantSBFile: 100 << 20,
	})
}

func (h *Handler) buildBackupArchiveOpts(sectionsRaw string, opts backupArchiveOpts) ([]byte, string, int, error) {
	secs, secList, isFull := parseBackupSections(sectionsRaw)
	needDB := isFull || secs["servers"] || secs["tunnels"] || secs["monitors"] || secs["settings"]

	type zipEntry struct {
		name string
		data []byte
	}
	var entries []zipEntry
	var shaDB, shaKey string
	var summary *db.BackupDBSummary

	if needDB {
		tmpDir, err := os.MkdirTemp("", "mcontrol-bak-*")
		if err != nil {
			return nil, "", http.StatusInternalServerError, err
		}
		defer os.RemoveAll(tmpDir)

		snap := filepath.Join(tmpDir, "mcontrol.db")
		if err := h.store.Snapshot(snap); err != nil {
			return nil, "", http.StatusInternalServerError, fmt.Errorf("snapshot failed: %w", err)
		}
		if !isFull {
			if err := db.PruneSnapshotForSections(snap, secs); err != nil {
				return nil, "", http.StatusInternalServerError, fmt.Errorf("selective backup failed: %w", err)
			}
		}
		if sum, serr := db.InspectSQLiteBackup(snap); serr == nil {
			summary = &sum
		}
		dbBytes, err := os.ReadFile(snap)
		if err != nil {
			return nil, "", http.StatusInternalServerError, err
		}
		keyBytes, err := os.ReadFile(h.store.KeyPath())
		if err != nil {
			return nil, "", http.StatusInternalServerError, err
		}
		shaDB = sha256HexBytes(dbBytes)
		shaKey = sha256HexBytes(keyBytes)
		entries = append(entries, zipEntry{"mcontrol.db", dbBytes}, zipEntry{".secret.key", keyBytes})
	}

	hasPanelSSL := false
	sbFileCnt := 0
	sbSkipped := 0
	if isFull || secs["ssl"] {
		bCrt, e1 := os.ReadFile(filepath.Join(h.store.DataDir(), "tls.crt"))
		bKey, e2 := os.ReadFile(filepath.Join(h.store.DataDir(), "tls.key"))
		if e1 == nil && e2 == nil && len(bCrt) > 0 && len(bKey) > 0 {
			entries = append(entries, zipEntry{"tls.crt", bCrt}, zipEntry{"tls.key", bKey})
			hasPanelSSL = true
		}
		if !opts.skipStorageBox {
			sbList, skipped := h.collectStorageBoxZipEntries(opts.maxSBTotal, opts.maxSBFile)
			sbSkipped = skipped
			for _, sbEnt := range sbList {
				entries = append(entries, zipEntry{sbEnt.name, sbEnt.data})
				sbFileCnt++
			}
		}
		if !needDB && !secs["tenants"] && !hasPanelSSL && sbFileCnt == 0 {
			return nil, "", http.StatusBadRequest, fmt.Errorf("no SSL certificate (tls.crt / tls.key) or Storage Box certificates found on this panel")
		}
	}

	tenantsCnt := 0
	tenantSkipped := 0
	if (isFull || secs["tenants"]) && !opts.skipTenants {
		tBlobs, tCnt, tSkip, terr := h.collectSaaSTenantZipEntries(opts.maxTenantsTotal, opts.maxTenantSBFile)
		if terr != nil {
			return nil, "", http.StatusInternalServerError, fmt.Errorf("SaaS tenant backup failed: %w", terr)
		}
		tenantsCnt = tCnt
		tenantSkipped = tSkip
		for _, tb := range tBlobs {
			entries = append(entries, zipEntry{tb.name, tb.data})
		}
		if !needDB && !secs["ssl"] && len(tBlobs) == 0 {
			return nil, "", http.StatusBadRequest, fmt.Errorf("no SaaS tenant data found on this panel")
		}
	}

	metaBytes, _ := json.MarshalIndent(backupMeta{
		Version:                version.Current,
		Full:                   isFull,
		Sections:               secList,
		CreatedAt:              time.Now().Unix(),
		SHA256DB:               shaDB,
		SHA256Key:              shaKey,
		HasPanelSSL:            hasPanelSSL,
		StorageBoxFiles:        sbFileCnt,
		TenantsCount:           tenantsCnt,
		OmittedStorageBox:      opts.skipStorageBox,
		OmittedTenants:         opts.skipTenants,
		SkippedStorageBoxFiles: sbSkipped,
		SkippedTenantFiles:     tenantSkipped,
		Summary:                summary,
	}, "", "  ")
	entries = append(entries, zipEntry{"backup-meta.json", metaBytes})

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range entries {
		fw, err := zw.Create(f.name)
		if err != nil {
			return nil, "", http.StatusInternalServerError, err
		}
		if _, err := fw.Write(f.data); err != nil {
			return nil, "", http.StatusInternalServerError, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, "", http.StatusInternalServerError, err
	}
	dt := time.Now().Format("20060102-150405")
	fname := "mcontrol-full-clone-backup-" + dt + ".zip"
	if !isFull {
		fname = "mcontrol-partial-backup-" + dt + ".zip"
	}
	if opts.skipProtect {
		return buf.Bytes(), fname, http.StatusOK, nil
	}
	payload, fname, err := h.protectBackup(buf.Bytes(), fname)
	if err != nil {
		return nil, "", http.StatusInternalServerError, err
	}
	return payload, fname, http.StatusOK, nil
}

func (h *Handler) handleBackupDB(w http.ResponseWriter, r *http.Request) {
	payload, fname, code, err := h.buildBackupArchive(r.URL.Query().Get("sections"))
	if err != nil {
		fail(w, code, err.Error())
		return
	}
	ctype := "application/zip"
	if strings.HasSuffix(fname, ".mcbak") {
		ctype = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", "attachment; filename=\""+fname+"\"")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(payload)
}

func readZipEntry(f *zip.File, max int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(io.LimitReader(rc, max))
}

func (h *Handler) handleSetupInspectBackup(w http.ResponseWriter, r *http.Request) {
	if h.store.IsSetupDone() {
		fail(w, http.StatusForbidden, "setup already completed")
		return
	}
	if !h.requireSetupToken(w, r) {
		return
	}
	h.handleInspectBackup(w, r)
}

func (h *Handler) handleInspectBackup(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 600<<20)
	if err := r.ParseMultipartForm(64 << 20); err != nil {
		fail(w, http.StatusBadRequest, "failed to parse upload (max 550MB)")
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		fail(w, http.StatusBadRequest, "backup file is required")
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 550<<20))
	if err != nil {
		fail(w, http.StatusInternalServerError, "failed to read file")
		return
	}
	data, ok := h.unlockUpload(w, r, data)
	if !ok {
		return
	}
	inspectDBWithKey := func(raw, keyBytes []byte) (*db.BackupDBSummary, error, error) {
		tmpD, err := os.MkdirTemp("", "mcontrol-insp-*")
		if err != nil {
			return nil, err, nil
		}
		defer os.RemoveAll(tmpD)
		p := filepath.Join(tmpD, "insp.db")
		if err := os.WriteFile(p, raw, 0600); err != nil {
			return nil, err, nil
		}
		sum, err := db.InspectSQLiteBackup(p)
		if err != nil {
			return nil, err, nil
		}
		var keyErr error
		if len(keyBytes) >= 32 {
			keyErr = db.VerifyKeyMatchesDB(p, keyBytes)
		} else if curKey, rerr := os.ReadFile(h.store.KeyPath()); rerr == nil && len(curKey) >= 32 {
			keyErr = db.VerifyKeyMatchesDB(p, curKey)
		} else {
			keyErr = fmt.Errorf("encryption key missing")
		}
		return &sum, nil, keyErr
	}

	if !bytes.HasPrefix(data, []byte("PK")) {
		if len(data) >= 16 && bytes.HasPrefix(data, []byte("SQLite format 3\x00")) {
			sum, ierr, keyErr := inspectDBWithKey(data, nil)
			if ierr != nil {
				fail(w, http.StatusBadRequest, ierr.Error())
				return
			}
			keyWarn := ""
			if keyErr != nil {
				keyWarn = keyErr.Error()
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"ok": true, "full": true, "has_db": true, "has_key": false, "key_matches_db": keyErr == nil,
				"key_warning": keyWarn, "has_ssl": false,
				"has_panel_ssl": false, "has_storage_box": false, "has_tenants": false,
				"sections": []string{"servers", "tunnels", "monitors", "settings"},
				"summary":  sum,
			})
			return
		}
		fail(w, http.StatusBadRequest, "invalid backup file (.zip, .mcbak or .db required)")
		return
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		fail(w, http.StatusBadRequest, "invalid zip archive")
		return
	}
	var meta backupMeta
	var dbData, keyData []byte
	hasMeta, hasDB, hasKey, hasCert, hasTLSKey := false, false, false, false, false
	sbFiles, tenantEntries := 0, 0
	tenantSet := map[string]bool{}
	for _, f := range zr.File {
		switch {
		case f.Name == "backup-meta.json":
			if b, e := readZipEntry(f, 128<<10); e == nil && json.Unmarshal(b, &meta) == nil {
				hasMeta = true
			}
		case f.Name == "mcontrol.db":
			hasDB = true
			dbData, _ = readZipEntry(f, 256<<20)
		case f.Name == ".secret.key":
			if kb, e := readZipEntry(f, 4096); e == nil && len(kb) >= 32 {
				hasKey = true
				keyData = kb
			}
		case f.Name == "tls.crt":
			hasCert = true
		case f.Name == "tls.key":
			hasTLSKey = true
		case strings.HasPrefix(f.Name, "storage-box/") && !strings.HasSuffix(f.Name, "/"):
			sbFiles++
		case strings.HasPrefix(f.Name, "saas/") && !strings.HasSuffix(f.Name, "/"):
			tenantEntries++
			if strings.HasPrefix(f.Name, "saas/tenants/") {
				rest := strings.TrimPrefix(f.Name, "saas/tenants/")
				if slash := strings.Index(rest, "/"); slash > 0 {
					tenantSet[rest[:slash]] = true
				}
			}
		}
	}

	var summary *db.BackupDBSummary
	keyMatches := true
	if hasDB && len(dbData) >= 16 {
		if meta.SHA256DB != "" && sha256HexBytes(dbData) != meta.SHA256DB {
			fail(w, http.StatusBadRequest, "backup mcontrol.db checksum mismatch (corrupted archive)")
			return
		}
		if hasKey && meta.SHA256Key != "" && sha256HexBytes(keyData) != meta.SHA256Key {
			fail(w, http.StatusBadRequest, "backup .secret.key checksum mismatch (corrupted archive)")
			return
		}
		sum, ierr, keyErr := inspectDBWithKey(dbData, keyData)
		if ierr != nil {
			fail(w, http.StatusBadRequest, "backup database integrity failed: "+ierr.Error())
			return
		}
		summary = sum
		if keyErr != nil {
			keyMatches = false
			if hasKey {
				fail(w, http.StatusBadRequest, "backup .secret.key cannot decrypt mcontrol.db: "+keyErr.Error())
				return
			}
		}
	} else if hasKey && meta.SHA256Key != "" && sha256HexBytes(keyData) != meta.SHA256Key {
		fail(w, http.StatusBadRequest, "backup .secret.key checksum mismatch (corrupted archive)")
		return
	}

	hasPanelSSL := hasCert && hasTLSKey
	hasStorageBox := sbFiles > 0
	hasSSL := hasPanelSSL || hasStorageBox
	hasTenants := tenantEntries > 0
	tenantsCnt := len(tenantSet)
	if tenantsCnt == 0 && meta.TenantsCount > 0 {
		tenantsCnt = meta.TenantsCount
	}

	sections := meta.Sections
	isFull := meta.Full
	if !hasMeta || len(sections) == 0 {
		isFull = hasDB && (summary == nil || summary.Users > 0)
		sections = []string{}
		if hasDB {
			sections = append(sections, "servers", "tunnels", "monitors", "settings")
		}
		if hasSSL {
			sections = append(sections, "ssl")
		}
		if hasTenants {
			sections = append(sections, "tenants")
		}
	}
	keepSec := map[string]bool{}
	for _, s := range sections {
		keepSec[s] = true
	}
	if hasSSL {
		keepSec["ssl"] = true
	} else {
		delete(keepSec, "ssl")
	}
	if hasTenants {
		keepSec["tenants"] = true
	} else {
		delete(keepSec, "tenants")
	}
	finalSecs := make([]string, 0, 6)
	for _, k := range []string{"servers", "tunnels", "monitors", "settings", "ssl", "tenants"} {
		if keepSec[k] {
			finalSecs = append(finalSecs, k)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                        true,
		"full":                      isFull,
		"has_db":                    hasDB,
		"has_key":                   hasKey,
		"key_matches_db":            keyMatches,
		"has_ssl":                   hasSSL,
		"has_panel_ssl":             hasPanelSSL,
		"has_storage_box":           hasStorageBox,
		"storage_box_files":         sbFiles,
		"has_tenants":               hasTenants,
		"tenants_count":             tenantsCnt,
		"omitted_storage_box":       meta.OmittedStorageBox,
		"omitted_tenants":           meta.OmittedTenants,
		"skipped_storage_box_files": meta.SkippedStorageBoxFiles,
		"skipped_tenant_files":      meta.SkippedTenantFiles,
		"sections":                  finalSecs,
		"version":                   meta.Version,
		"created_at":                meta.CreatedAt,
		"summary":                   summary,
	})
}

type fullRestoreOutcome struct {
	RestoredPort      string
	RestoredWebPath   string
	RestoredHTTPS     bool
	RestoredDomain    string
	RestoredStrictDom bool
	Summary           db.BackupDBSummary
	Message           string
	Legacy            bool
	OmittedStorageBox bool
	OmittedTenants    bool
}

// applyFullRestoreBytes validates and atomically applies a full MControl backup archive
// (.zip, encrypted .mcbak, or legacy .db) BEFORE returning. Shared by Web UI, Setup, Telegram, and CLI.
func (h *Handler) applyFullRestoreBytes(data []byte, passphrase, actor string) (*fullRestoreOutcome, int, error) {
	h.restoreMu.Lock()
	defer h.restoreMu.Unlock()

	if bytes.HasPrefix(data, []byte(backupMagic)) {
		pass := passphrase
		if pass == "" {
			pass = h.backupPassphrase()
		}
		plain, derr := openBackup(data, pass)
		if derr != nil {
			return nil, http.StatusBadRequest, derr
		}
		data = plain
	}

	var meta backupMeta
	hasMeta := false
	var dbData, keyData, certData, tlsKeyData []byte
	var sbBlobs, saasBlobs []backupZipBlob
	legacy := false

	if bytes.HasPrefix(data, []byte("PK")) {
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil, http.StatusBadRequest, fmt.Errorf("invalid backup archive: %w", err)
		}
		var totalUnpacked int64
		const maxRestoreUnpacked = 1024 << 20
		for _, f := range zr.File {
			switch {
			case f.Name == "backup-meta.json":
				if mb, merr := readZipEntry(f, 128<<10); merr == nil && json.Unmarshal(mb, &meta) == nil {
					hasMeta = true
				}
			case f.Name == "mcontrol.db":
				dbData, err = readZipEntry(f, 256<<20)
				totalUnpacked += int64(len(dbData))
			case f.Name == ".secret.key":
				keyData, err = readZipEntry(f, 4096)
				totalUnpacked += int64(len(keyData))
			case f.Name == "tls.crt":
				certData, err = readZipEntry(f, 256<<10)
				totalUnpacked += int64(len(certData))
			case f.Name == "tls.key":
				tlsKeyData, err = readZipEntry(f, 256<<10)
				totalUnpacked += int64(len(tlsKeyData))
			case strings.HasPrefix(f.Name, "storage-box/") && !strings.HasSuffix(f.Name, "/"):
				var b []byte
				b, err = readZipEntry(f, 100<<20)
				if err == nil {
					totalUnpacked += int64(len(b))
					sbBlobs = append(sbBlobs, backupZipBlob{name: f.Name, data: b})
				}
			case strings.HasPrefix(f.Name, "saas/") && !strings.HasSuffix(f.Name, "/"):
				var b []byte
				b, err = readZipEntry(f, 256<<20)
				if err == nil {
					totalUnpacked += int64(len(b))
					saasBlobs = append(saasBlobs, backupZipBlob{name: f.Name, data: b})
				}
			}
			if err != nil {
				return nil, http.StatusBadRequest, fmt.Errorf("corrupt backup archive: %w", err)
			}
			if totalUnpacked > maxRestoreUnpacked {
				return nil, http.StatusRequestEntityTooLarge, fmt.Errorf("backup archive expands beyond 1GB limit")
			}
		}
	} else {
		dbData = data
		legacy = true
	}

	if hasMeta && !meta.Full {
		return nil, http.StatusBadRequest, fmt.Errorf("this archive is a partial backup (%s); select modular/selective restore instead of full clone restore", strings.Join(meta.Sections, ", "))
	}
	if !legacy {
		if len(dbData) == 0 {
			return nil, http.StatusBadRequest, fmt.Errorf("backup archive has no mcontrol.db")
		}
		if len(keyData) < 32 {
			return nil, http.StatusBadRequest, fmt.Errorf("backup archive has no valid .secret.key")
		}
	}
	if len(dbData) < 16 || !bytes.HasPrefix(dbData, []byte("SQLite format 3\x00")) {
		return nil, http.StatusBadRequest, fmt.Errorf("invalid SQLite database file")
	}
	if meta.SHA256DB != "" && sha256HexBytes(dbData) != meta.SHA256DB {
		return nil, http.StatusBadRequest, fmt.Errorf("backup mcontrol.db checksum verification failed")
	}
	if len(keyData) > 0 && meta.SHA256Key != "" && sha256HexBytes(keyData) != meta.SHA256Key {
		return nil, http.StatusBadRequest, fmt.Errorf("backup .secret.key checksum verification failed")
	}

	dbPath := h.store.DBPath()
	tmpPath := dbPath + ".restore.tmp"
	if err := os.WriteFile(tmpPath, dbData, 0600); err != nil {
		return nil, http.StatusInternalServerError, err
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	// Verify SQLite integrity & admin presence BEFORE stopping any live services.
	sum, qerr := db.InspectSQLiteBackup(tmpPath)
	if qerr != nil {
		return nil, http.StatusBadRequest, fmt.Errorf("backup database failed integrity check: %w", qerr)
	}
	if sum.Users == 0 {
		return nil, http.StatusBadRequest, fmt.Errorf("backup database contains 0 admin users; refusing full restore to prevent panel lockout")
	}

	// Verify encryption key actually decrypts the backup DB BEFORE touching live state.
	effectiveKey := keyData
	if legacy {
		var rerr error
		effectiveKey, rerr = os.ReadFile(h.store.KeyPath())
		if rerr != nil || len(effectiveKey) < 32 {
			return nil, http.StatusBadRequest, fmt.Errorf("legacy .db restore requires an existing matching .secret.key; restore a full .zip/.mcbak backup instead")
		}
	}
	if kerr := db.VerifyKeyMatchesDB(tmpPath, effectiveKey); kerr != nil {
		if legacy {
			return nil, http.StatusBadRequest, fmt.Errorf("legacy .db cannot be decrypted by this server's .secret.key (%v); restore a full .zip/.mcbak archive containing .secret.key", kerr)
		}
		return nil, http.StatusBadRequest, fmt.Errorf("backup .secret.key cannot decrypt mcontrol.db: %w", kerr)
	}

	restoredPort := sum.PanelPort
	if restoredPort == "" {
		restoredPort = h.currentPort
	}
	tlsValid := false
	if len(certData) > 0 && len(tlsKeyData) > 0 {
		if _, kerr := tls.X509KeyPair(certData, tlsKeyData); kerr == nil {
			tlsValid = true
		} else {
			log.Printf("restore skipped invalid TLS keypair in backup: %v", kerr)
		}
	}

	// All preflight checks succeeded. Stop background loops & SaaS tenant DBs before swapping files.
	h.Stop()
	h.callBeforeRestore()

	dataDir := h.store.DataDir()
	crtPath := filepath.Join(dataDir, "tls.crt")
	tlsKeyPath := filepath.Join(dataDir, "tls.key")
	restoredHTTPS := false
	if tlsValid {
		if err := writeFileAtomic(crtPath, certData, 0600); err != nil {
			log.Printf("restore warning: writing tls.crt failed: %v", err)
		}
		if err := writeFileAtomic(tlsKeyPath, tlsKeyData, 0600); err != nil {
			log.Printf("restore warning: writing tls.key failed: %v", err)
		}
		exportCertToRootCer(sum.ListenDomain, certData, tlsKeyData)
		restoredHTTPS = true
	} else if !legacy {
		// Full non-SSL backup: clear stale TLS certs from target server so panel starts cleanly on HTTP.
		_ = os.Remove(crtPath)
		_ = os.Remove(tlsKeyPath)
		restoredHTTPS = false
	} else {
		_, e1 := os.Stat(crtPath)
		_, e2 := os.Stat(tlsKeyPath)
		restoredHTTPS = (e1 == nil && e2 == nil)
	}

	if !legacy && !meta.OmittedStorageBox {
		_ = h.restoreStorageBoxZipEntries(sbBlobs, true)
		h.mirrorStorageBoxCertsToRootCer()
	}
	if !legacy && !meta.OmittedTenants {
		_ = h.restoreSaaSTenantZipEntries(saasBlobs, true)
	}

	reconcileRestoredMasterHost(restoredPort)

	if err := h.store.ReplaceFiles(tmpPath, keyData); err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("failed to apply restored database: %w", err)
	}
	cleanupTmp = false

	msg := fmt.Sprintf("Full 1:1 server clone restored (%d servers, %d tunnels, %d monitors). Opening port %s & restarting MControl...",
		sum.Servers, sum.Tunnels, sum.Monitors, restoredPort)
	if legacy {
		msg = fmt.Sprintf("Legacy .db restored (%d servers, %d tunnels, %d monitors) and verified with existing key. Restarting MControl...",
			sum.Servers, sum.Tunnels, sum.Monitors)
	} else if meta.OmittedStorageBox || meta.OmittedTenants {
		msg += " (Compact archive: existing Storage Box / SaaS files preserved.)"
	}
	log.Printf("full 1:1 server restore completed by %s (port=%s path=/%s https=%v sb=%d saas=%d omitted_sb=%v omitted_saas=%v)",
		actor, restoredPort, sum.WebPath, restoredHTTPS, len(sbBlobs), len(saasBlobs), meta.OmittedStorageBox, meta.OmittedTenants)

	return &fullRestoreOutcome{
		RestoredPort:      restoredPort,
		RestoredWebPath:   sum.WebPath,
		RestoredHTTPS:     restoredHTTPS,
		RestoredDomain:    sum.ListenDomain,
		RestoredStrictDom: sum.StrictDomain,
		Summary:           sum,
		Message:           msg,
		Legacy:            legacy,
		OmittedStorageBox: meta.OmittedStorageBox,
		OmittedTenants:    meta.OmittedTenants,
	}, http.StatusOK, nil
}

// ApplyCLIRestore restores a full backup file (.zip, .mcbak, or .db) from disk for offline/CLI disaster recovery.
func (h *Handler) ApplyCLIRestore(bakPath, passphrase string) (string, error) {
	bakPath = strings.TrimSpace(bakPath)
	if bakPath == "" {
		return "", fmt.Errorf("backup file path is required")
	}
	raw, err := os.ReadFile(bakPath)
	if err != nil {
		return "", fmt.Errorf("read backup file: %w", err)
	}
	out, _, err := h.applyFullRestoreBytes(raw, passphrase, "cli")
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("Restored %d servers, %d tunnels, %d monitors (port=%s, https=%v, domain=%s)",
		out.Summary.Servers, out.Summary.Tunnels, out.Summary.Monitors, out.RestoredPort, out.RestoredHTTPS, out.RestoredDomain), nil
}

func (h *Handler) handleSetupRestore(w http.ResponseWriter, r *http.Request) {
	if h.store.IsSetupDone() {
		fail(w, http.StatusForbidden, "setup already completed")
		return
	}
	if !h.requireSetupToken(w, r) {
		return
	}
	h.executeBackupRestore(w, r, true)
}

func (h *Handler) handleRestoreDB(w http.ResponseWriter, r *http.Request) {
	h.executeBackupRestore(w, r, false)
}

func (h *Handler) executeBackupRestore(w http.ResponseWriter, r *http.Request, forceFull bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 600<<20)
	if err := r.ParseMultipartForm(64 << 20); err != nil {
		fail(w, http.StatusBadRequest, "failed to parse upload (max 550MB)")
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		fail(w, http.StatusBadRequest, "backup file (.zip, .mcbak or .db) is required")
		return
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, 550<<20))
	if err != nil {
		fail(w, http.StatusInternalServerError, "failed to read upload")
		return
	}
	data, ok := h.unlockUpload(w, r, data)
	if !ok {
		return
	}

	secs, _, isFull := parseBackupSections(r.FormValue("sections"))
	if forceFull || strings.EqualFold(strings.TrimSpace(r.FormValue("full")), "1") || strings.EqualFold(strings.TrimSpace(r.FormValue("full")), "true") {
		isFull = true
	}

	// Full 1:1 Server Clone Restore path (synchronous atomic apply before responding!)
	if isFull {
		actor := r.Header.Get("X-MC-User")
		if actor == "" && forceFull {
			actor = "first-time-setup"
		}
		out, code, rerr := h.applyFullRestoreBytes(data, "", actor)
		if rerr != nil {
			fail(w, code, rerr.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                     true,
			"restarting":             true,
			"restored_port":          out.RestoredPort,
			"restored_web_path":      out.RestoredWebPath,
			"restored_https":         out.RestoredHTTPS,
			"restored_domain":        out.RestoredDomain,
			"restored_strict_domain": out.RestoredStrictDom,
			"omitted_storage_box":    out.OmittedStorageBox,
			"omitted_tenants":        out.OmittedTenants,
			"summary":                out.Summary,
			"message":                out.Message,
		})
		h.triggerRestart(700 * time.Millisecond)
		return
	}

	// Selective / Modular Restore path
	h.restoreMu.Lock()
	defer h.restoreMu.Unlock()

	var meta backupMeta
	var dbData, keyData, certData, tlsKeyData []byte
	var sbBlobs, saasBlobs []backupZipBlob
	if bytes.HasPrefix(data, []byte("PK")) {
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			fail(w, http.StatusBadRequest, "invalid backup archive")
			return
		}
		var totalUnpacked int64
		const maxRestoreUnpacked = 1024 << 20
		for _, f := range zr.File {
			switch {
			case f.Name == "backup-meta.json":
				if mb, merr := readZipEntry(f, 128<<10); merr == nil {
					_ = json.Unmarshal(mb, &meta)
				}
			case f.Name == "mcontrol.db":
				dbData, err = readZipEntry(f, 256<<20)
				totalUnpacked += int64(len(dbData))
			case f.Name == ".secret.key":
				keyData, err = readZipEntry(f, 4096)
				totalUnpacked += int64(len(keyData))
			case f.Name == "tls.crt":
				certData, err = readZipEntry(f, 256<<10)
				totalUnpacked += int64(len(certData))
			case f.Name == "tls.key":
				tlsKeyData, err = readZipEntry(f, 256<<10)
				totalUnpacked += int64(len(tlsKeyData))
			case strings.HasPrefix(f.Name, "storage-box/") && !strings.HasSuffix(f.Name, "/"):
				var b []byte
				b, err = readZipEntry(f, 100<<20)
				if err == nil {
					totalUnpacked += int64(len(b))
					sbBlobs = append(sbBlobs, backupZipBlob{name: f.Name, data: b})
				}
			case strings.HasPrefix(f.Name, "saas/") && !strings.HasSuffix(f.Name, "/"):
				var b []byte
				b, err = readZipEntry(f, 256<<20)
				if err == nil {
					totalUnpacked += int64(len(b))
					saasBlobs = append(saasBlobs, backupZipBlob{name: f.Name, data: b})
				}
			}
			if err != nil {
				fail(w, http.StatusBadRequest, "corrupt backup archive: "+err.Error())
				return
			}
			if totalUnpacked > maxRestoreUnpacked {
				fail(w, http.StatusRequestEntityTooLarge, "backup archive expands beyond 1GB limit")
				return
			}
		}
	} else {
		dbData = data
	}

	if len(dbData) > 0 && meta.SHA256DB != "" && sha256HexBytes(dbData) != meta.SHA256DB {
		fail(w, http.StatusBadRequest, "backup mcontrol.db checksum verification failed")
		return
	}
	if len(keyData) > 0 && meta.SHA256Key != "" && sha256HexBytes(keyData) != meta.SHA256Key {
		fail(w, http.StatusBadRequest, "backup .secret.key checksum verification failed")
		return
	}

	var restored []string
	needRestart := false
	var summary *db.BackupDBSummary

	needDB := secs["servers"] || secs["tunnels"] || secs["monitors"] || secs["settings"]
	if needDB {
		if len(dbData) < 16 || !bytes.HasPrefix(dbData, []byte("SQLite format 3\x00")) {
			fail(w, http.StatusBadRequest, "selected backup archive does not contain a valid mcontrol.db")
			return
		}
		tmpDir, err := os.MkdirTemp("", "mcontrol-selres-*")
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		defer os.RemoveAll(tmpDir)
		tmpDB := filepath.Join(tmpDir, "src.db")
		if err := os.WriteFile(tmpDB, dbData, 0600); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		sum, qerr := db.InspectSQLiteBackup(tmpDB)
		if qerr != nil {
			fail(w, http.StatusBadRequest, "backup database failed integrity check: "+qerr.Error())
			return
		}
		summary = &sum
		rList, err := h.store.SelectiveRestore(tmpDB, keyData, secs)
		if err != nil {
			fail(w, http.StatusBadRequest, "selective restore failed: "+err.Error())
			return
		}
		restored = append(restored, rList...)
		if secs["settings"] {
			needRestart = true
		}
	}

	restoredPanelSSL := false
	if secs["ssl"] {
		sslRestoredAny := false
		if len(certData) > 0 && len(tlsKeyData) > 0 {
			if _, kerr := tls.X509KeyPair(certData, tlsKeyData); kerr != nil {
				fail(w, http.StatusBadRequest, "backup contains an invalid or mismatched TLS certificate/key pair: "+kerr.Error())
				return
			}
			if err := writeFileAtomic(filepath.Join(h.store.DataDir(), "tls.crt"), certData, 0600); err != nil {
				fail(w, http.StatusInternalServerError, err.Error())
				return
			}
			if err := writeFileAtomic(filepath.Join(h.store.DataDir(), "tls.key"), tlsKeyData, 0600); err != nil {
				fail(w, http.StatusInternalServerError, err.Error())
				return
			}
			curDom, _ := h.store.GetDomainConfig()
			exportCertToRootCer(curDom, certData, tlsKeyData)
			sslRestoredAny = true
			restoredPanelSSL = true
			needRestart = true
		}
		if len(sbBlobs) > 0 {
			if h.restoreStorageBoxZipEntries(sbBlobs, false) > 0 {
				h.mirrorStorageBoxCertsToRootCer()
				sslRestoredAny = true
			}
		}
		if !sslRestoredAny {
			fail(w, http.StatusBadRequest, "backup archive does not contain SSL certificates or Storage Box files")
			return
		}
		restored = append(restored, "ssl")
	}

	if secs["tenants"] {
		if len(saasBlobs) == 0 {
			fail(w, http.StatusBadRequest, "backup archive does not contain SaaS tenant data")
			return
		}
		// Close live SaaS tenant DBs & daemons before overwriting saas_master.db / tenants/*.
		h.callBeforeRestore()
		if h.restoreSaaSTenantZipEntries(saasBlobs, false) > 0 {
			restored = append(restored, "tenants")
			needRestart = true
		}
	}

	// Invalidate all in-memory caches corresponding to restored sections.
	if secs["servers"] || secs["settings"] {
		h.loadAgentCertPins()
		h.peerCodeCacheMu.Lock()
		h.peerCodeCache = map[int64]string{}
		h.peerCodeCacheAt = time.Time{}
		h.peerCodeMissAt = time.Time{}
		h.peerCodeCacheMu.Unlock()
		h.probeStateMu.Lock()
		h.srvFailStreak = map[int64]int{}
		h.srvFailLastAt = map[int64]time.Time{}
		h.srvOKStreak = map[int64]int{}
		h.probeStateMu.Unlock()
	}
	if secs["tunnels"] || secs["settings"] {
		h.tunLiveCacheMu.Lock()
		h.tunLiveCache = map[int64]tunnelLivePing{}
		h.tunLiveCacheAt = map[int64]time.Time{}
		h.tunFailStreak = map[int64]int{}
		h.tunFailLastAt = map[int64]time.Time{}
		h.tunOKStreak = map[int64]int{}
		h.tunLiveCacheMu.Unlock()
		h.tunTrafficMu.Lock()
		h.tunTrafficCache = map[int64]tunTrafficSample{}
		h.tunTrafficMu.Unlock()
	}
	if secs["monitors"] || secs["settings"] {
		h.monMu.Lock()
		h.monOKStreak = map[int64]int{}
		h.monDownLastAlert = map[int64]int64{}
		h.monSSLAlerted = map[int64]time.Time{}
		h.monLatAlerted = map[int64]time.Time{}
		h.monMu.Unlock()
		h.invalidateMonitorListCache()
	}
	if secs["settings"] {
		h.invalidateCFStatusCache()
		h.outboundMu.Lock()
		h.outboundCfgCache = nil
		h.outboundMu.Unlock()
	}

	if len(restored) == 0 {
		fail(w, http.StatusBadRequest, "no valid sections selected for restore")
		return
	}

	_, curWebPath, curPort := h.store.GetPanelConfig(h.currentPort)
	curDom, curStrict := h.store.GetDomainConfig()
	_, e1 := os.Stat(filepath.Join(h.store.DataDir(), "tls.crt"))
	_, e2 := os.Stat(filepath.Join(h.store.DataDir(), "tls.key"))
	useHTTPS := restoredPanelSSL || (e1 == nil && e2 == nil)

	if needRestart && curPort != "" {
		reconcileRestoredMasterHost(curPort)
	}

	log.Printf("selective restore (%v) requested by %s", restored, r.Header.Get("X-MC-User"))
	msg := "Restored: " + strings.Join(restored, ", ")
	if needRestart {
		msg += " — restarting MControl..."
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                     true,
		"restored":               restored,
		"restarting":             needRestart,
		"restored_port":          curPort,
		"restored_web_path":      curWebPath,
		"restored_https":         useHTTPS,
		"restored_domain":        curDom,
		"restored_strict_domain": curStrict,
		"summary":                summary,
		"message":                msg,
	})
	if needRestart {
		h.triggerRestart(700 * time.Millisecond)
	}
}

func (h *Handler) handleSaveAddress(w http.ResponseWriter, r *http.Request) {
	var req struct {
		WebPath      string `json:"web_path"`
		Port         int    `json:"port"`
		ListenDomain string `json:"listen_domain"`
		StrictDomain bool   `json:"strict_domain"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	req.WebPath = strings.Trim(strings.TrimSpace(req.WebPath), "/")
	req.ListenDomain = strings.ToLower(strings.TrimSpace(req.ListenDomain))
	if req.WebPath != "" && !validWebPathRe.MatchString(req.WebPath) {
		fail(w, http.StatusBadRequest, "web path must be 3-48 chars (letters, numbers, _ or -)")
		return
	}
	if req.ListenDomain != "" && !validHostRe.MatchString(req.ListenDomain) {
		fail(w, http.StatusBadRequest, "invalid listen domain")
		return
	}
	if err := h.store.UpdatePanelAddress(req.WebPath, req.Port, req.ListenDomain, req.StrictDomain); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	reconcileRestoredMasterHost(strconv.Itoa(req.Port))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "web_path": req.WebPath, "port": req.Port, "listen_domain": req.ListenDomain, "message": "Address & Listen Domain updated! Restarting panel..."})
	h.triggerRestart(1200 * time.Millisecond)
}

func (h *Handler) handleSaveSecurity(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username     string `json:"username"`
		TwoFAEnabled *bool  `json:"twofa_enabled"`
		TwoFACode    string `json:"twofa_code"`
		Password     string `json:"password"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	curUser := h.resolveAdminUser(r.Header.Get("X-MC-User"))
	newToken := ""
	if strings.TrimSpace(req.Username) != "" && strings.TrimSpace(req.Username) != curUser {
		if err := h.store.UpdateUsername(curUser, req.Username); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		curUser = strings.TrimSpace(req.Username)
		newToken = h.makeToken(curUser)
	}
	st := h.store.GetSettings()
	en, sec := st.TwoFAEnabled, st.TwoFASecret
	reply := map[string]any{"ok": true, "token": newToken}
	code := strings.TrimSpace(req.TwoFACode)
	ip := clientIP(r)
	if req.TwoFAEnabled != nil && *req.TwoFAEnabled != en {
		if h.limiter.wait(ip) > 0 {
			fail(w, http.StatusTooManyRequests, "too many attempts, retry later")
			return
		}
		switch {
		case *req.TwoFAEnabled && code == "":
			// Step 1: hand out a fresh secret, still disabled.
			b := make([]byte, 20)
			if _, err := rand.Read(b); err != nil {
				fail(w, http.StatusInternalServerError, "random generator failed")
				return
			}
			sec = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)
			reply["needs_confirm"], reply["twofa_secret"] = true, sec
		case *req.TwoFAEnabled:
			// Step 2: enable only after the authenticator proves it works.
			if sec == "" || !verifyTOTP(sec, code) {
				h.limiter.fail(ip)
				fail(w, http.StatusBadRequest, "invalid 2FA code")
				return
			}
			en = true
		default:
			okCode := code != "" && verifyTOTP(sec, code)
			okPass := req.Password != "" && h.store.VerifyUser(curUser, req.Password)
			if !okCode && !okPass {
				h.limiter.fail(ip)
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "needs_auth": true, "token": newToken, "error": "current password or 2FA code required"})
				return
			}
			en = false
		}
		if err := h.store.Set2FA(en, sec); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	reply["twofa_enabled"] = en
	writeJSON(w, http.StatusOK, reply)
}

func (h *Handler) handleLocalSpeedtest(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "bash", "-c", sshclient.SpeedtestCmd).CombinedOutput()
	if err != nil && len(out) == 0 {
		fail(w, http.StatusInternalServerError, "speedtest failed: "+err.Error())
		return
	}
	sr := sshclient.ParseSpeedOutput(string(out))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "speed": sr})
}

func mergeServerSpeedParts(existing, target, newPart string) string {
	irPart, glPart := "", ""
	for _, seg := range strings.Split(existing, "||") {
		seg = strings.TrimSpace(seg)
		if strings.HasPrefix(seg, "IR:") {
			irPart = seg
		} else if strings.HasPrefix(seg, "GL:") {
			glPart = seg
		}
	}
	if target == "iran" {
		irPart = "IR:" + newPart
	} else if target == "foreign" {
		glPart = "GL:" + newPart
	} else {
		return newPart
	}
	var out []string
	if irPart != "" {
		out = append(out, irPart)
	}
	if glPart != "" {
		out = append(out, glPart)
	}
	return strings.Join(out, "||")
}

type srvSpeedJob struct {
	ID         string                 `json:"job_id"`
	ServerID   int64                  `json:"server_id"`
	Status     string                 `json:"status"`
	Current    string                 `json:"current"`
	Targets    []string               `json:"targets"`
	StartedAt  time.Time              `json:"-"`
	ElapsedSec int                    `json:"elapsed_sec"`
	Iran       *sshclient.SpeedResult `json:"iran,omitempty"`
	Foreign    *sshclient.SpeedResult `json:"foreign,omitempty"`
	LastSpeed  string                 `json:"last_speed"`
}

func (h *Handler) runOneServerSpeedTarget(srv *db.Server, srvRole, dirProxy, target string) (sshclient.SpeedResult, string) {
	var cands []sshclient.OoklaCandidate
	if (target == "iran" || target == "foreign") && target != srvRole {
		cands = sshclient.DiscoverOoklaServers(target, dirProxy)
	}
	cmd := sshclient.BuildServerSpeedtestCmd(target, srvRole, cands)
	res := h.runOnServer(srv, cmd, 48*time.Second)
	var sr sshclient.SpeedResult
	if res.Err != nil && strings.TrimSpace(res.Output) == "" {
		sr = sshclient.SpeedResult{Target: target, PingMs: "N/A", DownloadMB: "0.0", UploadMB: "0.0", Error: res.Err.Error()}
	} else {
		sr = sshclient.ParseSpeedOutput(res.Output)
		sr.Target = target
	}

	latestLast := srv.LastSpeed
	if freshSrv, gerr := h.store.GetServerWithSecret(srv.ID); gerr == nil && freshSrv != nil {
		latestLast = freshSrv.LastSpeed
	}
	mergedSpeed := latestLast
	if sr.Error == "" {
		part := fmt.Sprintf("↓%s ↑%s Mbps · %sms", sr.DownloadMB, sr.UploadMB, sr.PingMs)
		if sr.Server != "" {
			part += " (" + sr.Server + ")"
		}
		if target == "" {
			part = fmt.Sprintf("↓%s ↑%s Mbps · %sms", sr.DownloadMB, sr.UploadMB, sr.PingMs)
		}
		mergedSpeed = mergeServerSpeedParts(latestLast, target, part)
		_ = h.store.SetServerSpeed(srv.ID, mergedSpeed)
	}
	return sr, mergedSpeed
}

func snapshotSpeedJob(j *srvSpeedJob) srvSpeedJob {
	cp := *j
	cp.Targets = append([]string(nil), j.Targets...)
	if j.Iran != nil {
		ir := *j.Iran
		cp.Iran = &ir
	}
	if j.Foreign != nil {
		gl := *j.Foreign
		cp.Foreign = &gl
	}
	if j.Status == "running" {
		cp.ElapsedSec = int(time.Since(j.StartedAt).Seconds())
	}
	return cp
}

func (h *Handler) handleServerSpeedtestStatus(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	h.srvSpeedJobsMu.Lock()
	job := h.srvSpeedJobs[id]
	var snap *srvSpeedJob
	if job != nil {
		s := snapshotSpeedJob(job)
		snap = &s
	}
	h.srvSpeedJobsMu.Unlock()

	lastSpeed := ""
	if snap != nil && snap.LastSpeed != "" {
		lastSpeed = snap.LastSpeed
	} else if srv, err := h.store.GetServerWithSecret(id); err == nil && srv != nil {
		lastSpeed = srv.LastSpeed
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"job":        snap,
		"last_speed": lastSpeed,
	})
}

func (h *Handler) handleServerSpeedtest(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Target string `json:"target"`
		Async  bool   `json:"async"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
	}
	rawTarget := strings.ToLower(strings.TrimSpace(req.Target))
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}

	srvRole := "foreign"
	if strings.EqualFold(srv.Role, "iran") || strings.EqualFold(srv.CountryCode, "IR") {
		srvRole = "iran"
	}
	dirProxy := h.geoSocksProxy()
	if dirProxy == "" && isOutboundActive() {
		dirProxy = fmt.Sprintf("127.0.0.1:%d", outboundSocksPort)
	}

	if req.Async {
		targets := []string{"iran", "foreign"}
		if rawTarget == "iran" || rawTarget == "foreign" {
			targets = []string{rawTarget}
		}
		h.srvSpeedJobsMu.Lock()
		if h.srvSpeedJobs == nil {
			h.srvSpeedJobs = map[int64]*srvSpeedJob{}
		}
		if existing := h.srvSpeedJobs[id]; existing != nil && existing.Status == "running" && time.Since(existing.StartedAt) < 110*time.Second {
			snap := snapshotSpeedJob(existing)
			h.srvSpeedJobsMu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": snap, "last_speed": snap.LastSpeed})
			return
		}
		job := &srvSpeedJob{
			ID:        fmt.Sprintf("spd-%d-%d", id, time.Now().UnixNano()),
			ServerID:  id,
			Status:    "running",
			Current:   targets[0],
			Targets:   targets,
			StartedAt: time.Now(),
			LastSpeed: srv.LastSpeed,
		}
		h.srvSpeedJobs[id] = job
		snap := snapshotSpeedJob(job)
		h.srvSpeedJobsMu.Unlock()

		go func() {
			for _, tgt := range targets {
				h.srvSpeedJobsMu.Lock()
				job.Current = tgt
				h.srvSpeedJobsMu.Unlock()

				sr, merged := h.runOneServerSpeedTarget(srv, srvRole, dirProxy, tgt)

				h.srvSpeedJobsMu.Lock()
				resCopy := sr
				if tgt == "iran" {
					job.Iran = &resCopy
				} else if tgt == "foreign" {
					job.Foreign = &resCopy
				}
				if merged != "" {
					job.LastSpeed = merged
				}
				h.srvSpeedJobsMu.Unlock()
			}
			h.srvSpeedJobsMu.Lock()
			job.Status = "done"
			job.Current = ""
			job.ElapsedSec = int(time.Since(job.StartedAt).Seconds())
			h.srvSpeedJobsMu.Unlock()
		}()

		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": snap, "last_speed": snap.LastSpeed})
		return
	}

	// Synchronous fallback for legacy callers
	target := rawTarget
	if target != "iran" && target != "foreign" {
		target = ""
	}
	sr, mergedSpeed := h.runOneServerSpeedTarget(srv, srvRole, dirProxy, target)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "speed": sr, "last_speed": mergedSpeed})
}

func (h *Handler) loadAgentCertPins() {
	if h.store == nil {
		return
	}
	raw := h.store.GetSetting("agent_cert_pins_json")
	if raw == "" {
		return
	}
	m := map[string]string{}
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return
	}
	for k, fp := range m {
		parts := strings.Split(k, ":")
		if len(parts) >= 2 {
			pt, _ := strconv.Atoi(parts[len(parts)-1])
			host := strings.Join(parts[:len(parts)-1], ":")
			if host != "" && pt > 0 && fp != "" {
				sshclient.SetAgentCertPin(host, pt, fp)
			}
		}
	}
}

func (h *Handler) saveAgentCertPin(host string, port int, fp string) {
	if h.store == nil || host == "" || port <= 0 {
		return
	}
	fp = strings.ToLower(strings.TrimSpace(fp))
	key := strings.ToLower(strings.TrimSpace(host)) + ":" + strconv.Itoa(port)
	sshclient.SetAgentCertPin(host, port, fp)
	h.agentPinMu.Lock()
	defer h.agentPinMu.Unlock()
	m := map[string]string{}
	if raw := h.store.GetSetting("agent_cert_pins_json"); raw != "" {
		_ = json.Unmarshal([]byte(raw), &m)
	}
	if fp == "" {
		delete(m, key)
	} else {
		m[key] = fp
	}
	if b, err := json.Marshal(m); err == nil {
		_ = h.store.SetSetting("agent_cert_pins_json", string(b))
	}
}

func (h *Handler) masterBaseURL() string {
	dir := h.store.DataDir()
	scheme := "http"
	if _, e1 := os.Stat(filepath.Join(dir, "tls.crt")); e1 == nil {
		if _, e2 := os.Stat(filepath.Join(dir, "tls.key")); e2 == nil {
			scheme = "https"
		}
	}
	st := h.store.GetSettings()
	host := strings.TrimSpace(st.ListenDomain)
	if host == "" {
		host = h.masterPublicIP()
	}
	if host == "" {
		return ""
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	port := st.PanelPort
	if port == "" {
		port = h.currentPort
	}
	if port == "" {
		port = "2053"
	}
	return fmt.Sprintf("%s://%s:%s", scheme, host, port)
}

// ServeAgentHeartbeat accepts reverse-push telemetry from Peer Agents v4 behind strict firewalls.
func (h *Handler) matchPeerByCode(code string) *db.Server {
	codeBytes := []byte(code)
	lookup := func(refresh bool) int64 {
		h.peerCodeCacheMu.RLock()
		fresh := !refresh && time.Since(h.peerCodeCacheAt) < 30*time.Second && len(h.peerCodeCache) > 0
		if fresh {
			for id, pc := range h.peerCodeCache {
				if len(pc) == len(codeBytes) && subtle.ConstantTimeCompare([]byte(pc), codeBytes) == 1 {
					h.peerCodeCacheMu.RUnlock()
					return id
				}
			}
			h.peerCodeCacheMu.RUnlock()
			return 0
		}
		h.peerCodeCacheMu.RUnlock()

		list, err := h.store.ListServers()
		if err != nil {
			return 0
		}
		next := make(map[int64]string, len(list))
		var foundID int64
		for _, item := range list {
			if item.AuthMode != "peer" {
				continue
			}
			if full, e := h.store.GetServerWithSecret(item.ID); e == nil && full.PeerCode != "" {
				next[full.ID] = full.PeerCode
				if foundID == 0 && len(full.PeerCode) == len(codeBytes) && subtle.ConstantTimeCompare([]byte(full.PeerCode), codeBytes) == 1 {
					foundID = full.ID
				}
			}
		}
		h.peerCodeCacheMu.Lock()
		h.peerCodeCache = next
		h.peerCodeCacheAt = time.Now()
		h.peerCodeCacheMu.Unlock()
		return foundID
	}
	id := lookup(false)
	if id == 0 {
		h.peerCodeCacheMu.Lock()
		canMissRefresh := time.Since(h.peerCodeMissAt) >= 10*time.Second
		if canMissRefresh {
			h.peerCodeMissAt = time.Now()
		}
		h.peerCodeCacheMu.Unlock()
		if canMissRefresh {
			id = lookup(true)
		}
	}
	if id == 0 {
		return nil
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil || subtle.ConstantTimeCompare([]byte(srv.PeerCode), codeBytes) != 1 {
		return nil
	}
	return srv
}

func (h *Handler) ServeAgentHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	code := strings.TrimSpace(r.Header.Get("X-Peer-Code"))
	if code == "" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	matched := h.matchPeerByCode(code)
	if matched == nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var pr sshclient.ProbeResult
	if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&pr); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	pr.Online = true
	h.applyHeartbeat(matched, pr)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) masterPublicIP() string {
	if ip, _ := sysinfo.GetLocalIPs(); ip != "" && ip != "N/A" {
		return ip
	}
	if st := h.store.GetSettings(); strings.TrimSpace(st.ListenDomain) != "" {
		return strings.TrimSpace(st.ListenDomain)
	}
	return ""
}

func (h *Handler) prepareMasterAgentDist() string {
	st := h.store.GetSettings()
	irBase := strings.TrimRight(strings.TrimSpace(st.PanelMirrorURL), "/")
	ghBase := "https://github.com/htzserv/MControl/releases/download/beta-latest"
	// Warm amd64 agent binary into Master cache in background so offline/Iran-access nodes always pull from Master
	go func() {
		var urls []string
		if irBase != "" {
			urls = append(urls, irBase+"/beta-latest/mcontrol-agent-linux-amd64", irBase+"/mcontrol-agent-linux-amd64")
		}
		urls = append(urls, ghBase+"/mcontrol-agent-linux-amd64")
		_ = h.ensureCachedFile("agents/mcontrol-agent-linux-amd64", urls...)
	}()
	return h.masterDistBaseURL(h.createDistToken()) + "/agents"
}


func (h *Handler) handleToggleServerOutbound(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	var req struct {
		UseOutbound bool `json:"use_outbound"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	obActive := isOutboundActive()
	if req.UseOutbound && !obActive {
		fail(w, http.StatusBadRequest, "Master Outbound (Xray) is not running on 127.0.0.1:10808 — start Outbound first")
		return
	}
	if err := h.store.SetServerUseOutbound(id, req.UseOutbound); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	srv.UseOutbound = req.UseOutbound
	cfg := h.loadOutboundCfg()
	wants := h.serverWantsOutbound(srv, &cfg)
	eff := wants && obActive

	// Re-probe & re-measure pings using the updated route
	go func(sid int64) {
		_, _ = h.probeServer(sid)
		if s2, e := h.store.GetServerWithSecret(sid); e == nil {
			pMs, obMs, revMs := h.measureAllPingsForServer(s2)
			_ = h.store.UpdateServerPings(sid, pMs, obMs, revMs)
		}
	}(id)

	msg := "Switched server to Direct connection"
	if eff {
		msg = "Switched server to Master Outbound"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                  true,
		"use_outbound":        req.UseOutbound,
		"outbound_configured": wants,
		"effective_outbound":  eff,
		"outbound_active":     obActive,
		"message":             msg,
	})
}

type pairPeerOutcome struct {
	PeerCode     string
	AgentPort    int
	UsedOutbound bool
	Source       string
	Message      string
}

func (h *Handler) pairServerInternal(srv *db.Server) (*pairPeerOutcome, error) {
	if srv == nil {
		return nil, fmt.Errorf("server not found")
	}
	if srv.Password == "" {
		return nil, fmt.Errorf("SSH credential required for initial pairing (use Edit to set it)")
	}
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	peerCode := "MC-" + strings.ToUpper(hex.EncodeToString(b))
	stCfg := h.store.GetSettings()
	isIran := srv.Role == "iran" || strings.EqualFold(srv.CountryCode, "IR")
	target := h.targetOfSrv(srv)
	socksPx := h.serverSocksProxy(srv)
	autoSwitchedOutbound := false

	candPorts := []int{}
	addPort := func(pt int) {
		if pt <= 0 || pt > 65535 {
			return
		}
		for _, x := range candPorts {
			if x == pt {
				return
			}
		}
		candPorts = append(candPorts, pt)
	}
	addPort(srv.AgentPort)
	for _, fixedPt := range []int{84, 847, 7483, 24819, 2054} {
		addPort(fixedPt)
	}

	probeWithRetry := func(port int, code string) sshclient.ProbeResult {
		var pr sshclient.ProbeResult
		for attempt := 0; attempt < 2; attempt++ {
			if attempt > 0 {
				time.Sleep(450 * time.Millisecond)
			}
			pr = sshclient.ProbePeer(srv.Host, port, code, socksPx)
			if pr.Online {
				return pr
			}
		}
		if socksPx == "" && isOutboundActive() {
			obPx := fmt.Sprintf("127.0.0.1:%d", outboundSocksPort)
			if pr2 := sshclient.ProbePeer(srv.Host, port, code, obPx); pr2.Online {
				socksPx = obPx
				autoSwitchedOutbound = true
				return pr2
			}
		}
		return pr
	}

	masterIP := h.masterPublicIP()
	masterURL := h.masterBaseURL()
	masterDistBase := h.prepareMasterAgentDist()
	chosenPort := 0
	keySynced := false
	var p sshclient.ProbeResult
	var portNotes []string

	for _, tryPort := range candPorts {
		skipBusy := (srv.AgentPort <= 0 || tryPort != srv.AgentPort)
		tryCode := peerCode
		sshclient.SetAgentCertPin(srv.Host, tryPort, "")
		res := sshclient.InstallPeerAgentWithMaster(target, masterIP, masterURL, masterDistBase, tryCode, tryPort, stCfg.PanelMirrorURL, isIran, skipBusy)
		joined := false
		syncedHere := false
		if idx := strings.Index(res.Output, "SYNCED_KEY:"); idx >= 0 {
			sc := strings.TrimSpace(strings.SplitN(res.Output[idx+len("SYNCED_KEY:"):], "\n", 2)[0])
			if sc != "" {
				tryCode = sc
				syncedHere = true
			}
		}
		if res.Err != nil && strings.Contains(res.Output, "JOINED:") {
			joined = true
			res.Err = nil
		}
		if res.Err != nil {
			if idx := strings.Index(res.Output, "PORT_BUSY:"); idx >= 0 {
				procInfo := strings.TrimSpace(strings.SplitN(res.Output[idx+len("PORT_BUSY:"):], "\n", 2)[0])
				portNotes = append(portNotes, fmt.Sprintf(":%d in use (%s)", tryPort, procInfo))
				continue
			}
			portNotes = append(portNotes, fmt.Sprintf(":%d install err (%s)", tryPort, res.Err.Error()))
			continue
		}

		p = probeWithRetry(tryPort, tryCode)
		if !p.Online && joined {
			if !syncedHere {
				undo := fmt.Sprintf(`F="/etc/mcontrol-agent/peers-%d.txt"; [ -f "$F" ] && { grep -vF %s "$F" > "$F.tmp" || true; mv -f "$F.tmp" "$F"; }`, tryPort, sshclient.ShQuote(tryCode))
				_ = sshclient.Run(target, undo, 10*time.Second, 20*time.Second)
			}
			portNotes = append(portNotes, fmt.Sprintf(":%d joined shared agent but unreachable from panel (%s)", tryPort, p.Error))
			continue
		}
		if !p.Online {
			svcName := fmt.Sprintf("mcontrol-agent-%d.service", tryPort)
			chkCmd := fmt.Sprintf(`P=%d; SVC="%s"
systemctl restart "$SVC" 2>/dev/null || true
sleep 1.2
ACT=$(systemctl is-active "$SVC" 2>/dev/null || echo inactive)
LST="no"
if ss -tln 2>/dev/null | grep -q ":${P} "; then LST="yes"; fi
echo "SVC_STATE=${ACT} LISTENING=${LST}"`, tryPort, svcName)
			chkRes := sshclient.Run(target, chkCmd, 10*time.Second, 20*time.Second)
			if strings.Contains(chkRes.Output, "LISTENING=yes") {
				hintMsg := "blocked by firewall or route (try Via Master Outbound if Iran/Foreign)"
				if socksPx != "" {
					hintMsg = "reachable locally on server, but Master Outbound proxy could not connect"
				}
				portNotes = append(portNotes, fmt.Sprintf(":%d agent active (%s)", tryPort, hintMsg))
				if skipBusy {
					rmCmd := fmt.Sprintf(`S="mcontrol-agent-%d.service"; systemctl disable --now "$S" >/dev/null 2>&1 || true; rm -f "/etc/systemd/system/$S" "/etc/mcontrol-agent/peers-%d.txt"; systemctl daemon-reload >/dev/null 2>&1 || true`, tryPort, tryPort)
					_ = sshclient.Run(target, rmCmd, 10*time.Second, 20*time.Second)
				}
				continue
			}
			p = probeWithRetry(tryPort, tryCode)
		}
		if p.Online {
			chosenPort = tryPort
			peerCode = tryCode
			keySynced = syncedHere
			break
		}
		portNotes = append(portNotes, fmt.Sprintf(":%d unreachable (%s)", tryPort, p.Error))
	}

	if chosenPort == 0 || !p.Online {
		portStrs := make([]string, 0, len(candPorts))
		for _, pt := range candPorts {
			portStrs = append(portStrs, strconv.Itoa(pt))
		}
		return nil, fmt.Errorf("peer agent failed on all ports (%s). If the agent is active, open TCP %s in the provider (cloud) firewall for the panel IP, or enable Via Master Outbound for this server", strings.Join(portNotes, " | "), strings.Join(portStrs, " / "))
	}
	if err := h.store.SetServerPeerMode(srv.ID, peerCode, chosenPort); err != nil {
		return nil, err
	}
	if autoSwitchedOutbound {
		_ = h.store.SetServerUseOutbound(srv.ID, true)
	}
	if p.AgentCertFP != "" {
		h.saveAgentCertPin(srv.Host, chosenPort, p.AgentCertFP)
	}
	srvCopy := *srv
	srvCopy.AuthMode = "peer"
	srvCopy.PeerCode = peerCode
	srvCopy.AgentPort = chosenPort
	if autoSwitchedOutbound {
		srvCopy.UseOutbound = true
	}
	go h.applyProbe(&srvCopy, p)
	srcUsed := "direct"
	if socksPx != "" {
		srcUsed = "outbound"
	} else if isIran {
		srcUsed = "iran_mirror"
	}
	syncNote := ""
	if keySynced {
		syncNote = " (Synced previous Master-IP key)"
	}
	if autoSwitchedOutbound {
		syncNote += " • Auto-Outbound"
	}
	msg := fmt.Sprintf("Paired via Peer v4 on port :%d%s! SSH password wiped from database.", chosenPort, syncNote)
	if isIran {
		msg = fmt.Sprintf("Paired via Peer v4 (Iran Mirror · :%d)%s! SSH password wiped from database.", chosenPort, syncNote)
	}
	return &pairPeerOutcome{
		PeerCode:     peerCode,
		AgentPort:    chosenPort,
		UsedOutbound: socksPx != "",
		Source:       srcUsed,
		Message:      msg,
	}, nil
}

func (h *Handler) handlePairPeer(w http.ResponseWriter, r *http.Request) {
	if err := h.checkLicenseFeature("peer_agent"); err != nil {
		fail(w, http.StatusPaymentRequired, err.Error())
		return
	}
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	if srv.Password == "" {
		fail(w, http.StatusBadRequest, "SSH credential required for initial pairing (use Edit to set it)")
		return
	}
	out, err := h.pairServerInternal(srv)
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"peer_code":     out.PeerCode,
		"agent_port":    out.AgentPort,
		"used_outbound": out.UsedOutbound,
		"source":        out.Source,
		"ping_ms":       srv.PingMs,
		"country":       srv.Country,
		"country_code":  srv.CountryCode,
		"datacenter":    srv.Datacenter,
		"message":       out.Message,
	})
}

func (h *Handler) handleTestServer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		serverReq
		ServerID int64 `json:"server_id"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.SSHProfileID > 0 {
		if prof, err := h.store.GetSSHProfileWithSecret(req.SSHProfileID); err == nil {
			req.Username = prof.Username
			req.Port = prof.Port
			req.AuthType = "password"
			req.Secret = prof.Password
		}
	}
	if req.Secret == "" && req.ServerID > 0 {
		if oldSrv, err := h.store.GetServerWithSecret(req.ServerID); err == nil && oldSrv != nil && strings.TrimSpace(oldSrv.Password) != "" {
			req.Secret = oldSrv.Password
			if req.AuthType == "" {
				req.AuthType = oldSrv.AuthType
			}
		}
	}

	if msg := req.normalize(); msg != "" {
		fail(w, http.StatusBadRequest, msg)
		return
	}
	if h.tenantMode {
		if _, rerr := resolvePublic(req.Host, 5*time.Second); rerr != nil {
			fail(w, http.StatusForbidden, rerr.Error())
			return
		}
		req.UseOutbound = false
	}
	if req.Secret == "" {
		fail(w, http.StatusBadRequest, "SSH password or key is required to test")
		return
	}
	if req.AuthType == "key" {
		if err := sshclient.ValidateKey(req.Secret); err != nil {
			fail(w, http.StatusBadRequest, "invalid private key: "+err.Error())
			return
		}
	}
	pingMs := sshclient.MeasurePingFromMaster(req.Host, req.Port)
	obCfg := h.loadOutboundCfg()
	obActive := !h.tenantMode && isOutboundActive()
	if req.UseOutbound && !obActive {
		fail(w, http.StatusBadRequest, "Master Outbound (Xray) is not running on 127.0.0.1:10808 — start Outbound first or switch to Direct")
		return
	}
	reqProxy := ""
	if (req.UseOutbound || (req.Role == "foreign" && obCfg.UseForeign)) && obActive {
		reqProxy = fmt.Sprintf("127.0.0.1:%d", outboundSocksPort)
	}
	p := sshclient.Probe(sshclient.Target{Host: req.Host, Port: req.Port, User: req.Username, Secret: req.Secret, AuthType: req.AuthType, SocksProxy: reqProxy, PublicOnly: h.tenantMode})
	if !p.Online {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "ping_ms": pingMs, "error": p.Error})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"ping_ms": pingMs,
		"cpu":     p.CPU,
		"ram":     p.RAM,
		"uptime":  p.Uptime,
		"ipv4":    resolveServerPublicIPv4(p.IPv4, req.Host, ""),
	})
}

func normalizePorts(raw string) (string, []int, error) {
	// Split on any comma or whitespace (space, tab, newline)
	tokens := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == ';'
	})
	seen := map[int]bool{}
	var ports []int
	var strs []string
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		p, err := strconv.Atoi(tok)
		if err != nil || p < 1 || p > 65535 {
			return "", nil, fmt.Errorf("invalid port: %q (must be 1-65535)", tok)
		}
		if !seen[p] {
			seen[p] = true
			ports = append(ports, p)
			strs = append(strs, strconv.Itoa(p))
		}
	}
	return strings.Join(strs, ", "), ports, nil
}

func (h *Handler) handleSaveDefaults(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DefaultSSHUser string `json:"default_ssh_user"`
		DefaultSSHPort int    `json:"default_ssh_port"`
		DefaultSSHPass string `json:"default_ssh_pass"`
		ClearPass      bool   `json:"clear_pass"`
		SavedPorts     string `json:"saved_ports"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.DefaultSSHUser != "" && !validUserRe.MatchString(strings.TrimSpace(req.DefaultSSHUser)) {
		fail(w, http.StatusBadRequest, "invalid default SSH username")
		return
	}
	normPorts, portList, err := normalizePorts(req.SavedPorts)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.store.SaveDefaults(req.DefaultSSHUser, req.DefaultSSHPort, req.DefaultSSHPass, req.ClearPass, normPorts); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "saved_ports": normPorts, "ports": portList})
}

func (h *Handler) handleListSSHProfiles(w http.ResponseWriter, r *http.Request) {
	list, err := h.store.ListSSHProfiles()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "profiles": list})
}

func (h *Handler) handleAddSSHProfile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name     string `json:"name"`
		Username string `json:"username"`
		Password string `json:"password"`
		Port     int    `json:"port"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Username = strings.TrimSpace(req.Username)
	if req.Name == "" || req.Password == "" {
		fail(w, http.StatusBadRequest, "profile name and password are required")
		return
	}
	if req.Username == "" {
		req.Username = "root"
	}
	if req.Port <= 0 || req.Port > 65535 {
		req.Port = 22
	}
	id, err := h.store.AddSSHProfile(req.Name, req.Username, req.Password, req.Port)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

func (h *Handler) handleDeleteSSHProfile(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := h.store.DeleteSSHProfile(id); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) handleListPortProfiles(w http.ResponseWriter, r *http.Request) {
	list, err := h.store.ListPortProfiles()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "profiles": list})
}

func (h *Handler) handleAddPortProfile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name  string `json:"name"`
		Ports string `json:"ports"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		fail(w, http.StatusBadRequest, "profile name is required")
		return
	}
	norm, _, err := normalizePorts(req.Ports)
	if err != nil || norm == "" {
		fail(w, http.StatusBadRequest, "at least one valid port (1-65535) is required")
		return
	}
	id, err := h.store.AddPortProfile(req.Name, norm)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id, "ports": norm})
}

func (h *Handler) handleDeletePortProfile(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := h.store.DeletePortProfile(id); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) handleUpdateSSHProfile(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Name     string `json:"name"`
		Username string `json:"username"`
		Password string `json:"password"`
		Port     int    `json:"port"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Username = strings.TrimSpace(req.Username)
	if req.Name == "" {
		fail(w, http.StatusBadRequest, "profile name is required")
		return
	}
	if req.Username == "" {
		req.Username = "root"
	}
	if req.Port <= 0 || req.Port > 65535 {
		req.Port = 22
	}
	if err := h.store.UpdateSSHProfile(id, req.Name, req.Username, req.Password, req.Port); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) handleUpdatePortProfile(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Name  string `json:"name"`
		Ports string `json:"ports"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		fail(w, http.StatusBadRequest, "profile name is required")
		return
	}
	norm, _, err := normalizePorts(req.Ports)
	if err != nil || norm == "" {
		fail(w, http.StatusBadRequest, "at least one valid port (1-65535) is required")
		return
	}
	if err := h.store.UpdatePortProfile(id, req.Name, norm); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ports": norm})
}

func (h *Handler) handleGetTLS(w http.ResponseWriter, r *http.Request) {
	dir := h.store.DataDir()
	_, e1 := os.Stat(filepath.Join(dir, "tls.crt"))
	_, e2 := os.Stat(filepath.Join(dir, "tls.key"))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": e1 == nil && e2 == nil})
}

func (h *Handler) handleSaveTLS(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode string `json:"mode"` // "custom" or "selfsigned"
		Host string `json:"host"`
		Cert string `json:"cert"`
		Key  string `json:"key"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	dir := h.store.DataDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")

	var certPEM, keyPEM []byte
	if req.Mode == "selfsigned" {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		tmpl := x509.Certificate{
			SerialNumber: serial,
			Subject:      pkix.Name{CommonName: "MControl Panel"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(3650 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		host := strings.TrimSpace(req.Host)
		if ip := net.ParseIP(host); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if host != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, host)
		}
		der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		keyDER, err := x509.MarshalECPrivateKey(priv)
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	} else {
		certPEM = []byte(strings.TrimSpace(req.Cert))
		keyPEM = []byte(strings.TrimSpace(req.Key))
		if len(certPEM) == 0 || len(keyPEM) == 0 {
			fail(w, http.StatusBadRequest, "both certificate (PEM) and private key (PEM) are required")
			return
		}
		if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
			fail(w, http.StatusBadRequest, "invalid certificate/key pair: "+err.Error())
			return
		}
	}

	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	exportDom := strings.TrimSpace(req.Host)
	if exportDom == "" {
		exportDom = h.store.GetSettings().ListenDomain
	}
	exportCertToRootCer(exportDom, certPEM, keyPEM)
	_, _ = h.exportCertToStorageBox(exportDom, certPEM, keyPEM)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "HTTPS enabled! Restarting panel..."})
	h.triggerRestart(1200 * time.Millisecond)
}

func (h *Handler) handleDeleteTLS(w http.ResponseWriter, r *http.Request) {
	dir := h.store.DataDir()
	_ = os.Remove(filepath.Join(dir, "tls.crt"))
	_ = os.Remove(filepath.Join(dir, "tls.key"))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "HTTPS disabled! Restarting on HTTP..."})
	h.triggerRestart(1200 * time.Millisecond)
}

func (h *Handler) handleSavePanelName(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PanelName string `json:"panel_name"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	req.PanelName = strings.TrimSpace(req.PanelName)
	if len(req.PanelName) > 64 {
		fail(w, http.StatusBadRequest, "panel name is too long (max 64 chars)")
		return
	}
	if err := h.store.SetPanelName(req.PanelName); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "panel_name": req.PanelName})
}

func (h *Handler) handleServerTweak(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Action   string `json:"action"`
		Password string `json:"password"`
		Username string `json:"username"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	if srv.AuthMode != "peer" && srv.Password == "" {
		fail(w, http.StatusBadRequest, "SSH credential or Peer Agent required for tweaks")
		return
	}

	var cmd string
	switch req.Action {
	case "fw_off":
		cmd = `sudo ufw disable 2>/dev/null || true; sudo systemctl stop firewalld 2>/dev/null || true; sudo systemctl disable firewalld 2>/dev/null || true; sudo iptables -P INPUT ACCEPT 2>/dev/null || true; sudo iptables -F 2>/dev/null || true; echo "Firewall disabled & flushed."`
	case "fw_on":
		cmd = `if command -v ufw >/dev/null 2>&1; then sudo ufw allow 22/tcp >/dev/null 2>&1 || true; sudo ufw --force enable; else echo "UFW not installed on this server."; fi`
	case "bbr_on":
		cmd = `sudo sysctl -w net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr && (grep -q "tcp_congestion_control=bbr" /etc/sysctl.conf || printf "\nnet.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n" | sudo tee -a /etc/sysctl.conf >/dev/null) && echo "BBR enabled: $(sysctl -n net.ipv4.tcp_congestion_control)"`
	case "bbr_off":
		cmd = `sudo sysctl -w net.ipv4.tcp_congestion_control=cubic && echo "BBR disabled (switched to cubic)."`
	case "ipv6_on":
		cmd = `sudo sysctl -w net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv6.conf.lo.disable_ipv6=0 && echo "IPv6 enabled."`
	case "ipv6_off":
		cmd = `sudo sysctl -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1 net.ipv6.conf.lo.disable_ipv6=1 && echo "IPv6 disabled."`
	case "net_opt":
		cmd = `sudo rm -f /etc/sysctl.d/99-mcontrol-opt.conf /etc/sysctl.d/99-mcontrol-tunnel.conf 2>/dev/null || true
for ipt in iptables ip6tables; do
  command -v "$ipt" >/dev/null 2>&1 || continue
  if sudo "$ipt"-save -t mangle 2>/dev/null | grep -q 'mc_global_mss'; then
    sudo "$ipt"-save -c -t mangle 2>/dev/null | grep -v 'mc_global_mss' | sudo "$ipt"-restore -c -w 5 -T mangle 2>/dev/null || true
  fi
done
sudo modprobe tcp_bbr 2>/dev/null || true
cat <<'EOF' | sudo tee /etc/sysctl.d/99-mcontrol-bbr.conf >/dev/null
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.ipv4.ip_forward=1
EOF
sudo sysctl -w net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr net.ipv4.ip_forward=1 net.ipv4.tcp_mtu_probing=0 net.ipv4.tcp_orphan_retries=0 net.ipv4.tcp_no_metrics_save=0 net.ipv4.tcp_fin_timeout=60 net.ipv4.tcp_keepalive_time=7200 net.ipv4.tcp_keepalive_intvl=75 net.ipv4.tcp_keepalive_probes=9 >/dev/null 2>&1 || true
sudo sysctl -w net.netfilter.nf_conntrack_tcp_timeout_established=432000 >/dev/null 2>&1 || true
V6_UP=$(ip -6 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
[ -n "$V6_UP" ] && sudo sysctl -w "net.ipv6.conf.${V6_UP}.accept_ra=2" >/dev/null 2>&1 || true
sudo sysctl -w net.ipv6.conf.all.accept_ra=2 net.ipv6.conf.default.accept_ra=2 >/dev/null 2>&1 || true
echo "Clean BBR + FQ + IPv6 RA-safe network stack applied (legacy aggressive sysctls removed)."`
	case "clean_reset":
		cmd = `sudo rm -f /etc/sysctl.d/99-mcontrol-*.conf 2>/dev/null || true
for tbl in nat raw mangle filter; do
  for ipt in iptables ip6tables; do
    command -v "$ipt" >/dev/null 2>&1 || continue
    if sudo "$ipt"-save -t "$tbl" 2>/dev/null | grep -qE 'mc_global_mss|mc_tun_'; then
      sudo "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE 'mc_global_mss|mc_tun_' | sudo "$ipt"-restore -c -w 5 -T "$tbl" 2>/dev/null || true
    fi
  done
done
sudo modprobe tcp_bbr 2>/dev/null || true
sudo sysctl -w net.ipv4.tcp_mtu_probing=0 net.ipv4.tcp_orphan_retries=0 net.ipv4.tcp_no_metrics_save=0 net.ipv4.tcp_fin_timeout=60 net.ipv4.tcp_keepalive_time=7200 net.ipv4.tcp_keepalive_intvl=75 net.ipv4.tcp_keepalive_probes=9 >/dev/null 2>&1 || true
sudo sysctl -w net.netfilter.nf_conntrack_tcp_timeout_established=432000 >/dev/null 2>&1 || true
sudo sysctl -w net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
V6_UP=$(ip -6 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
[ -n "$V6_UP" ] && sudo sysctl -w "net.ipv6.conf.${V6_UP}.accept_ra=2" >/dev/null 2>&1 || true
sudo sysctl -w net.ipv6.conf.all.accept_ra=2 net.ipv6.conf.default.accept_ra=2 >/dev/null 2>&1 || true
echo "Full clean reset done: old 99-mcontrol-*.conf sysctls & mc_global_mss/mc_tun_* rules removed; clean defaults + BBR/FQ applied."`
	case "clear_cache":
		cmd = `sync; echo 3 | sudo tee /proc/sys/vm/drop_caches >/dev/null 2>&1 || true; sudo journalctl --vacuum-time=2d 2>/dev/null || true; echo "RAM cache & old logs cleaned."`
	case "enable_root":
		pass := strings.TrimSpace(req.Password)
		if pass == "" {
			cmd = `sudo sed -i -E 's/^#?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config && sudo sed -i -E 's/^#?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config && (sudo systemctl restart ssh 2>/dev/null || sudo systemctl restart sshd 2>/dev/null) && echo "Root SSH login enabled."`
		} else {
			cmd = fmt.Sprintf(`echo %s | sudo chpasswd && sudo sed -i -E 's/^#?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config && sudo sed -i -E 's/^#?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config && (sudo systemctl restart ssh 2>/dev/null || sudo systemctl restart sshd 2>/dev/null) && echo "Root SSH login enabled & root password updated."`, sshclient.ShQuote("root:"+pass))
		}
	case "change_pass":
		user := strings.TrimSpace(req.Username)
		if user == "" {
			user = srv.Username
		}
		if !validUserRe.MatchString(user) {
			fail(w, http.StatusBadRequest, "invalid username")
			return
		}
		pass := strings.TrimSpace(req.Password)
		if len(pass) < 4 {
			fail(w, http.StatusBadRequest, "password must be at least 4 characters")
			return
		}
		cmd = fmt.Sprintf(`echo %s | sudo chpasswd && echo "Password updated for user %s."`, sshclient.ShQuote(user+":"+pass), user)
	case "reboot":
		cmd = `nohup bash -c 'sleep 0.5 && (systemctl reboot 2>/dev/null || reboot 2>/dev/null || sudo reboot 2>/dev/null || /sbin/reboot)' >/dev/null 2>&1 & echo "Rebooting server now..."`
	default:
		fail(w, http.StatusBadRequest, "unknown tweak action")
		return
	}

	log.Printf("tweak %s on server %d by %s", req.Action, id, r.Header.Get("X-MC-User"))
	res := h.runOnServer(srv, cmd, 35*time.Second)
	if res.Err != nil && !sshclient.IsExitError(res.Err) {
		fail(w, http.StatusBadGateway, res.Err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": res.Err == nil, "output": res.Output, "error": func() string { if res.Err != nil { return res.Err.Error() }; return "" }()})
}

func verifyTOTP(secretB32, code string) bool {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != 6 {
		return false
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secretB32)))
	if err != nil {
		// Backward compatibility if an older hex secret was stored
		if b, err2 := hex.DecodeString(strings.TrimSpace(secretB32)); err2 == nil {
			key = b
		} else {
			return false
		}
	}
	nowStep := time.Now().Unix() / 30
	for _, delta := range []int64{-1, 0, 1} {
		var msg [8]byte
		binary.BigEndian.PutUint64(msg[:], uint64(nowStep+delta))
		mac := hmac.New(sha1.New, key)
		mac.Write(msg[:])
		sum := mac.Sum(nil)
		off := sum[len(sum)-1] & 0x0f
		binCode := (int(sum[off]&0x7f) << 24) | (int(sum[off+1]) << 16) | (int(sum[off+2]) << 8) | int(sum[off+3])
		otp := fmt.Sprintf("%06d", binCode%1000000)
		if subtle.ConstantTimeCompare([]byte(otp), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

func (h *Handler) runOnServer(srv *db.Server, cmd string, timeout time.Duration) sshclient.Result {
	if h.tenantMode {
		if _, err := resolvePublic(srv.Host, 5*time.Second); err != nil {
			return sshclient.Result{Err: err}
		}
	}
	px := h.serverSocksProxy(srv)
	if srv.AuthMode == "peer" && srv.PeerCode != "" {
		res := sshclient.PeerExec(srv.Host, srv.AgentPort, srv.PeerCode, cmd, timeout, px)
		if res.Err != nil && strings.TrimSpace(srv.Password) != "" &&
			(strings.Contains(res.Err.Error(), "deadline exceeded") || strings.Contains(res.Err.Error(), "connection refused") || strings.Contains(res.Err.Error(), "EOF")) {
			// Automatic SSH fallback when Peer Agent port is temporarily unreachable or timed out
			fb := sshclient.Run(h.targetOfSrv(srv), cmd, 8*time.Second, timeout)
			if fb.Err == nil {
				return fb
			}
		}
		return res
	}
	return sshclient.Run(h.targetOfSrv(srv), cmd, 10*time.Second, timeout)
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request) {
	// v1.0.8.6: Per-device logout — do NOT globally bump token_version on normal sign-out,
	// so signing out on one device never kicks out other logged-in devices or locks PWA clients.
	// (Changing password or explicit "revoke all sessions" still invalidates all tokens.)
	if r.URL.Query().Get("all") == "1" {
		user := r.Header.Get("X-MC-User")
		if user != "" {
			if strings.HasPrefix(user, "viewer:") || strings.HasPrefix(user, "operator:") {
				h.bumpViewerTokenVersion()
			} else {
				_ = h.store.BumpTokenVersion(h.resolveAdminUser(user))
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) handleUnpairPeer(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := h.store.UnpairServer(id); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Server unpaired. Use Edit to set SSH credentials if needed."})
}

func (h *Handler) handleUpdatePeerAgent(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	if srv.PeerCode == "" {
		fail(w, http.StatusBadRequest, "server is not paired with Peer Code")
		return
	}
	stCfg := h.store.GetSettings()
	isIran := srv.Role == "iran" || strings.EqualFold(srv.CountryCode, "IR")
	script := sshclient.PeerAgentInstallScriptWithMaster(h.masterPublicIP(), h.masterBaseURL(), h.prepareMasterAgentDist(), srv.PeerCode, "", srv.AgentPort, stCfg.PanelMirrorURL, isIran, false)
	var res sshclient.Result
	if srv.AuthMode == "peer" {
		bgCmd := fmt.Sprintf("if command -v systemd-run >/dev/null 2>&1; then systemd-run --no-block --unit=mc-agent-upd-$$ /bin/bash -c %s >/tmp/mc-agent-upd.log 2>&1; else nohup bash -c %s >/tmp/mc-agent-upd.log 2>&1 & fi; echo 'Agent v4.1 (Veil) upgrade triggered.'", sshclient.ShQuote("sleep 1\n"+script), sshclient.ShQuote("sleep 1\n"+script))
		res = sshclient.PeerExec(srv.Host, srv.AgentPort, srv.PeerCode, bgCmd, 15*time.Second, h.serverSocksProxy(srv))
		if res.Err != nil && srv.Password != "" {
			res = sshclient.Run(h.targetOfSrv(srv), script, 10*time.Second, 45*time.Second)
		}
	} else if srv.Password != "" {
		res = sshclient.Run(h.targetOfSrv(srv), script, 10*time.Second, 45*time.Second)
	} else {
		fail(w, http.StatusBadRequest, "cannot upgrade agent (old agent lacks /exec and no SSH password stored; Edit server to set SSH password once, then Pair again)")
		return
	}
	if res.Err != nil {
		fail(w, http.StatusBadGateway, "agent update failed: "+res.Err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Peer Agent v4.1 (Veil + TLS + Exec) updated!"})
}

func (h *Handler) handleRotatePeerKey(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	if srv.AuthMode != "peer" || srv.PeerCode == "" {
		fail(w, http.StatusBadRequest, "server must be in Peer Mode to rotate key")
		return
	}
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	newCode := "MC-" + strings.ToUpper(hex.EncodeToString(b))
	agentPort := srv.AgentPort
	if agentPort <= 0 {
		agentPort = 2054
	}
	stCfg := h.store.GetSettings()
	isIran := srv.Role == "iran" || strings.EqualFold(srv.CountryCode, "IR")
	script := sshclient.PeerAgentInstallScriptV4(h.masterPublicIP(), h.masterBaseURL(), newCode, srv.PeerCode, agentPort, stCfg.PanelMirrorURL, isIran, false)
	rotBody := sshclient.ShQuote("sleep 1\n" + script)
	bgCmd := fmt.Sprintf("if command -v systemd-run >/dev/null 2>&1; then systemd-run --no-block --unit=mc-agent-rot-$$ /bin/bash -c %s >/tmp/mc-agent-rot.log 2>&1; else nohup bash -c %s >/tmp/mc-agent-rot.log 2>&1 & fi; echo 'ROTATE_STARTED'", rotBody, rotBody)
	res := sshclient.PeerExec(srv.Host, agentPort, srv.PeerCode, bgCmd, 15*time.Second, h.serverSocksProxy(srv))
	if res.Err != nil {
		fail(w, http.StatusBadGateway, "failed to reach agent for key rotation: "+res.Err.Error())
		return
	}
	time.Sleep(3500 * time.Millisecond)
	p := sshclient.ProbePeer(srv.Host, agentPort, newCode, h.serverSocksProxy(srv))
	if !p.Online {
		fail(w, http.StatusBadGateway, "key rotated on agent but new key probe failed: "+p.Error)
		return
	}
	if err := h.store.SetServerPeerMode(id, newCode, agentPort); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.logAudit(r.Header.Get("X-MC-User"), "POST", r.URL.Path, "Rotated Peer Agent key for "+srv.Name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "peer_code": newCode, "message": "Peer Agent key rotated & verified!"})
}

func (h *Handler) handleCanaryAgentRollout(w http.ResponseWriter, r *http.Request) {
	srvs, err := h.store.ListServers()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	var peers []db.Server
	for _, s := range srvs {
		if s.AuthMode == "peer" {
			if full, e := h.store.GetServerWithSecret(s.ID); e == nil && full.PeerCode != "" {
				peers = append(peers, *full)
			}
		}
	}
	if len(peers) == 0 {
		fail(w, http.StatusBadRequest, "no paired Peer Agent nodes found")
		return
	}
	stCfg := h.store.GetSettings()
	canary := peers[0]
	isIranC := canary.Role == "iran" || strings.EqualFold(canary.CountryCode, "IR")
	cScript := sshclient.PeerAgentInstallScriptV4(h.masterPublicIP(), h.masterBaseURL(), canary.PeerCode, "", canary.AgentPort, stCfg.PanelMirrorURL, isIranC, false)
	cBody := sshclient.ShQuote("sleep 1\n" + cScript)
	cBg := fmt.Sprintf("if command -v systemd-run >/dev/null 2>&1; then systemd-run --no-block --unit=mc-agent-can-$$ /bin/bash -c %s >/tmp/mc-agent-upd.log 2>&1; else nohup bash -c %s >/tmp/mc-agent-upd.log 2>&1 & fi; echo 'CANARY_OK'", cBody, cBody)
	if res := sshclient.PeerExec(canary.Host, canary.AgentPort, canary.PeerCode, cBg, 15*time.Second, h.serverSocksProxy(&canary)); res.Err != nil {
		fail(w, http.StatusBadGateway, fmt.Sprintf("Canary node %s failed before rollout: %s", canary.Name, res.Err.Error()))
		return
	}
	time.Sleep(3500 * time.Millisecond)
	if p := sshclient.ProbePeer(canary.Host, canary.AgentPort, canary.PeerCode, h.serverSocksProxy(&canary)); !p.Online {
		fail(w, http.StatusBadGateway, fmt.Sprintf("Canary node %s failed health check after update — rollout aborted!", canary.Name))
		return
	}
	updated := 1
	for _, s := range peers[1:] {
		isIran := s.Role == "iran" || strings.EqualFold(s.CountryCode, "IR")
		sc := sshclient.PeerAgentInstallScriptV4(h.masterPublicIP(), h.masterBaseURL(), s.PeerCode, "", s.AgentPort, stCfg.PanelMirrorURL, isIran, false)
		scBody := sshclient.ShQuote("sleep 1\n" + sc)
		bg := fmt.Sprintf("if command -v systemd-run >/dev/null 2>&1; then systemd-run --no-block --unit=mc-agent-upd-$$ /bin/bash -c %s >/tmp/mc-agent-upd.log 2>&1; else nohup bash -c %s >/tmp/mc-agent-upd.log 2>&1 & fi; echo 'OK'", scBody, scBody)
		if r2 := sshclient.PeerExec(s.Host, s.AgentPort, s.PeerCode, bg, 15*time.Second, h.serverSocksProxy(&s)); r2.Err == nil {
			updated++
		}
	}
	h.logAudit(r.Header.Get("X-MC-User"), "POST", r.URL.Path, fmt.Sprintf("Canary agent rollout succeeded (%d/%d nodes)", updated, len(peers)))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"canary":  canary.Name,
		"updated": updated,
		"total":   len(peers),
		"message": fmt.Sprintf("Canary (%s) verified healthy! Rolled out to %d/%d agent nodes.", canary.Name, updated, len(peers)),
	})
}

// syncPeerAgentsMasterURL pushes this Master's current URL and public IP to all paired Peer Agents
// (updating MC_MASTER_URL, MC_MASTER_IP, and peers-<port>.txt, then restarting each agent asynchronously).
func (h *Handler) syncPeerAgentsMasterURL() (int, int, int, string) {
	srvs, err := h.store.ListServers()
	if err != nil {
		return 0, 0, 0, ""
	}
	var peers []db.Server
	for _, s := range srvs {
		if s.AuthMode == "peer" {
			if full, e := h.store.GetServerWithSecret(s.ID); e == nil && full.PeerCode != "" {
				peers = append(peers, *full)
			}
		}
	}
	masterURL := h.masterBaseURL()
	masterIP := h.masterPublicIP()
	if len(peers) == 0 || (masterURL == "" && masterIP == "") {
		return 0, 0, len(peers), masterURL
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	okCount, failCount := 0, 0

	for _, peer := range peers {
		s := peer
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			agentPort := s.AgentPort
			if agentPort <= 0 || agentPort > 65535 {
				agentPort = 2054
			}
			script := fmt.Sprintf(`set -e
PORT=%d
NEW_URL=%s
NEW_IP=%s
PEER_CODE=%s
SVC="mcontrol-agent-${PORT}.service"
UNIT="/etc/systemd/system/${SVC}"
if [ ! -f "$UNIT" ] && [ "$PORT" = "2054" ] && [ -f /etc/systemd/system/mcontrol-agent.service ]; then
  SVC="mcontrol-agent.service"
  UNIT="/etc/systemd/system/${SVC}"
fi
if [ ! -f "$UNIT" ]; then
  echo "UNIT_MISSING:$UNIT"
  exit 1
fi
PEERS_FILE="/etc/mcontrol-agent/peers-${PORT}.txt"
if [ -n "$NEW_IP" ] && [ -n "$PEER_CODE" ]; then
  mkdir -p /etc/mcontrol-agent
  touch "$PEERS_FILE"; chmod 600 "$PEERS_FILE" 2>/dev/null || true
  if ! grep -qxF "${NEW_IP}|${PEER_CODE}" "$PEERS_FILE" 2>/dev/null; then
    awk -F'|' -v ip="$NEW_IP" -v pc="$PEER_CODE" '$1 != ip || $2 != pc {print}' "$PEERS_FILE" > "${PEERS_FILE}.tmp" 2>/dev/null || true
    mv -f "${PEERS_FILE}.tmp" "$PEERS_FILE"
    echo "${NEW_IP}|${PEER_CODE}" >> "$PEERS_FILE"
  fi
fi
awk -v q='"' -v url="$NEW_URL" -v ip="$NEW_IP" '
  index($0, "Environment=" q "MC_MASTER_URL=") == 1 { if (url != "") { print "Environment=" q "MC_MASTER_URL=" url q; next } }
  index($0, "Environment=" q "MC_MASTER_IP=")  == 1 { if (ip  != "") { print "Environment=" q "MC_MASTER_IP="  ip  q; next } }
  { print }
' "$UNIT" > "${UNIT}.tmp" && mv -f "${UNIT}.tmp" "$UNIT"
if [ -n "$NEW_URL" ] && ! grep -q '^Environment="MC_MASTER_URL=' "$UNIT"; then
  awk -v q='"' -v url="$NEW_URL" '$0 == "[Service]" { print; print "Environment=" q "MC_MASTER_URL=" url q; next } { print }' "$UNIT" > "${UNIT}.tmp" && mv -f "${UNIT}.tmp" "$UNIT"
fi
if [ -n "$NEW_IP" ] && ! grep -q '^Environment="MC_MASTER_IP=' "$UNIT"; then
  awk -v q='"' -v ip="$NEW_IP" '$0 == "[Service]" { print; print "Environment=" q "MC_MASTER_IP=" ip q; next } { print }' "$UNIT" > "${UNIT}.tmp" && mv -f "${UNIT}.tmp" "$UNIT"
fi
RESTART_CMD="sleep 1; systemctl daemon-reload; systemctl restart ${SVC}"
if command -v systemd-run >/dev/null 2>&1; then
  systemd-run --no-block --unit="mc-agent-sync-$$" /bin/bash -c "$RESTART_CMD" >/dev/null 2>&1 || true
else
  nohup /bin/bash -c "$RESTART_CMD" >/dev/null 2>&1 &
fi
echo "SYNC_OK"`, agentPort, sshclient.ShQuote(masterURL), sshclient.ShQuote(masterIP), sshclient.ShQuote(s.PeerCode))

			res := sshclient.PeerExec(s.Host, agentPort, s.PeerCode, script, 15*time.Second, h.serverSocksProxy(&s))
			mu.Lock()
			if res.Err == nil && strings.Contains(res.Output, "SYNC_OK") {
				okCount++
			} else {
				failCount++
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	return okCount, failCount, len(peers), masterURL
}

func (h *Handler) handleSyncAgentsMasterURL(w http.ResponseWriter, r *http.Request) {
	if h.tenantMode || isRestrictedRole(r.Header.Get("X-MC-User")) {
		fail(w, http.StatusForbidden, "admin privileges required")
		return
	}
	okCnt, failCnt, total, masterURL := h.syncPeerAgentsMasterURL()
	if total == 0 {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "updated": 0, "failed": 0, "total": 0, "master_url": masterURL,
			"message": "No paired Peer Agent servers found.",
		})
		return
	}
	if masterURL == "" {
		fail(w, http.StatusBadRequest, "could not determine Master URL or public IP")
		return
	}
	_ = h.store.SetSetting("post_restore_sync_agents", "")
	h.logAudit(r.Header.Get("X-MC-User"), "POST", r.URL.Path, fmt.Sprintf("Synced Master URL (%s) to %d/%d peer agents", masterURL, okCnt, total))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         failCnt == 0 || okCnt > 0,
		"updated":    okCnt,
		"failed":     failCnt,
		"total":      total,
		"master_url": masterURL,
		"message":    fmt.Sprintf("Master URL (%s) synced to %d/%d peer agents (%d failed).", masterURL, okCnt, total, failCnt),
	})
}

// StartPostRestoreAgentSync runs a one-shot background sync after a restored Master boots,
// pushing the new Master URL/IP to all paired Peer Agents so reverse heartbeats resume automatically.
func (h *Handler) StartPostRestoreAgentSync() {
	if h == nil || h.tenantMode {
		return
	}
	if h.store.GetSetting("post_restore_sync_agents") != "1" {
		return
	}
	go func() {
		select {
		case <-time.After(15 * time.Second):
		case <-h.stopCh:
			return
		}
		if h.store.GetSetting("post_restore_sync_agents") != "1" {
			return
		}
		if h.masterBaseURL() == "" && h.masterPublicIP() == "" {
			select {
			case <-time.After(20 * time.Second):
			case <-h.stopCh:
				return
			}
		}
		okCnt, failCnt, total, masterURL := h.syncPeerAgentsMasterURL()
		_ = h.store.SetSetting("post_restore_sync_agents", "")
		if total > 0 {
			log.Printf("[restore] post-restore peer agent Master URL sync (%s): %d/%d updated (%d failed)", masterURL, okCnt, total, failCnt)
		}
	}()
}

func (h *Handler) handleLocalTweak(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	var cmd string
	switch req.Action {
	case "fw_off":
		cmd = `ufw disable 2>/dev/null || true; systemctl stop firewalld 2>/dev/null || true; systemctl disable firewalld 2>/dev/null || true; iptables -P INPUT ACCEPT 2>/dev/null || true; iptables -F 2>/dev/null || true; echo "Master firewall disabled & flushed."`
	case "fw_on":
		cmd = `if command -v ufw >/dev/null 2>&1; then ufw allow 22/tcp >/dev/null 2>&1 || true; ufw --force enable; else echo "UFW not installed on Master."; fi`
	case "bbr_on":
		cmd = `sysctl -w net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr && (grep -q "tcp_congestion_control=bbr" /etc/sysctl.conf || printf "\nnet.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n" >> /etc/sysctl.conf) && echo "BBR enabled on Master: $(sysctl -n net.ipv4.tcp_congestion_control)"`
	case "bbr_off":
		cmd = `sysctl -w net.ipv4.tcp_congestion_control=cubic && echo "BBR disabled on Master (cubic)."`
	case "ipv6_on":
		cmd = `sysctl -w net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv6.conf.lo.disable_ipv6=0 && echo "IPv6 enabled on Master."`
	case "ipv6_off":
		cmd = `sysctl -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1 net.ipv6.conf.lo.disable_ipv6=1 && echo "IPv6 disabled on Master."`
	case "net_opt":
		cmd = buildNetOptScript(false)
	case "clean_reset":
		cmd = `rm -f /etc/sysctl.d/99-mcontrol-*.conf 2>/dev/null || true
for tbl in nat raw mangle filter; do
  for ipt in iptables ip6tables; do
    command -v "$ipt" >/dev/null 2>&1 || continue
    if "$ipt"-save -t "$tbl" 2>/dev/null | grep -qE 'mc_global_mss|mc_tun_'; then
      "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE 'mc_global_mss|mc_tun_' | "$ipt"-restore -c -w 5 -T "$tbl" 2>/dev/null || true
    fi
  done
done
modprobe tcp_bbr 2>/dev/null || true
sysctl -w net.ipv4.tcp_mtu_probing=0 net.ipv4.tcp_orphan_retries=0 net.ipv4.tcp_no_metrics_save=0 net.ipv4.tcp_fin_timeout=60 net.ipv4.tcp_keepalive_time=7200 net.ipv4.tcp_keepalive_intvl=75 net.ipv4.tcp_keepalive_probes=9 >/dev/null 2>&1 || true
sysctl -w net.netfilter.nf_conntrack_tcp_timeout_established=432000 >/dev/null 2>&1 || true
sysctl -w net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
V6_UP=$(ip -6 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
[ -n "$V6_UP" ] && sysctl -w "net.ipv6.conf.${V6_UP}.accept_ra=2" >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.all.accept_ra=2 net.ipv6.conf.default.accept_ra=2 >/dev/null 2>&1 || true
echo "Master clean reset done: old 99-mcontrol-*.conf & mc_global_mss/mc_tun_* removed; clean defaults + BBR/FQ applied."`
	case "clear_cache":
		cmd = `sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true; journalctl --vacuum-time=2d 2>/dev/null || true; echo "Master RAM cache & old logs cleaned."`
	case "reboot":
		cmd = `nohup bash -c 'sleep 1 && reboot' >/dev/null 2>&1 & echo "Master reboot scheduled."`
	default:
		fail(w, http.StatusBadRequest, "unknown tweak action")
		return
	}
	log.Printf("master tweak %s by %s", req.Action, r.Header.Get("X-MC-User"))
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "bash", "-c", cmd).CombinedOutput()
	errStr := ""
	if err != nil {
		errStr = err.Error()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": err == nil, "output": strings.TrimSpace(string(out)), "error": errStr})
}

var validDomainRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$`)

// exportCertToRootCer mirrors issued/saved SSL certificates into /root/cer/<domain>/
// as fullchain.key and pem.key for external services (e.g. Xray, 3x-ui, Nginx).
func exportCertToRootCer(domain string, certPEM, keyPEM []byte) {
	if runtime.GOOS != "linux" || len(certPEM) == 0 || len(keyPEM) == 0 {
		return
	}
	dom := strings.ToLower(strings.TrimSpace(domain))
	dom = strings.TrimPrefix(dom, "https://")
	dom = strings.TrimPrefix(dom, "http://")
	if idx := strings.IndexAny(dom, "/:"); idx >= 0 {
		dom = dom[:idx]
	}
	if dom == "" || strings.Contains(dom, "..") || strings.ContainsAny(dom, `/\ `) {
		dom = "default"
	}
	dstDir := filepath.Join("/root/cer", dom)
	if err := os.MkdirAll(dstDir, 0755); err != nil {
		log.Printf("exportCertToRootCer mkdir %s: %v", dstDir, err)
		return
	}
	if err := os.WriteFile(filepath.Join(dstDir, "fullchain.key"), certPEM, 0644); err != nil {
		log.Printf("exportCertToRootCer write fullchain.key: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dstDir, "pem.key"), keyPEM, 0600); err != nil {
		log.Printf("exportCertToRootCer write pem.key: %v", err)
	}
}

func exportCertFilesToRootCer(domain, certPath, keyPath string) {
	c, err1 := os.ReadFile(certPath)
	k, err2 := os.ReadFile(keyPath)
	if err1 == nil && err2 == nil {
		exportCertToRootCer(domain, c, k)
	}
}

func (h *Handler) handleIssueACME(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain string `json:"domain"`
		Email  string `json:"email"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	domain := strings.ToLower(strings.TrimSpace(req.Domain))
	email := strings.TrimSpace(req.Email)
	if !validDomainRe.MatchString(domain) {
		fail(w, http.StatusBadRequest, "please enter a valid domain name (e.g. panel.example.com)")
		return
	}
	if email == "" {
		email = "admin@" + domain
	}
	dir := h.store.DataDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")

	// Install/use certbot (or acme.sh fallback) to issue a real Let's Encrypt certificate on port 80
	script := fmt.Sprintf(`set -e
DOM=%s
MAIL=%s
CRT=%s
KEY=%s
if ! command -v certbot >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq certbot >/dev/null
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q certbot >/dev/null
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q certbot >/dev/null
  fi
fi
if command -v certbot >/dev/null 2>&1; then
  certbot certonly --standalone --non-interactive --agree-tos --email "$MAIL" -d "$DOM" --keep-until-expiring --preferred-challenges http
  cp -f "/etc/letsencrypt/live/$DOM/fullchain.pem" "$CRT"
  cp -f "/etc/letsencrypt/live/$DOM/privkey.pem" "$KEY"
  chmod 600 "$CRT" "$KEY"
  echo "SSL certificate issued successfully via Let's Encrypt (certbot) for $DOM"
else
  if [ ! -x /root/.acme.sh/acme.sh ]; then
    curl -fsSL https://get.acme.sh | sh -s email="$MAIL"
  fi
  /root/.acme.sh/acme.sh --set-default-ca --server letsencrypt
  /root/.acme.sh/acme.sh --issue --standalone -d "$DOM" --force
  /root/.acme.sh/acme.sh --install-cert -d "$DOM" --fullchain-file "$CRT" --key-file "$KEY"
  chmod 600 "$CRT" "$KEY"
  echo "SSL certificate issued successfully via Let's Encrypt (acme.sh) for $DOM"
fi
`, sshclient.ShQuote(domain), sshclient.ShQuote(email), sshclient.ShQuote(certPath), sshclient.ShQuote(keyPath))

	log.Printf("issuing Let's Encrypt SSL for %s by %s", domain, r.Header.Get("X-MC-User"))
	ctx, cancel := context.WithTimeout(r.Context(), 180*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "bash", "-c", script).CombinedOutput()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"ok":     false,
			"error":  "SSL issuance failed (ensure DNS A record points to this server & port 80 is free)",
			"output": strings.TrimSpace(string(out)),
		})
		return
	}
	if _, kerr := tls.LoadX509KeyPair(certPath, keyPath); kerr != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"ok":     false,
			"error":  "Issued TLS certificate failed keypair validation: " + kerr.Error(),
			"output": strings.TrimSpace(string(out)),
		})
		return
	}
	exportCertFilesToRootCer(domain, certPath, keyPath)
	h.exportCertFilesToStorageBox(domain, certPath, keyPath)
	_ = h.store.SetListenDomain(domain)
	st := h.store.GetSettings()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"domain":   domain,
		"port":     st.PanelPort,
		"web_path": st.WebPath,
		"output":   strings.TrimSpace(string(out)),
		"message":  "Let's Encrypt SSL issued for " + domain + "! Restarting on HTTPS...",
	})
	h.triggerRestart(1500 * time.Millisecond)
}

func (h *Handler) handleLocalCleanCache(w http.ResponseWriter, r *http.Request) {
	_, _ = runBashWithTimeout(20*time.Second, "sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true; rm -rf /tmp/mcontrol-tmp-* 2>/dev/null || true")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Master RAM & temp cache cleaned!"})
}

func (h *Handler) handleLocalRestart(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Restarting MControl panel..."})
	h.triggerRestart(500 * time.Millisecond)
}
