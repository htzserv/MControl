package api

// Security helpers introduced in v1.1.4.

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/scrypt"
)

// ── Encrypted backups ────────────────────────────────────────────────────────

const (
	backupMagic      = "MCBK1\n"
	backupPassKey    = "backup_passphrase_enc"
	backupPassMinLen = 10
)

var errBackupPass = errors.New("backup is encrypted: wrong or missing passphrase")

func backupAEAD(pass string, salt []byte) (cipher.AEAD, error) {
	key, err := scrypt.Key([]byte(pass), salt, 1<<15, 8, 1, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// sealBackup returns magic | salt(16) | nonce(12) | AES-256-GCM(data).
func sealBackup(data []byte, pass string) ([]byte, error) {
	head := make([]byte, 16+12)
	if _, err := rand.Read(head); err != nil {
		return nil, err
	}
	aead, err := backupAEAD(pass, head[:16])
	if err != nil {
		return nil, err
	}
	out := append([]byte(backupMagic), head...)
	return aead.Seal(out, head[16:], data, []byte(backupMagic)), nil
}

func openBackup(data []byte, pass string) ([]byte, error) {
	if !bytes.HasPrefix(data, []byte(backupMagic)) {
		return data, nil
	}
	rest := data[len(backupMagic):]
	if pass == "" || len(rest) < 28 {
		return nil, errBackupPass
	}
	aead, err := backupAEAD(pass, rest[:16])
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, rest[16:28], rest[28:], []byte(backupMagic))
	if err != nil {
		return nil, errBackupPass
	}
	return plain, nil
}

func (h *Handler) backupPassphrase() string {
	enc := h.store.GetSetting(backupPassKey)
	if enc == "" {
		return ""
	}
	p, err := h.store.Decrypt(enc)
	if err != nil {
		return ""
	}
	return p
}

// protectBackup encrypts a backup archive when a passphrase is configured.
// It fails closed: a stored but unreadable passphrase never yields a plain archive.
func (h *Handler) protectBackup(data []byte, fname string) ([]byte, string, error) {
	if h.store.GetSetting(backupPassKey) == "" {
		return data, fname, nil
	}
	pass := h.backupPassphrase()
	if pass == "" {
		return nil, "", errors.New("stored backup passphrase cannot be read; set it again")
	}
	out, err := sealBackup(data, pass)
	if err != nil {
		return nil, "", err
	}
	return out, strings.TrimSuffix(fname, ".zip") + ".mcbak", nil
}

// unlockUpload decrypts an uploaded backup using the form passphrase or the stored one.
func (h *Handler) unlockUpload(w http.ResponseWriter, r *http.Request, data []byte) ([]byte, bool) {
	if !bytes.HasPrefix(data, []byte(backupMagic)) {
		return data, true
	}
	pass := r.FormValue("passphrase")
	if pass == "" {
		pass = h.backupPassphrase()
	}
	out, err := openBackup(data, pass)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "need_passphrase": true, "error": errBackupPass.Error()})
		return nil, false
	}
	return out, true
}

func (h *Handler) handleBackupPassphrase(w http.ResponseWriter, r *http.Request) {
	user := r.Header.Get("X-MC-User")
	if strings.HasPrefix(user, "viewer:") || strings.HasPrefix(user, "operator:") {
		fail(w, http.StatusForbidden, "admin privileges required")
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "set": h.store.GetSetting(backupPassKey) != ""})
		return
	}
	var req struct {
		Passphrase string `json:"passphrase"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	enc := ""
	if req.Passphrase != "" {
		if len(req.Passphrase) < backupPassMinLen {
			fail(w, http.StatusBadRequest, "passphrase must be at least 10 characters")
			return
		}
		var err error
		if enc, err = h.store.Encrypt(req.Passphrase); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if err := h.store.SetSetting(backupPassKey, enc); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "set": enc != ""})
}

// ── First-run setup token ────────────────────────────────────────────────────

const setupTokenFile = "setup.token"

var setupTokenMu sync.Mutex

// SetupToken returns the one-time first-run token, creating it on first use.
// It returns "" once setup is complete.
func (h *Handler) SetupToken() string {
	setupTokenMu.Lock()
	defer setupTokenMu.Unlock()
	path := filepath.Join(h.store.DataDir(), setupTokenFile)
	if h.store.IsSetupDone() {
		_ = os.Remove(path)
		return ""
	}
	if b, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(b))) >= 32 {
		return strings.TrimSpace(string(b))
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return ""
	}
	tok := hex.EncodeToString(raw)
	if err := os.WriteFile(path, []byte(tok+"\n"), 0600); err != nil {
		return ""
	}
	return tok
}

func (h *Handler) requireSetupToken(w http.ResponseWriter, r *http.Request) bool {
	want := h.SetupToken()
	got := strings.TrimSpace(r.Header.Get("X-Setup-Token"))
	if want != "" && subtle.ConstantTimeCompare([]byte(want), []byte(got)) == 1 {
		return true
	}
	writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "need_setup_token": true,
		"error": "invalid setup token (run on the server: cat " + filepath.Join(h.store.DataDir(), setupTokenFile) + ")"})
	return false
}

// ── Restricted roles (viewer / operator): deny by default ────────────────────

func isRestrictedRole(user string) bool {
	return strings.HasPrefix(user, "viewer:") || strings.HasPrefix(user, "operator:")
}

var restrictedGET = []string{
	"/api/local/stats", "/api/local/tweak/status", "/api/servers", "/api/servers/resolve-ipv6",
	"/api/servers/binaries-status", "/api/servers/{id}/replace/live", "/api/servers/{id}/speedtest",
	"/api/servers/{id}/tweak/status", "/api/servers/{id}/setup/status", "/api/servers/{id}/ports",
	"/api/servers/{id}/services", "/api/ui/nav-tabs", "/api/ui/tab-prefs", "/api/ui/server-groups",
	"/api/ui/theme", "/api/ui/mode", "/api/settings", "/api/profiles/ports",
	"/api/tunnels", "/api/tunnels/live-pings", "/api/tunnels/healer", "/api/tunnels/free-port",
	"/api/tunnels/{id}/metrics", "/api/tunnels/smart/status", "/api/tunnels/smart/autofailover",
	"/api/tunnels/benchmark/status", "/api/tunnels/benchmark/history",
	"/api/monitors", "/api/monitors/incidents", "/api/pro/topology", "/api/pro/tags",
	"/api/pro/quotas", "/api/pro/metrics", "/api/license/status", "/api/update/check",
	"/api/update/status", "/api/datacenters/status",
}

func restrictedGETAllowed(path string) bool {
	got := strings.Split(path, "/")
next:
	for _, pattern := range restrictedGET {
		want := strings.Split(pattern, "/")
		if len(want) != len(got) {
			continue
		}
		for i := range want {
			if want[i] != got[i] && !(want[i] == "{id}" && got[i] != "") {
				continue next
			}
		}
		return true
	}
	return false
}

func isSecretField(name string) bool {
	n := strings.ToLower(name)
	for _, s := range []string{"token", "secret", "pass", "key", "psk", "uuid", "cred"} {
		if strings.Contains(n, s) {
			return true
		}
	}
	return false
}

func scrubValue(v any) {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			if isSecretField(k) {
				t[k] = ""
				continue
			}
			scrubValue(child)
		}
	case []any:
		for _, child := range t {
			scrubValue(child)
		}
	}
}

func scrubJSON(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return raw
	}
	var v any
	if json.Unmarshal([]byte(raw), &v) != nil {
		return ""
	}
	scrubValue(v)
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

// ── Real client IP (only trusted when the direct peer is a known proxy) ───────

var cloudflareNets = func() []*net.IPNet {
	var out []*net.IPNet
	for _, c := range []string{
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
		"108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
		"162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
		"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
		"2a06:98c0::/29", "2c0f:f248::/32",
	} {
		if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, n)
		}
	}
	return out
}()

func proxiedClientIP(peer string, hdr http.Header) string {
	ip := net.ParseIP(peer)
	if ip == nil {
		return peer
	}
	for _, n := range cloudflareNets {
		if n.Contains(ip) {
			if c := net.ParseIP(strings.TrimSpace(hdr.Get("CF-Connecting-IP"))); c != nil {
				return c.String()
			}
			return peer
		}
	}
	if ip.IsLoopback() {
		// A local reverse proxy appends the address it saw as the last entry.
		parts := strings.Split(strings.Join(hdr.Values("X-Forwarded-For"), ","), ",")
		if c := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); c != nil {
			return c.String()
		}
	}
	return peer
}

// ── Tenant outbound guard (anti-SSRF) ────────────────────────────────────────

// SetTenantMode marks a handler as serving an untrusted SaaS tenant.
func (h *Handler) SetTenantMode() { h.tenantMode = true }

var cgnatNet = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

func isInternalIP(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || cgnatNet.Contains(ip) {
		return true
	}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
			return true
		}
	}
	return false
}

var errInternalTarget = errors.New("internal or local addresses are not allowed for this account")

func resolvePublic(host string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, strings.Trim(host, "[]"))
	if err != nil {
		return "", err
	}
	for _, a := range ips {
		if isInternalIP(a.IP) {
			return "", errInternalTarget
		}
	}
	if len(ips) == 0 {
		return "", errInternalTarget
	}
	return ips[0].IP.String(), nil
}

// publicOnlyTransport checks the address actually dialed, so redirects and DNS rebinding are covered.
func publicOnlyTransport() *http.Transport {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil || isInternalIP(net.ParseIP(host)) {
			return errInternalTarget
		}
		return nil
	}}
	return &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true}
}

// ── Host-key pinning for custom terminal hosts ───────────────────────────────

var termKeyMu sync.Mutex

func (h *Handler) termHostKeys() map[string]string {
	m := map[string]string{}
	_ = json.Unmarshal([]byte(h.store.GetSetting("term_host_keys_json")), &m)
	return m
}

func (h *Handler) setTermHostKey(addr, fp string) {
	termKeyMu.Lock()
	defer termKeyMu.Unlock()
	m := h.termHostKeys()
	if fp == "" {
		delete(m, addr)
	} else {
		m[addr] = fp
	}
	b, _ := json.Marshal(m)
	_ = h.store.SetSetting("term_host_keys_json", string(b))
}

// certWarning explains why a certificate would not be trusted, or returns "".
func certWarning(state *tls.ConnectionState, host string) string {
	if state == nil || len(state.PeerCertificates) == 0 {
		return ""
	}
	opts := x509.VerifyOptions{DNSName: host, Intermediates: x509.NewCertPool()}
	for _, c := range state.PeerCertificates[1:] {
		opts.Intermediates.AddCert(c)
	}
	if _, err := state.PeerCertificates[0].Verify(opts); err != nil {
		return err.Error()
	}
	return ""
}
