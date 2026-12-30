package api

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/htzserv/MControl/internal/sshclient"
)

type certIssueJob struct {
	ID          string   `json:"id"`
	Domain      string   `json:"domain"`
	Challenge   string   `json:"challenge"` // "auto" | "dns" | "http"
	ViaOutbound bool     `json:"via_outbound"`
	Running     bool     `json:"running"`
	Done        bool     `json:"done"`
	OK          bool     `json:"ok"`
	Error       string   `json:"error,omitempty"`
	Log         string   `json:"log,omitempty"`
	Files          []string `json:"files,omitempty"`
	CertDir        string   `json:"cert_dir,omitempty"`
	StorageBoxPath string   `json:"storage_box_path,omitempty"`
	StartedAt   int64    `json:"started_at"`
	UpdatedAt   int64    `json:"updated_at"`
}

func (h *Handler) getCertJobCopy() *certIssueJob {
	h.certJobMu.Lock()
	defer h.certJobMu.Unlock()
	if h.certJobCur == nil {
		return nil
	}
	cp := *h.certJobCur
	cp.Files = append([]string(nil), h.certJobCur.Files...)
	return &cp
}

func (h *Handler) setCertJobLog(line string) {
	h.certJobMu.Lock()
	defer h.certJobMu.Unlock()
	if h.certJobCur == nil {
		return
	}
	if h.certJobCur.Log != "" {
		h.certJobCur.Log += "\n"
	}
	h.certJobCur.Log += line
	h.certJobCur.UpdatedAt = time.Now().Unix()
}

func sanitizeCertDomain(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	if idx := strings.IndexAny(d, "/:"); idx >= 0 {
		d = d[:idx]
	}
	d = strings.TrimPrefix(d, "*.")
	return strings.TrimSpace(d)
}

func certBundleDir(domain string) string {
	dom := sanitizeCertDomain(domain)
	if dom == "" || strings.Contains(dom, "..") || strings.ContainsAny(dom, `/\ `) {
		dom = "default"
	}
	return filepath.Join("/root/cer", dom)
}

func (h *Handler) outboundProxyActive() (bool, string) {
	cfg := h.loadOutboundCfg()
	if !cfg.Enabled || cfg.ActiveNodeID == "" {
		return false, ""
	}
	sCtx, sCancel := context.WithTimeout(context.Background(), 5*time.Second)
	out, err := exec.CommandContext(sCtx, "systemctl", "is-active", outboundUnit).Output()
	sCancel()
	if err != nil || strings.TrimSpace(string(out)) != "active" {
		return false, ""
	}
	return true, fmt.Sprintf("socks5h://127.0.0.1:%d", outboundSocksPort)
}

func (h *Handler) handleCertIssueStart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain        string `json:"domain"`
		Email         string `json:"email"`
		Challenge     string `json:"challenge"` // "auto" | "dns" | "http"
		ForceOutbound bool   `json:"force_outbound"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	dom := sanitizeCertDomain(req.Domain)
	if !validDomainRe.MatchString(dom) {
		fail(w, http.StatusBadRequest, "invalid domain name: "+req.Domain)
		return
	}
	email := strings.TrimSpace(req.Email)
	if email == "" {
		email = "admin@" + dom
	}
	mode := strings.ToLower(strings.TrimSpace(req.Challenge))
	if mode != "dns" && mode != "http" {
		mode = "auto"
	}

	h.certJobMu.Lock()
	if h.certJobCur != nil && h.certJobCur.Running {
		h.certJobMu.Unlock()
		fail(w, http.StatusConflict, "a certificate issuance job is already running")
		return
	}
	job := &certIssueJob{
		ID:        fmt.Sprintf("cert-%d", time.Now().UnixNano()),
		Domain:    dom,
		Challenge: mode,
		Running:   true,
		StartedAt: time.Now().Unix(),
		UpdatedAt: time.Now().Unix(),
	}
	h.certJobCur = job
	h.certJobMu.Unlock()

	go h.runMasterCertIssue(dom, email, mode, req.ForceOutbound)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": h.getCertJobCopy()})
}

func (h *Handler) handleCertIssueStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": h.getCertJobCopy()})
}

func (h *Handler) handleCertDownloadZip(w http.ResponseWriter, r *http.Request) {
	dom := sanitizeCertDomain(r.URL.Query().Get("domain"))
	if dom == "" {
		if cur := h.getCertJobCopy(); cur != nil {
			dom = sanitizeCertDomain(cur.Domain)
		}
	}
	if dom == "" || !validDomainRe.MatchString(dom) || strings.Contains(dom, "..") || strings.ContainsAny(dom, `/\`) {
		fail(w, http.StatusBadRequest, "valid domain is required")
		return
	}
	dir := certBundleDir(dom)
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		certRoot, _ := filepath.Abs(filepath.Join(h.storageBoxDir(), "cert"))
		sbCertDir, _ := filepath.Abs(filepath.Join(certRoot, dom))
		if certRoot != "" && strings.HasPrefix(sbCertDir, certRoot+string(os.PathSeparator)) {
			if sbEnts, sbErr := os.ReadDir(sbCertDir); sbErr == nil && len(sbEnts) > 0 {
				dir = sbCertDir
				entries = sbEnts
				err = nil
			}
		}
	}
	if err != nil || len(entries) == 0 {
		fail(w, http.StatusNotFound, "certificate files not found for "+dom)
		return
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	added := 0
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		data, rErr := os.ReadFile(filepath.Join(dir, ent.Name()))
		if rErr != nil || len(data) == 0 {
			continue
		}
		fw, cErr := zw.Create(ent.Name())
		if cErr != nil {
			continue
		}
		if _, wErr := fw.Write(data); wErr == nil {
			added++
		}
	}
	_ = zw.Close()
	if added == 0 {
		fail(w, http.StatusNotFound, "no certificate files available in "+dir)
		return
	}

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": dom + "-cert.zip"}))
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func (h *Handler) findDNSZoneForDomain(dom string, cfg cfConfig, cache cfCache) (provider string, zoneID string, zoneName string) {
	bestLen := 0
	for _, z := range cache.Zones {
		zn := strings.ToLower(strings.TrimSpace(z.Name))
		if zn == "" {
			continue
		}
		if dom == zn || strings.HasSuffix(dom, "."+zn) {
			if len(zn) > bestLen {
				bestLen = len(zn)
				prov := strings.ToLower(strings.TrimSpace(z.Provider))
				if prov == "" {
					if strings.HasPrefix(z.ID, "arvan:") {
						prov = "arvan"
					} else {
						prov = "cloudflare"
					}
				}
				provider = prov
				zoneID = z.ID
				zoneName = zn
			}
		}
	}
	if provider == "" {
		if cfg.ArvanEnabled && cfg.ArvanAPIKey != "" {
			return "arvan", "arvan:" + dom, dom
		}
		if cfg.Enabled && (cfg.APIToken != "" || (cfg.AuthMode == "global" && cfg.Email != "" && cfg.APIKey != "")) {
			return "cloudflare", "", dom
		}
	}
	return provider, zoneID, zoneName
}

func (h *Handler) runMasterCertIssue(domain, email, mode string, forceOutbound bool) {
	finish := func(ok bool, errMsg string) {
		h.certJobMu.Lock()
		if h.certJobCur != nil {
			h.certJobCur.Running = false
			h.certJobCur.Done = true
			h.certJobCur.OK = ok
			h.certJobCur.Error = errMsg
			h.certJobCur.CertDir = certBundleDir(domain)
			h.certJobCur.StorageBoxPath = "cert/" + filepath.Base(certBundleDir(domain))
			h.certJobCur.Files = listCertBundleFiles(domain)
			h.certJobCur.UpdatedAt = time.Now().Unix()
		}
		h.certJobMu.Unlock()
	}
	if h.tenantMode {
		finish(false, "master SSL issuance is disabled for tenant accounts")
		return
	}
	defer func() {
		if rec := recover(); rec != nil {
			finish(false, fmt.Sprintf("internal panic: %v", rec))
		}
	}()

	h.setCertJobLog(fmt.Sprintf("[master] Starting SSL issuance for %s (mode=%s)", domain, mode))

	obActive, proxyURL := h.outboundProxyActive()
	useProxy := false
	if forceOutbound {
		if !obActive {
			h.setCertJobLog("[master] Forced outbound requested, but Outbound is not active; trying direct connection.")
		} else {
			useProxy = true
			h.setCertJobLog("[master] Using active Master Outbound proxy: " + proxyURL)
		}
	} else {
		testCtx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		testCmd := exec.CommandContext(testCtx, "curl", "-fsS", "--max-time", "5", "https://acme-v02.api.letsencrypt.org/directory")
		errDirect := testCmd.Run()
		cancel()
		if errDirect != nil {
			h.setCertJobLog("[master] Direct access to Let's Encrypt unavailable/blocked.")
			if obActive {
				useProxy = true
				h.setCertJobLog("[master] Falling back to active Master Outbound (" + proxyURL + ")...")
			} else {
				h.setCertJobLog("[master] Warning: Master Outbound is not active; attempting direct ACME anyway.")
			}
		} else {
			h.setCertJobLog("[master] Direct access to Let's Encrypt is reachable.")
		}
	}

	h.certJobMu.Lock()
	if h.certJobCur != nil {
		h.certJobCur.ViaOutbound = useProxy
	}
	h.certJobMu.Unlock()

	cfg := h.loadCFConfig()
	cache := h.loadCFCache()
	prov, zoneID, zoneName := h.findDNSZoneForDomain(domain, cfg, cache)

	tryDNS := (mode == "dns" || mode == "auto") && prov != ""
	var lastErr string

	if tryDNS {
		h.setCertJobLog(fmt.Sprintf("[dns-01] Detected DNS provider=%s for zone=%s", prov, zoneName))
		okDNS, outDNS := h.issueCertViaDNS01(domain, email, prov, zoneID, zoneName, cfg, proxyURL, useProxy)
		if outDNS != "" {
			h.setCertJobLog(outDNS)
		}
		if okDNS {
			if err := h.finalizeCertBundle(domain); err != nil {
				finish(false, err.Error())
				return
			}
			h.setCertJobLog("[done] Certificate files saved to " + certBundleDir(domain))
			finish(true, "")
			return
		}
		lastErr = "DNS-01 challenge failed"
		if mode == "dns" {
			finish(false, lastErr)
			return
		}
		h.setCertJobLog("[auto] DNS-01 did not succeed; falling back to HTTP-01 standalone...")
	}

	if mode == "http" || mode == "auto" {
		okHTTP, outHTTP := h.issueCertViaHTTP01(domain, email, proxyURL, useProxy)
		if outHTTP != "" {
			h.setCertJobLog(outHTTP)
		}
		if okHTTP {
			if err := h.finalizeCertBundle(domain); err != nil {
				finish(false, err.Error())
				return
			}
			h.setCertJobLog("[done] Certificate files saved to " + certBundleDir(domain))
			finish(true, "")
			return
		}
		lastErr = "HTTP-01 challenge failed (ensure port 80 is free & DNS A record points to Master IP)"
	}

	finish(false, lastErr)
}

func (h *Handler) issueCertViaHTTP01(domain, email, proxyURL string, useProxy bool) (bool, string) {
	certPath, keyPath, err := h.certWorkPaths(domain)
	if err != nil {
		return false, "cannot prepare certificate work directory: " + err.Error()
	}
	proxyEnv := ""
	if useProxy && proxyURL != "" {
		proxyEnv = fmt.Sprintf("export HTTPS_PROXY=%s HTTP_PROXY=%s ALL_PROXY=%s https_proxy=%s http_proxy=%s all_proxy=%s NO_PROXY='127.0.0.1,localhost' no_proxy='127.0.0.1,localhost'",
			sshclient.ShQuote(proxyURL), sshclient.ShQuote(proxyURL), sshclient.ShQuote(proxyURL),
			sshclient.ShQuote(proxyURL), sshclient.ShQuote(proxyURL), sshclient.ShQuote(proxyURL))
	}
	script := fmt.Sprintf(`set -e
%s
DOM=%s
MAIL=%s
CRT=%s
KEY=%s
# certbot talks to Let's Encrypt with python-requests. When traffic goes through
# the SOCKS5 proxy, requests needs PySocks, otherwise it fails with
# "InvalidSchema: Missing dependencies for SOCKS support".
ensure_socks_support() {
  python3 -c "import socks" >/dev/null 2>&1 && return 0
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-socks >/dev/null 2>&1 || true
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q python3-PySocks >/dev/null 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q python3-PySocks >/dev/null 2>&1 || true
  fi
  python3 -c "import socks" >/dev/null 2>&1 || python3 -m pip install -q --disable-pip-version-check --break-system-packages PySocks >/dev/null 2>&1 || true
}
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
  ensure_socks_support
  certbot certonly --standalone --non-interactive --agree-tos --email "$MAIL" -d "$DOM" --keep-until-expiring --preferred-challenges http
  cp -f "/etc/letsencrypt/live/$DOM/fullchain.pem" "$CRT"
  cp -f "/etc/letsencrypt/live/$DOM/privkey.pem" "$KEY"
  chmod 600 "$CRT" "$KEY"
  echo "[http-01] Issued via certbot for $DOM"
else
  if [ ! -x /root/.acme.sh/acme.sh ]; then
    curl -fsSL https://get.acme.sh | sh -s email="$MAIL"
  fi
  /root/.acme.sh/acme.sh --set-default-ca --server letsencrypt
  /root/.acme.sh/acme.sh --issue --standalone -d "$DOM" --force
  /root/.acme.sh/acme.sh --install-cert -d "$DOM" --fullchain-file "$CRT" --key-file "$KEY"
  chmod 600 "$CRT" "$KEY"
  echo "[http-01] Issued via acme.sh for $DOM"
fi
`, proxyEnv, sshclient.ShQuote(domain), sshclient.ShQuote(email), sshclient.ShQuote(certPath), sshclient.ShQuote(keyPath))

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "bash", "-c", script).CombinedOutput()
	if err != nil {
		return false, strings.TrimSpace(string(out))
	}
	return true, strings.TrimSpace(string(out))
}

func (h *Handler) createACMETXTRecord(prov, zoneID, zoneName, fqdn, txtVal string, cfg cfConfig) (string, error) {
	if prov == "arvan" {
		dom := strings.TrimPrefix(zoneID, "arvan:")
		if dom == "" {
			dom = zoneName
		}
		sub := arvanSubName(fqdn, dom)
		u := fmt.Sprintf("https://napi.arvancloud.ir/cdn/4.0/domains/%s/dns-records", url.PathEscape(dom))
		payload := map[string]any{
			"type":  "txt",
			"name":  sub,
			"value": map[string]any{"text": txtVal},
			"ttl":   120,
			"cloud": false,
		}
		raw, code, err := h.arvanHTTPDo("POST", u, cfg.ArvanAPIKey, payload)
		if err != nil {
			return "", err
		}
		if code < 200 || code >= 300 {
			return "", fmt.Errorf("arvan create TXT HTTP %d: %s", code, string(raw))
		}
		var parsed struct {
			Data struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		_ = json.Unmarshal(raw, &parsed)
		return parsed.Data.ID, nil
	}

	zid := zoneID
	if zid == "" {
		rawZ, codeZ, errZ := h.cfHTTPDoCode("GET", "https://api.cloudflare.com/client/v4/zones?name="+url.QueryEscape(zoneName), cfg, nil)
		if errZ != nil {
			return "", errZ
		}
		if codeZ < 200 || codeZ >= 300 {
			return "", fmt.Errorf("cf zone lookup HTTP %d: %s", codeZ, string(rawZ))
		}
		var zRes struct {
			Result []struct {
				ID string `json:"id"`
			} `json:"result"`
		}
		_ = json.Unmarshal(rawZ, &zRes)
		if len(zRes.Result) == 0 {
			return "", fmt.Errorf("cloudflare zone not found for %s", zoneName)
		}
		zid = zRes.Result[0].ID
	}
	u := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records", url.PathEscape(zid))
	payload := map[string]any{
		"type":    "TXT",
		"name":    fqdn,
		"content": txtVal,
		"ttl":     120,
		"proxied": false,
	}
	raw, code, err := h.cfHTTPDoCode("POST", u, cfg, payload)
	if err != nil {
		return "", err
	}
	if code < 200 || code >= 300 {
		return "", fmt.Errorf("cf create TXT HTTP %d: %s", code, string(raw))
	}
	var parsed struct {
		Result struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	_ = json.Unmarshal(raw, &parsed)
	return parsed.Result.ID, nil
}

func (h *Handler) deleteACMETXTRecord(prov, zoneID, zoneName, recID string, cfg cfConfig) {
	if recID == "" {
		return
	}
	if prov == "arvan" {
		dom := strings.TrimPrefix(zoneID, "arvan:")
		if dom == "" {
			dom = zoneName
		}
		u := fmt.Sprintf("https://napi.arvancloud.ir/cdn/4.0/domains/%s/dns-records/%s", url.PathEscape(dom), url.PathEscape(recID))
		_, _, _ = h.arvanHTTPDo("DELETE", u, cfg.ArvanAPIKey, nil)
		return
	}
	if zoneID == "" && zoneName != "" {
		rawZ, codeZ, errZ := h.cfHTTPDoCode("GET", "https://api.cloudflare.com/client/v4/zones?name="+url.QueryEscape(zoneName), cfg, nil)
		if errZ == nil && codeZ >= 200 && codeZ < 300 {
			var zRes struct {
				Result []struct {
					ID string `json:"id"`
				} `json:"result"`
			}
			_ = json.Unmarshal(rawZ, &zRes)
			if len(zRes.Result) > 0 {
				zoneID = zRes.Result[0].ID
			}
		}
	}
	if zoneID != "" {
		u := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records/%s", url.PathEscape(zoneID), url.PathEscape(recID))
		_, _, _ = h.cfHTTPDoCode("DELETE", u, cfg, nil)
	}
}

func (h *Handler) issueCertViaDNS01(domain, email, prov, zoneID, zoneName string, cfg cfConfig, proxyURL string, useProxy bool) (bool, string) {
	dir := h.store.DataDir()
	certPath, keyPath, err := h.certWorkPaths(domain)
	if err != nil {
		return false, "cannot prepare certificate work directory: " + err.Error()
	}

	proxyEnv := ""
	if useProxy && proxyURL != "" {
		proxyEnv = fmt.Sprintf("export HTTPS_PROXY=%s HTTP_PROXY=%s ALL_PROXY=%s https_proxy=%s http_proxy=%s all_proxy=%s NO_PROXY='127.0.0.1,localhost' no_proxy='127.0.0.1,localhost'",
			sshclient.ShQuote(proxyURL), sshclient.ShQuote(proxyURL), sshclient.ShQuote(proxyURL),
			sshclient.ShQuote(proxyURL), sshclient.ShQuote(proxyURL), sshclient.ShQuote(proxyURL))
	}

	var txtMu sync.Mutex
	txtRecords := map[string]string{}
	ln, lnErr := net.Listen("tcp", "127.0.0.1:0")
	if lnErr != nil {
		return false, "failed to start local ACME hook listener: " + lnErr.Error()
	}
	defer ln.Close()
	hookAddr := ln.Addr().String()
	srvMux := http.NewServeMux()
	srvMux.HandleFunc("/hook", func(w http.ResponseWriter, r *http.Request) {
		var p struct {
			Action string `json:"action"`
			Domain string `json:"domain"`
			Value  string `json:"value"`
		}
		_ = json.NewDecoder(r.Body).Decode(&p)
		fqdn := "_acme-challenge." + sanitizeCertDomain(p.Domain)
		if p.Action == "present" && p.Value != "" {
			rid, err := h.createACMETXTRecord(prov, zoneID, zoneName, fqdn, p.Value, cfg)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			txtMu.Lock()
			txtRecords[p.Value] = rid
			txtMu.Unlock()
			time.Sleep(12 * time.Second)
			_, _ = w.Write([]byte("ok"))
		} else if p.Action == "cleanup" {
			txtMu.Lock()
			rid := txtRecords[p.Value]
			delete(txtRecords, p.Value)
			txtMu.Unlock()
			if rid != "" {
				h.deleteACMETXTRecord(prov, zoneID, zoneName, rid, cfg)
			}
			_, _ = w.Write([]byte("ok"))
		}
	})
	hookSrv := &http.Server{Handler: srvMux}
	go func() { _ = hookSrv.Serve(ln) }()
	defer hookSrv.Close()

	authHook := filepath.Join(dir, "mc-acme-auth.sh")
	cleanHook := filepath.Join(dir, "mc-acme-clean.sh")
	authSh := fmt.Sprintf(`#!/usr/bin/env bash
set -e
curl --noproxy '*' -fsS -X POST "http://%s/hook" -H "Content-Type: application/json" \
  -d "{\"action\":\"present\",\"domain\":\"${CERTBOT_DOMAIN}\",\"value\":\"${CERTBOT_VALIDATION}\"}"
`, hookAddr)
	cleanSh := fmt.Sprintf(`#!/usr/bin/env bash
curl --noproxy '*' -fsS -X POST "http://%s/hook" -H "Content-Type: application/json" \
  -d "{\"action\":\"cleanup\",\"domain\":\"${CERTBOT_DOMAIN}\",\"value\":\"${CERTBOT_VALIDATION}\"}" || true
`, hookAddr)
	_ = os.WriteFile(authHook, []byte(authSh), 0700)
	_ = os.WriteFile(cleanHook, []byte(cleanSh), 0700)
	defer os.Remove(authHook)
	defer os.Remove(cleanHook)

	runCmd := fmt.Sprintf(`set -e
%s
DOM=%s
MAIL=%s
CRT=%s
KEY=%s
# certbot talks to Let's Encrypt with python-requests. When traffic goes through
# the SOCKS5 proxy, requests needs PySocks, otherwise it fails with
# "InvalidSchema: Missing dependencies for SOCKS support".
ensure_socks_support() {
  python3 -c "import socks" >/dev/null 2>&1 && return 0
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-socks >/dev/null 2>&1 || true
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q python3-PySocks >/dev/null 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q python3-PySocks >/dev/null 2>&1 || true
  fi
  python3 -c "import socks" >/dev/null 2>&1 || python3 -m pip install -q --disable-pip-version-check --break-system-packages PySocks >/dev/null 2>&1 || true
}
if ! command -v certbot >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq certbot >/dev/null
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q certbot >/dev/null
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q certbot >/dev/null
  fi
fi
ensure_socks_support
certbot certonly --manual --preferred-challenges dns --non-interactive --agree-tos --keep-until-expiring --email "$MAIL" -d "$DOM" \
  --manual-auth-hook %s --manual-cleanup-hook %s
cp -f "/etc/letsencrypt/live/$DOM/fullchain.pem" "$CRT"
cp -f "/etc/letsencrypt/live/$DOM/privkey.pem" "$KEY"
chmod 600 "$CRT" "$KEY"
echo "[dns-01] Issued via certbot + DNS API for $DOM"
`, proxyEnv, sshclient.ShQuote(domain), sshclient.ShQuote(email), sshclient.ShQuote(certPath), sshclient.ShQuote(keyPath),
		sshclient.ShQuote(authHook), sshclient.ShQuote(cleanHook))

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "bash", "-c", runCmd).CombinedOutput()
	if err != nil {
		return false, strings.TrimSpace(string(out))
	}
	return true, strings.TrimSpace(string(out))
}

func listCertBundleFiles(domain string) []string {
	dir := certBundleDir(domain)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if !e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out
}

// certWorkPaths returns the per-domain scratch files that a fresh issuance writes to.
// Issuance must never touch the panel's own tls.crt/tls.key in the data directory,
// otherwise issuing a certificate for a subdomain would replace the panel's certificate.
func (h *Handler) certWorkPaths(domain string) (string, string, error) {
	dir := filepath.Join(h.store.DataDir(), "cert-work", filepath.Base(certBundleDir(domain)))
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", "", err
	}
	return filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), nil
}

func (h *Handler) finalizeCertBundle(domain string) error {
	certPath, keyPath, err := h.certWorkPaths(domain)
	if err != nil {
		return err
	}
	certPEM, err1 := os.ReadFile(certPath)
	keyPEM, err2 := os.ReadFile(keyPath)
	if err1 != nil || err2 != nil || len(certPEM) == 0 || len(keyPEM) == 0 {
		return fmt.Errorf("issued certificate files not found")
	}
	exportCertToRootCer(domain, certPEM, keyPEM)
	dstDir := certBundleDir(domain)
	_ = os.WriteFile(filepath.Join(dstDir, "fullchain.pem"), certPEM, 0644)
	_ = os.WriteFile(filepath.Join(dstDir, "cert.pem"), certPEM, 0644)
	_ = os.WriteFile(filepath.Join(dstDir, "privkey.pem"), keyPEM, 0600)
	if sbRel, sbErr := h.exportCertToStorageBox(domain, certPEM, keyPEM); sbErr != nil {
		h.setCertJobLog("[storage-box] Warning: failed to mirror certificate folder: " + sbErr.Error())
	} else if sbRel != "" {
		h.setCertJobLog("[storage-box] Saved certificate folder to Master Storage Box: " + sbRel + "/")
	}
	return nil
}
