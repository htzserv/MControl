package api

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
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

var safeOwnerGHRepoRx = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)

const (
	ownerMirrorCfgKey  = "owner_mirror_cfg_json"
	ownerMirrorS3Key   = "owner_mirror_s3_json"
	ownerMirrorLogsKey = "owner_mirror_logs_json"
)

type ownerMirrorConfig struct {
	Enabled        bool    `json:"enabled"`
	Strategy       string  `json:"strategy"` // "split" (load-balance files across relays) | "failover"
	RelayServerIDs []int64 `json:"relay_server_ids"`
	WebhookToken   string  `json:"webhook_token"`
	Repo           string  `json:"repo"` // default "htzserv/MControl"
}

type ownerMirrorS3Creds struct {
	Endpoint  string `json:"endpoint"`
	Bucket    string `json:"bucket"`
	AccessKey string `json:"access_key"`
	SecretKey string `json:"secret_key"`
	SyncedAt  int64  `json:"synced_at,omitempty"`
}

type ownerMirrorLogEntry struct {
	At         int64    `json:"at"`
	Kind       string   `json:"kind"`
	Tag        string   `json:"tag"`
	Source     string   `json:"source"` // "webhook" | "manual"
	OK         bool     `json:"ok"`
	ElapsedSec int      `json:"elapsed_sec"`
	Uploaded   int      `json:"uploaded"`
	Skipped    int      `json:"skipped"`
	Relays     []string `json:"relays"`
	Error      string   `json:"error,omitempty"`
}

type ownerMirrorLiveJob struct {
	Running    bool     `json:"running"`
	Done       bool     `json:"done"`
	OK         bool     `json:"ok"`
	Kind       string   `json:"kind"`
	Tag        string   `json:"tag"`
	Stage      string   `json:"stage"`
	Percent    int      `json:"percent"`
	Relays     []string `json:"relays"`
	Uploaded   int      `json:"uploaded"`
	Skipped    int      `json:"skipped"`
	ElapsedSec int      `json:"elapsed_sec"`
	Error      string   `json:"error,omitempty"`
	StartedAt  int64    `json:"started_at"`
}

var (
	ownerMirrorMu      sync.Mutex
	ownerMirrorSyncMu  sync.Mutex
	ownerMirrorLive    *ownerMirrorLiveJob
)

func (h *Handler) isOwnerMirrorAllowed() bool {
	return !h.tenantMode && h.lic != nil && h.lic.IsOwnerPanelAllowed()
}

func (h *Handler) requireOwnerMirror(w http.ResponseWriter) bool {
	if !h.isOwnerMirrorAllowed() {
		fail(w, http.StatusForbidden, "owner mirror control is restricted to the software owner")
		return false
	}
	return true
}

func newOwnerMirrorToken() string {
	var b [24]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (h *Handler) loadOwnerMirrorConfig() ownerMirrorConfig {
	ownerMirrorMu.Lock()
	defer ownerMirrorMu.Unlock()
	cfg := ownerMirrorConfig{
		Strategy: "split",
		Repo:     "htzserv/MControl",
	}
	raw := strings.TrimSpace(h.store.GetSetting(ownerMirrorCfgKey))
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	if cfg.Strategy != "split" && cfg.Strategy != "failover" {
		cfg.Strategy = "split"
	}
	if strings.TrimSpace(cfg.Repo) == "" {
		cfg.Repo = "htzserv/MControl"
	}
	if cfg.RelayServerIDs == nil {
		cfg.RelayServerIDs = []int64{}
	}
	if strings.TrimSpace(cfg.WebhookToken) == "" {
		cfg.WebhookToken = newOwnerMirrorToken()
		if b, err := json.Marshal(cfg); err == nil {
			_ = h.store.SetSetting(ownerMirrorCfgKey, string(b))
		}
	}
	return cfg
}

func (h *Handler) saveOwnerMirrorConfig(cfg ownerMirrorConfig) error {
	ownerMirrorMu.Lock()
	defer ownerMirrorMu.Unlock()
	if cfg.Strategy != "split" && cfg.Strategy != "failover" {
		cfg.Strategy = "split"
	}
	if strings.TrimSpace(cfg.Repo) == "" {
		cfg.Repo = "htzserv/MControl"
	}
	if strings.TrimSpace(cfg.WebhookToken) == "" {
		cfg.WebhookToken = newOwnerMirrorToken()
	}
	seen := map[int64]bool{}
	cleanIDs := make([]int64, 0, len(cfg.RelayServerIDs))
	for _, id := range cfg.RelayServerIDs {
		if id > 0 && !seen[id] {
			seen[id] = true
			cleanIDs = append(cleanIDs, id)
		}
	}
	cfg.RelayServerIDs = cleanIDs
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return h.store.SetSetting(ownerMirrorCfgKey, string(b))
}

func (h *Handler) loadOwnerMirrorS3() ownerMirrorS3Creds {
	ownerMirrorMu.Lock()
	defer ownerMirrorMu.Unlock()
	var c ownerMirrorS3Creds
	if raw := strings.TrimSpace(h.store.GetSetting(ownerMirrorS3Key)); raw != "" {
		_ = json.Unmarshal([]byte(raw), &c)
	}
	return c
}

func (h *Handler) saveOwnerMirrorS3(c ownerMirrorS3Creds) {
	c.Endpoint = strings.TrimRight(strings.TrimSpace(c.Endpoint), "/")
	c.Bucket = strings.Trim(strings.TrimSpace(c.Bucket), "/")
	c.AccessKey = strings.TrimSpace(c.AccessKey)
	c.SecretKey = strings.TrimSpace(c.SecretKey)
	if c.Endpoint == "" || c.Bucket == "" || c.AccessKey == "" || c.SecretKey == "" {
		return
	}
	c.SyncedAt = time.Now().Unix()
	ownerMirrorMu.Lock()
	defer ownerMirrorMu.Unlock()
	if b, err := json.Marshal(c); err == nil {
		_ = h.store.SetSetting(ownerMirrorS3Key, string(b))
	}
}

func (h *Handler) appendOwnerMirrorLog(e ownerMirrorLogEntry) {
	ownerMirrorMu.Lock()
	defer ownerMirrorMu.Unlock()
	var list []ownerMirrorLogEntry
	if raw := strings.TrimSpace(h.store.GetSetting(ownerMirrorLogsKey)); raw != "" {
		_ = json.Unmarshal([]byte(raw), &list)
	}
	list = append([]ownerMirrorLogEntry{e}, list...)
	if len(list) > 15 {
		list = list[:15]
	}
	if b, err := json.Marshal(list); err == nil {
		_ = h.store.SetSetting(ownerMirrorLogsKey, string(b))
	}
}

func (h *Handler) loadOwnerMirrorLogs() []ownerMirrorLogEntry {
	ownerMirrorMu.Lock()
	defer ownerMirrorMu.Unlock()
	var list []ownerMirrorLogEntry
	if raw := strings.TrimSpace(h.store.GetSetting(ownerMirrorLogsKey)); raw != "" {
		_ = json.Unmarshal([]byte(raw), &list)
	}
	if list == nil {
		list = []ownerMirrorLogEntry{}
	}
	return list
}

func (h *Handler) buildOwnerWebhookURL(r *http.Request) string {
	scheme := "https"
	if r != nil && r.TLS == nil && !strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "http"
	}
	host := ""
	if r != nil {
		host = strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
		if host == "" {
			host = strings.TrimSpace(r.Host)
		}
	}
	_, wp, _ := h.store.GetPanelConfig("2053")
	wp = strings.Trim(strings.TrimSpace(wp), "/")
	prefix := ""
	if wp != "" {
		prefix = "/" + wp
	}
	if host == "" {
		return prefix + "/api/owner/mirror/webhook"
	}
	return fmt.Sprintf("%s://%s%s/api/owner/mirror/webhook", scheme, host, prefix)
}

func (h *Handler) handleOwnerMirrorGetConfig(w http.ResponseWriter, r *http.Request) {
	if !h.requireOwnerMirror(w) {
		return
	}
	cfg := h.loadOwnerMirrorConfig()
	s3 := h.loadOwnerMirrorS3()
	logs := h.loadOwnerMirrorLogs()
	ownerMirrorMu.Lock()
	var liveCopy *ownerMirrorLiveJob
	if ownerMirrorLive != nil {
		cp := *ownerMirrorLive
		if len(ownerMirrorLive.Relays) > 0 {
			cp.Relays = append([]string(nil), ownerMirrorLive.Relays...)
		}
		liveCopy = &cp
	}
	ownerMirrorMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"config":      cfg,
		"webhook_url": h.buildOwnerWebhookURL(r),
		"s3_ready":    s3.Endpoint != "" && s3.Bucket != "" && s3.AccessKey != "" && s3.SecretKey != "",
		"s3_endpoint": s3.Endpoint,
		"s3_bucket":   s3.Bucket,
		"s3_synced":   s3.SyncedAt,
		"logs":        logs,
		"live":        liveCopy,
	})
}

func (h *Handler) handleOwnerMirrorSaveConfig(w http.ResponseWriter, r *http.Request) {
	if !h.requireOwnerMirror(w) {
		return
	}
	var req struct {
		Enabled         bool    `json:"enabled"`
		Strategy        string  `json:"strategy"`
		RelayServerIDs  []int64 `json:"relay_server_ids"`
		RegenerateToken bool    `json:"regenerate_token"`
		Repo            string  `json:"repo"`
		S3Endpoint      string  `json:"s3_endpoint"`
		S3Bucket        string  `json:"s3_bucket"`
		S3AccessKey     string  `json:"s3_access_key"`
		S3SecretKey     string  `json:"s3_secret_key"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	cur := h.loadOwnerMirrorConfig()
	cur.Enabled = req.Enabled
	if req.Strategy == "split" || req.Strategy == "failover" {
		cur.Strategy = req.Strategy
	}
	if req.RelayServerIDs != nil {
		cur.RelayServerIDs = req.RelayServerIDs
	}
	if strings.TrimSpace(req.Repo) != "" {
		cur.Repo = strings.TrimSpace(req.Repo)
	}
	if req.RegenerateToken {
		cur.WebhookToken = newOwnerMirrorToken()
	}
	if err := h.saveOwnerMirrorConfig(cur); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.S3Endpoint != "" || req.S3Bucket != "" || req.S3AccessKey != "" || req.S3SecretKey != "" {
		s3 := h.loadOwnerMirrorS3()
		if strings.TrimSpace(req.S3Endpoint) != "" {
			s3.Endpoint = strings.TrimSpace(req.S3Endpoint)
		}
		if strings.TrimSpace(req.S3Bucket) != "" {
			s3.Bucket = strings.TrimSpace(req.S3Bucket)
		}
		if strings.TrimSpace(req.S3AccessKey) != "" {
			s3.AccessKey = strings.TrimSpace(req.S3AccessKey)
		}
		if strings.TrimSpace(req.S3SecretKey) != "" {
			s3.SecretKey = strings.TrimSpace(req.S3SecretKey)
		}
		h.saveOwnerMirrorS3(s3)
	}
	s3 := h.loadOwnerMirrorS3()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"config":      cur,
		"webhook_url": h.buildOwnerWebhookURL(r),
		"s3_ready":    s3.Endpoint != "" && s3.Bucket != "" && s3.AccessKey != "" && s3.SecretKey != "",
		"s3_endpoint": s3.Endpoint,
		"s3_bucket":   s3.Bucket,
	})
}

func (h *Handler) handleOwnerMirrorLive(w http.ResponseWriter, r *http.Request) {
	if !h.requireOwnerMirror(w) {
		return
	}
	ownerMirrorMu.Lock()
	var liveCopy *ownerMirrorLiveJob
	if ownerMirrorLive != nil {
		cp := *ownerMirrorLive
		if len(ownerMirrorLive.Relays) > 0 {
			cp.Relays = append([]string(nil), ownerMirrorLive.Relays...)
		}
		liveCopy = &cp
	}
	ownerMirrorMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"live": liveCopy,
		"logs": h.loadOwnerMirrorLogs(),
	})
}

type ownerMirrorSyncSpec struct {
	Kind        string              `json:"kind"` // "release" | "beta" | "bundle"
	Tag         string              `json:"tag"`
	Prefix      string              `json:"prefix"` // "MControl/" | "MControl/beta-latest/"
	GHBaseURL   string              `json:"gh_base_url"`
	Files       []string            `json:"files"`
	CopyAliases [][2]string         `json:"copy_aliases"`
	MetaFiles   []string            `json:"meta_files"`
	S3          *ownerMirrorS3Creds `json:"s3,omitempty"`
}

// Pure Python 3 stdlib AWS SigV4 S3 uploader — zero awscli dependency, zero credentials on disk!
const ownerRelayUploadPy = `
import base64, concurrent.futures, datetime, hashlib, hmac, json, os, shutil, subprocess, sys, tempfile, urllib.error, urllib.parse, urllib.request

payload = json.loads(base64.b64decode(sys.stdin.read().strip()).decode("utf-8"))
gh_base = payload["gh_base"].rstrip("/")
ep = payload["endpoint"].rstrip("/")
bucket = payload["bucket"].strip("/")
ak = payload["access_key"]
sk = payload["secret_key"]
prefix = payload["prefix"].lstrip("/")
if prefix and not prefix.endswith("/"):
    prefix += "/"
files = payload.get("files") or []
copy_aliases = payload.get("copy_aliases") or []
meta_files = payload.get("meta_files") or []
no_cache_all = bool(payload.get("no_cache_all"))
check_sha = bool(payload.get("check_sha", True))

parsed_ep = urllib.parse.urlparse(ep)
host_hdr = parsed_ep.netloc
region = "us-east-1"
service = "s3"

def sign_key(date_stamp):
    def _h(k, m):
        return hmac.new(k, m.encode("utf-8"), hashlib.sha256).digest()
    k_date = _h(("AWS4" + sk).encode("utf-8"), date_stamp)
    k_region = _h(k_date, region)
    k_service = _h(k_region, service)
    return _h(k_service, "aws4_request")

def s3_request(method, key, body_bytes=b"", extra_headers=None, timeout=180):
    now = datetime.datetime.now(datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(body_bytes).hexdigest()
    canon_uri = "/" + bucket + "/" + urllib.parse.quote(key.lstrip("/"), safe="/-_.~")
    hdrs = {
        "host": host_hdr,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    if extra_headers:
        for k, v in extra_headers.items():
            hdrs[k.lower()] = v
    signed_keys = sorted(hdrs.keys())
    canon_hdrs = "".join(f"{k}:{hdrs[k]}\n" for k in signed_keys)
    signed_hdrs = ";".join(signed_keys)
    canon_req = f"{method}\n{canon_uri}\n\n{canon_hdrs}\n{signed_hdrs}\n{payload_hash}"
    cred_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    str_to_sign = f"AWS4-HMAC-SHA256\n{amz_date}\n{cred_scope}\n{hashlib.sha256(canon_req.encode('utf-8')).hexdigest()}"
    sig = hmac.new(sign_key(date_stamp), str_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    auth = f"AWS4-HMAC-SHA256 Credential={ak}/{cred_scope}, SignedHeaders={signed_hdrs}, Signature={sig}"
    req_hdrs = {k: v for k, v in hdrs.items() if k != "host"}
    req_hdrs["Authorization"] = auth
    url = ep + canon_uri
    req = urllib.request.Request(url, data=body_bytes if method == "PUT" else None, headers=req_hdrs, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status

def put_s3(key, data, is_meta=False):
    cc = "no-cache, no-store, must-revalidate, max-age=0" if (no_cache_all or is_meta or key.endswith((".sha256", ".json", ".md", "VERSION", "mpulse-version.txt"))) else ""
    for use_acl in (True, False):
        hdrs = {}
        if use_acl:
            hdrs["x-amz-acl"] = "public-read"
        if cc:
            hdrs["cache-control"] = cc
        try:
            st = s3_request("PUT", key, data, hdrs, timeout=180)
            if 200 <= st < 300:
                return True
        except urllib.error.HTTPError as e:
            if use_acl and e.code in (400, 403, 501):
                continue
            raise
    return False

def fetch_text(url, timeout=8):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "MControl-Relay/1.0", "Cache-Control": "no-cache"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode("utf-8", errors="ignore").strip()
    except Exception:
        return ""

def download_gh(fname, tmpd):
    out = os.path.join(tmpd, fname)
    url = f"{gh_base}/{urllib.parse.quote(fname)}"
    r = subprocess.run(["curl", "-fsSL", "--connect-timeout", "10", "--max-time", "90", "--retry", "2", url, "-o", out], capture_output=True, text=True)
    if r.returncode != 0 or not os.path.isfile(out):
        raise RuntimeError(f"gh download failed for {fname}: {(r.stderr or '').strip()[:120]}")
    with open(out, "rb") as f:
        return f.read()

tmpd = tempfile.mkdtemp(prefix="mc-om-")
uploaded = []
skipped = []
failed = {}

def process_one(fname, is_meta=False):
    key = prefix + fname
    try:
        if check_sha and not is_meta and not fname.endswith((".sha256", ".json", ".md", ".sh", ".txt", "VERSION")):
            gh_sha = fetch_text(f"{gh_base}/{urllib.parse.quote(fname)}.sha256", timeout=6).split()
            if gh_sha and len(gh_sha[0]) == 64:
                pp_sha = fetch_text(f"{ep}/{bucket}/{urllib.parse.quote(key)}.sha256?t={int(datetime.datetime.now().timestamp())}", timeout=6).split()
                if pp_sha and pp_sha[0].lower() == gh_sha[0].lower():
                    return ("skip", fname, "")
        data = download_gh(fname, tmpd)
        last_err = ""
        for attempt in range(3):
            try:
                put_s3(key, data, is_meta=is_meta)
                return ("up", fname, "")
            except Exception as e:
                last_err = str(e)
        return ("fail", fname, last_err)
    except Exception as e:
        return ("fail", fname, str(e))

try:
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        futs = [ex.submit(process_one, fn, False) for fn in files]
        for fu in concurrent.futures.as_completed(futs):
            st, fn, err = fu.result()
            if st == "up": uploaded.append(fn)
            elif st == "skip": skipped.append(fn)
            else: failed[fn] = err

    for pair in copy_aliases:
        if len(pair) != 2: continue
        src_fn, dst_fn = pair[0], pair[1]
        if src_fn in failed: continue
        src_key = prefix + src_fn
        dst_key = prefix + dst_fn
        ok_cp = False
        for use_acl in (True, False):
            hdrs = {"x-amz-copy-source": f"/{bucket}/{urllib.parse.quote(src_key, safe='/-_.~')}"}
            if use_acl: hdrs["x-amz-acl"] = "public-read"
            if no_cache_all:
                hdrs["x-amz-metadata-directive"] = "REPLACE"
                hdrs["cache-control"] = "no-cache, no-store, must-revalidate, max-age=0"
            try:
                s3_request("PUT", dst_key, b"", hdrs, timeout=45)
                ok_cp = True
                uploaded.append(dst_fn)
                break
            except Exception:
                continue
        if not ok_cp:
            st, fn, err = process_one(dst_fn, False)
            if st == "up": uploaded.append(fn)
            elif st == "fail": failed[fn] = err

    if not failed:
        for mf in meta_files:
            st, fn, err = process_one(mf, True)
            if st == "up": uploaded.append(fn)
            elif st == "fail": failed[fn] = err
finally:
    shutil.rmtree(tmpd, ignore_errors=True)

print("MC_OM_RES:" + json.dumps({"uploaded": uploaded, "skipped": skipped, "failed": failed}))
`

type relayBatchResult struct {
	Uploaded []string          `json:"uploaded"`
	Skipped  []string          `json:"skipped"`
	Failed   map[string]string `json:"failed"`
}

func (h *Handler) runRelayBatch(srv *db.Server, ghBase, prefix string, s3 ownerMirrorS3Creds, files []string, copyAliases [][2]string, metaFiles []string, noCacheAll bool) (relayBatchResult, error) {
	payload := map[string]any{
		"gh_base":      ghBase,
		"endpoint":     s3.Endpoint,
		"bucket":       s3.Bucket,
		"access_key":   s3.AccessKey,
		"secret_key":   s3.SecretKey,
		"prefix":       prefix,
		"files":        files,
		"copy_aliases": copyAliases,
		"meta_files":   metaFiles,
		"no_cache_all": noCacheAll,
		"check_sha":    true,
	}
	pb, err := json.Marshal(payload)
	if err != nil {
		return relayBatchResult{}, err
	}
	b64 := base64.StdEncoding.EncodeToString(pb)
	// Pass base64 payload cleanly via stdin (never as command-line arg and never written to disk)
	cmd := fmt.Sprintf(`python3 -c 'import base64, sys; exec(base64.b64decode(sys.argv[1]).decode("utf-8"))' %s <<'MC_OM_IN'
%s
MC_OM_IN`, base64.StdEncoding.EncodeToString([]byte(ownerRelayUploadPy)), b64)

	res := h.runOnServer(srv, cmd, 150*time.Second)
	for _, ln := range strings.Split(res.Output, "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "MC_OM_RES:") {
			var parsed relayBatchResult
			if uerr := json.Unmarshal([]byte(strings.TrimPrefix(ln, "MC_OM_RES:")), &parsed); uerr == nil {
				return parsed, nil
			}
		}
	}
	if res.Err != nil {
		return relayBatchResult{}, fmt.Errorf("relay %s failed: %v (%s)", srv.Name, res.Err, strings.TrimSpace(res.Output))
	}
	return relayBatchResult{}, fmt.Errorf("relay %s returned invalid output: %s", srv.Name, strings.TrimSpace(res.Output))
}

func (h *Handler) pickOnlineRelays(cfg ownerMirrorConfig) []*db.Server {
	var out []*db.Server
	for _, sid := range cfg.RelayServerIDs {
		srv, err := h.store.GetServerWithSecret(sid)
		if err != nil || srv == nil {
			continue
		}
		out = append(out, srv)
	}
	// Prefer online & lower-ping servers first
	sort.SliceStable(out, func(i, j int) bool {
		onI := out[i].Status == "online"
		onJ := out[j].Status == "online"
		if onI != onJ {
			return onI
		}
		pi, _ := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(out[i].PingMs), "ms"), 64)
		pj, _ := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(out[j].PingMs), "ms"), 64)
		if pi > 0 && pj > 0 {
			return pi < pj
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func (h *Handler) executeOwnerMirrorSync(spec ownerMirrorSyncSpec, source string) (ownerMirrorLogEntry, error) {
	ownerMirrorSyncMu.Lock()
	defer ownerMirrorSyncMu.Unlock()

	t0 := time.Now()
	cfg := h.loadOwnerMirrorConfig()
	s3 := h.loadOwnerMirrorS3()
	if spec.S3 != nil && spec.S3.Endpoint != "" && spec.S3.Bucket != "" && spec.S3.AccessKey != "" && spec.S3.SecretKey != "" {
		s3 = *spec.S3
		h.saveOwnerMirrorS3(s3)
	}
	if s3.Endpoint == "" || s3.Bucket == "" || s3.AccessKey == "" || s3.SecretKey == "" {
		return ownerMirrorLogEntry{}, fmt.Errorf("ParsPack S3 credentials not synced yet (they auto-sync on the first GitHub Actions webhook, or enter them once)")
	}
	relays := h.pickOnlineRelays(cfg)
	if len(relays) == 0 {
		return ownerMirrorLogEntry{}, fmt.Errorf("no relay servers configured in Owner Mirror settings")
	}

	repo := cfg.Repo
	if strings.TrimSpace(repo) == "" {
		repo = "htzserv/MControl"
	}
	kind := strings.ToLower(strings.TrimSpace(spec.Kind))
	if kind == "" {
		kind = "beta"
	}
	tag := strings.TrimSpace(spec.Tag)
	prefix := strings.TrimSpace(spec.Prefix)
	if tag == "" {
		switch kind {
		case "bundle":
			tag = "bundle-latest"
		case "release":
			tag = "latest"
		default:
			tag = "beta-latest"
		}
	}
	if prefix == "" {
		if kind == "beta" {
			prefix = "MControl/beta-latest/"
		} else {
			prefix = "MControl/"
		}
	}
	ghBase := strings.TrimRight(strings.TrimSpace(spec.GHBaseURL), "/")
	if ghBase == "" {
		if tag == "latest" {
			ghBase = fmt.Sprintf("https://github.com/%s/releases/latest/download", repo)
		} else {
			ghBase = fmt.Sprintf("https://github.com/%s/releases/download/%s", repo, tag)
		}
	}
	files := spec.Files
	copyAliases := spec.CopyAliases
	metaFiles := spec.MetaFiles
	if len(files) == 0 {
		switch kind {
		case "bundle":
			files = []string{
				"mcontrol-bundle-linux-amd64.tar.gz", "mcontrol-bundle-linux-amd64.tar.gz.sha256",
				"mcontrol-bundle-linux-arm64.tar.gz", "mcontrol-bundle-linux-arm64.tar.gz.sha256",
				"paqet-linux-amd64", "paqet-linux-amd64.sha256", "paqet-linux-arm64", "paqet-linux-arm64.sha256",
				"paqet-static-linux-amd64", "paqet-static-linux-amd64.sha256", "paqet-static-linux-arm64", "paqet-static-linux-arm64.sha256",
				"mpulse-linux-amd64", "mpulse-linux-amd64.sha256", "mpulse-linux-arm64", "mpulse-linux-arm64.sha256",
				"bh-linux-amd64", "bh-linux-amd64.sha256", "bh-linux-arm64", "bh-linux-arm64.sha256",
				"xray-linux-amd64", "xray-linux-amd64.sha256", "xray-linux-arm64", "xray-linux-arm64.sha256",
				"rathole-linux-amd64", "rathole-linux-amd64.sha256", "rathole-linux-arm64", "rathole-linux-arm64.sha256",
				"backpack-linux-amd64", "backpack-linux-amd64.sha256", "backpack-linux-arm64", "backpack-linux-arm64.sha256",
				"eztunnel-linux-amd64", "eztunnel-linux-amd64.sha256", "eztunnel-linux-arm64", "eztunnel-linux-arm64.sha256",
				"wattun-linux-amd64", "wattun-linux-amd64.sha256", "wattun-linux-arm64", "wattun-linux-arm64.sha256",
				"curl-linux-amd64", "curl-linux-amd64.sha256", "curl-linux-arm64", "curl-linux-arm64.sha256",
				"unzip-linux-amd64", "unzip-linux-amd64.sha256", "unzip-linux-arm64", "unzip-linux-arm64.sha256",
				"mcontrol-apt-prereqs.sh", "mcontrol-apt-prereqs.sh.sha256",
			}
			metaFiles = []string{"mpulse-version.txt", "bundle-manifest.json"}
		default:
			files = []string{
				"MControl-latest.zip", "MControl-latest.zip.sha256",
				"MControl-linux-amd64.zip.sha256",
				"MControl-linux-arm64.zip", "MControl-linux-arm64.zip.sha256",
				"mcontrol-linux-amd64", "mcontrol-linux-amd64.sha256",
				"mcontrol-linux-arm64", "mcontrol-linux-arm64.sha256",
				"mcontrol-agent-linux-amd64", "mcontrol-agent-linux-amd64.sha256",
				"mcontrol-agent-linux-arm64", "mcontrol-agent-linux-arm64.sha256",
				"CHANGELOG.md", "install.sh", "mcontrol-cli.sh", "main.sh",
			}
			copyAliases = [][2]string{{"MControl-latest.zip", "MControl-linux-amd64.zip"}}
			if kind == "beta" {
				metaFiles = []string{"VERSION", "beta-meta.json"}
			} else {
				metaFiles = []string{"VERSION"}
			}
		}
	}

	relayNames := make([]string, 0, len(relays))
	for _, s := range relays {
		relayNames = append(relayNames, s.Name)
	}
	setLive := func(fn func(*ownerMirrorLiveJob)) {
		ownerMirrorMu.Lock()
		if ownerMirrorLive == nil {
			ownerMirrorLive = &ownerMirrorLiveJob{}
		}
		fn(ownerMirrorLive)
		ownerMirrorMu.Unlock()
	}
	setLive(func(j *ownerMirrorLiveJob) {
		*j = ownerMirrorLiveJob{
			Running:   true,
			Kind:      kind,
			Tag:       tag,
			Stage:     fmt.Sprintf("Syncing %d files via %s (%s)...", len(files), strings.Join(relayNames, ", "), cfg.Strategy),
			Percent:   12,
			Relays:    relayNames,
			StartedAt: t0.Unix(),
		}
	})

	noCacheAll := kind == "beta"
	totalUp, totalSkip := 0, 0
	usedRelaysMap := map[string]bool{}
	var failedFiles []string
	var lastErr string

	if cfg.Strategy == "split" && len(relays) > 1 {
		// Load-balance files round-robin across all selected Foreign Relay servers in parallel!
		buckets := make([][]string, len(relays))
		for i, f := range files {
			buckets[i%len(relays)] = append(buckets[i%len(relays)], f)
		}
		var mu sync.Mutex
		var wg sync.WaitGroup
		for idx, srv := range relays {
			bf := buckets[idx]
			if len(bf) == 0 {
				continue
			}
			wg.Add(1)
			go func(s *db.Server, flist []string) {
				defer wg.Done()
				r, err := h.runRelayBatch(s, ghBase, prefix, s3, flist, nil, nil, noCacheAll)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					lastErr = err.Error()
					failedFiles = append(failedFiles, flist...)
					return
				}
				usedRelaysMap[s.Name] = true
				totalUp += len(r.Uploaded)
				totalSkip += len(r.Skipped)
				for fn, fe := range r.Failed {
					failedFiles = append(failedFiles, fn)
					lastErr = fn + ": " + fe
				}
			}(srv, bf)
		}
		wg.Wait()

		// Automatic failover retry for any failed files on healthy relay(s)
		if len(failedFiles) > 0 {
			setLive(func(j *ownerMirrorLiveJob) {
				j.Stage = fmt.Sprintf("Retrying %d file(s) via failover relay...", len(failedFiles))
				j.Percent = 72
			})
			remaining := failedFiles
			failedFiles = nil
			for _, srv := range relays {
				if len(remaining) == 0 {
					break
				}
				r, err := h.runRelayBatch(srv, ghBase, prefix, s3, remaining, nil, nil, noCacheAll)
				if err != nil {
					lastErr = err.Error()
					continue
				}
				usedRelaysMap[srv.Name] = true
				totalUp += len(r.Uploaded)
				totalSkip += len(r.Skipped)
				var nextRem []string
				for fn, fe := range r.Failed {
					nextRem = append(nextRem, fn)
					lastErr = fn + ": " + fe
				}
				remaining = nextRem
			}
			failedFiles = remaining
		}

		// Final step: server-side copy aliases + metadata files LAST on first healthy relay
		if len(failedFiles) == 0 && (len(copyAliases) > 0 || len(metaFiles) > 0) {
			setLive(func(j *ownerMirrorLiveJob) {
				j.Stage = "Finalizing aliases & metadata on ParsPack..."
				j.Percent = 88
			})
			metaOK := false
			for _, srv := range relays {
				r, err := h.runRelayBatch(srv, ghBase, prefix, s3, nil, copyAliases, metaFiles, noCacheAll)
				if err == nil && len(r.Failed) == 0 {
					usedRelaysMap[srv.Name] = true
					totalUp += len(r.Uploaded)
					metaOK = true
					break
				}
				if err != nil {
					lastErr = err.Error()
				} else {
					for fn, fe := range r.Failed {
						lastErr = fn + ": " + fe
					}
				}
			}
			if !metaOK {
				failedFiles = append(failedFiles, metaFiles...)
			}
		}
	} else {
		// Failover mode: try primary relay first, then backups if needed
		ok := false
		for idx, srv := range relays {
			setLive(func(j *ownerMirrorLiveJob) {
				j.Stage = fmt.Sprintf("Syncing via %s (%d/%d)...", srv.Name, idx+1, len(relays))
				j.Percent = 25 + idx*20
			})
			r, err := h.runRelayBatch(srv, ghBase, prefix, s3, files, copyAliases, metaFiles, noCacheAll)
			if err == nil && len(r.Failed) == 0 {
				usedRelaysMap[srv.Name] = true
				totalUp = len(r.Uploaded)
				totalSkip = len(r.Skipped)
				ok = true
				break
			}
			if err != nil {
				lastErr = err.Error()
			} else {
				for fn, fe := range r.Failed {
					lastErr = fn + ": " + fe
				}
			}
		}
		if !ok {
			failedFiles = []string{"relay-failover-exhausted"}
		}
	}

	usedList := make([]string, 0, len(usedRelaysMap))
	for n := range usedRelaysMap {
		usedList = append(usedList, n)
	}
	sort.Strings(usedList)
	elapsed := int(time.Since(t0).Seconds())
	ok := len(failedFiles) == 0
	errMsg := ""
	if !ok {
		errMsg = lastErr
		if errMsg == "" {
			errMsg = fmt.Sprintf("failed files: %s", strings.Join(failedFiles, ", "))
		}
	}
	entry := ownerMirrorLogEntry{
		At:         time.Now().Unix(),
		Kind:       kind,
		Tag:        tag,
		Source:     source,
		OK:         ok,
		ElapsedSec: elapsed,
		Uploaded:   totalUp,
		Skipped:    totalSkip,
		Relays:     usedList,
		Error:      errMsg,
	}
	h.appendOwnerMirrorLog(entry)
	setLive(func(j *ownerMirrorLiveJob) {
		j.Running = false
		j.Done = true
		j.OK = ok
		j.Percent = 100
		j.Uploaded = totalUp
		j.Skipped = totalSkip
		j.ElapsedSec = elapsed
		j.Relays = usedList
		j.Error = errMsg
		if ok {
			j.Stage = fmt.Sprintf("Done in %ds (%d uploaded, %d unchanged)", elapsed, totalUp, totalSkip)
		} else {
			j.Stage = "Failed: " + errMsg
		}
	})
	if !ok {
		return entry, fmt.Errorf("%s", errMsg)
	}
	return entry, nil
}

// handleOwnerMirrorWebhook is called directly by GitHub Actions after publishing to GitHub Releases.
// Auth is via constant-time X-Owner-Sync-Token header (never requires panel admin cookie).
func (h *Handler) handleOwnerMirrorWebhook(w http.ResponseWriter, r *http.Request) {
	if !h.isOwnerMirrorAllowed() {
		fail(w, http.StatusForbidden, "owner mirror relay disabled")
		return
	}
	cfg := h.loadOwnerMirrorConfig()
	gotTok := strings.TrimSpace(r.Header.Get("X-Owner-Sync-Token"))
	if gotTok == "" {
		gotTok = strings.TrimSpace(r.URL.Query().Get("token"))
	}
	if cfg.WebhookToken == "" || subtle.ConstantTimeCompare([]byte(gotTok), []byte(cfg.WebhookToken)) != 1 {
		fail(w, http.StatusUnauthorized, "invalid sync token")
		return
	}
	if !cfg.Enabled || len(cfg.RelayServerIDs) == 0 {
		fail(w, http.StatusServiceUnavailable, "owner mirror relay is not enabled or has no relay servers")
		return
	}
	var spec ownerMirrorSyncSpec
	if !readJSON(w, r, &spec) {
		return
	}
	entry, err := h.executeOwnerMirrorSync(spec, "webhook")
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error(), "entry": entry})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "entry": entry})
}

// handleOwnerMirrorManualSync triggers an async 1-click ParsPack sync from the Owner Settings tab.
func (h *Handler) handleOwnerMirrorManualSync(w http.ResponseWriter, r *http.Request) {
	if !h.requireOwnerMirror(w) {
		return
	}
	var spec ownerMirrorSyncSpec
	if !readJSON(w, r, &spec) {
		return
	}
	ownerMirrorMu.Lock()
	already := ownerMirrorLive != nil && ownerMirrorLive.Running
	ownerMirrorMu.Unlock()
	if already {
		fail(w, http.StatusConflict, "a mirror sync job is already running")
		return
	}
	go func() {
		_, _ = h.executeOwnerMirrorSync(spec, "manual")
	}()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Mirror sync started via relay pool"})
}

// handleOwnerMirrorRunner installs, checks, or uninstalls GitHub Self-Hosted Runner ("parspack-sync")
// on selected Foreign servers (Model 2).
func (h *Handler) handleOwnerMirrorRunner(w http.ResponseWriter, r *http.Request) {
	if !h.requireOwnerMirror(w) {
		return
	}
	var req struct {
		Action    string  `json:"action"` // "status" | "install" | "uninstall"
		ServerIDs []int64 `json:"server_ids"`
		RegToken  string  `json:"reg_token"`
		Repo      string  `json:"repo"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	cfg := h.loadOwnerMirrorConfig()
	repo := strings.TrimSpace(req.Repo)
	if repo == "" {
		repo = cfg.Repo
	}
	if repo == "" {
		repo = "htzserv/MControl"
	}
	if !safeOwnerGHRepoRx.MatchString(repo) {
		fail(w, http.StatusBadRequest, "invalid GitHub repository format (expected owner/repo)")
		return
	}
	ids := req.ServerIDs
	if len(ids) == 0 {
		ids = cfg.RelayServerIDs
	}
	if len(ids) == 0 {
		fail(w, http.StatusBadRequest, "select at least one server")
		return
	}

	type runnerResult struct {
		ServerID int64  `json:"server_id"`
		Name     string `json:"name"`
		OK       bool   `json:"ok"`
		Active   bool   `json:"active"`
		Message  string `json:"message"`
	}

	results := make([]runnerResult, len(ids))
	var wg sync.WaitGroup

	for i, sid := range ids {
		wg.Add(1)
		go func(idx int, id int64) {
			defer wg.Done()
			srv, err := h.store.GetServerWithSecret(id)
			if err != nil {
				results[idx] = runnerResult{ServerID: id, Name: fmt.Sprintf("#%d", id), OK: false, Message: "server not found"}
				return
			}
			switch req.Action {
			case "status":
				cmd := `SVC=$(systemctl list-units --type=service --all 'actions.runner.*' --no-legend --no-pager 2>/dev/null | awk '{print $1}' | head -n 1)
if [ -n "$SVC" ] && systemctl is-active --quiet "$SVC" 2>/dev/null; then
  echo "RUNNER_ACTIVE|$SVC"
elif [ -d /opt/mc-gh-runner ]; then
  echo "RUNNER_STOPPED|${SVC:-installed}"
else
  echo "RUNNER_NONE|"
fi`
				res := h.runOnServer(srv, cmd, 12*time.Second)
				out := strings.TrimSpace(res.Output)
				if strings.Contains(out, "RUNNER_ACTIVE|") {
					results[idx] = runnerResult{ServerID: id, Name: srv.Name, OK: true, Active: true, Message: "Active (" + strings.TrimSpace(strings.SplitN(out, "RUNNER_ACTIVE|", 2)[1]) + ")"}
				} else if strings.Contains(out, "RUNNER_STOPPED|") {
					results[idx] = runnerResult{ServerID: id, Name: srv.Name, OK: true, Active: false, Message: "Installed (stopped)"}
				} else if res.Err != nil {
					results[idx] = runnerResult{ServerID: id, Name: srv.Name, OK: false, Message: res.Err.Error()}
				} else {
					results[idx] = runnerResult{ServerID: id, Name: srv.Name, OK: true, Active: false, Message: "Not installed"}
				}

			case "install":
				tok := strings.TrimSpace(req.RegToken)
				if tok == "" {
					results[idx] = runnerResult{ServerID: id, Name: srv.Name, OK: false, Message: "GitHub runner registration token is required"}
					return
				}
				safeName := strings.Map(func(c rune) rune {
					if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
						return c
					}
					return '-'
				}, srv.Name)
				if safeName == "" {
					safeName = fmt.Sprintf("relay-%d", srv.ID)
				}
				runnerName := "mc-relay-" + safeName
				cmd := fmt.Sprintf(`set -e
export RUNNER_ALLOW_RUNASROOT=1
ARCH=$(uname -m)
RARCH="x64"
if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then RARCH="arm64"; fi
command -v aws >/dev/null 2>&1 || {
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq awscli curl tar jq >/dev/null 2>&1 || true
  fi
}
mkdir -p /opt/mc-gh-runner && cd /opt/mc-gh-runner
if [ -x ./svc.sh ]; then ./svc.sh stop >/dev/null 2>&1 || true; ./svc.sh uninstall >/dev/null 2>&1 || true; fi
VER=$(curl -fsSL https://api.github.com/repos/actions/runner/releases/latest | grep -oE '"tag_name":[[:space:]]*"v[^"]+"' | head -n1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
[ -n "$VER" ] || VER="2.323.0"
if [ ! -x ./run.sh ]; then
  curl -fsSL "https://github.com/actions/runner/releases/download/v${VER}/actions-runner-linux-${RARCH}-${VER}.tar.gz" -o runner.tgz
  tar -xzf runner.tgz && rm -f runner.tgz
fi
./config.sh --unattended --replace --url %s --token %s --name %s --labels "self-hosted,linux,parspack-sync"
./svc.sh install root
./svc.sh start
echo "RUNNER_INSTALLED_OK"
`, sshclient.ShQuote("https://github.com/"+repo), sshclient.ShQuote(tok), sshclient.ShQuote(runnerName))
				res := h.runOnServer(srv, cmd, 120*time.Second)
				if res.Err == nil && strings.Contains(res.Output, "RUNNER_INSTALLED_OK") {
					results[idx] = runnerResult{ServerID: id, Name: srv.Name, OK: true, Active: true, Message: "Runner installed & online (" + runnerName + ")"}
				} else {
					msg := strings.TrimSpace(res.Output)
					if len(msg) > 180 {
						msg = msg[len(msg)-180:]
					}
					if msg == "" && res.Err != nil {
						msg = res.Err.Error()
					}
					results[idx] = runnerResult{ServerID: id, Name: srv.Name, OK: false, Message: msg}
				}

			case "uninstall":
				tok := strings.TrimSpace(req.RegToken)
				rmConf := ""
				if tok != "" {
					rmConf = fmt.Sprintf(`RUNNER_ALLOW_RUNASROOT=1 ./config.sh remove --token %s >/dev/null 2>&1 || true`, sshclient.ShQuote(tok))
				}
				cmd := fmt.Sprintf(`if [ -d /opt/mc-gh-runner ]; then
  cd /opt/mc-gh-runner
  [ -x ./svc.sh ] && { ./svc.sh stop >/dev/null 2>&1 || true; ./svc.sh uninstall >/dev/null 2>&1 || true; }
  %s
  cd / && rm -rf /opt/mc-gh-runner
fi
echo "RUNNER_REMOVED_OK"`, rmConf)
				res := h.runOnServer(srv, cmd, 45*time.Second)
				results[idx] = runnerResult{ServerID: id, Name: srv.Name, OK: res.Err == nil, Active: false, Message: "Removed"}

			default:
				results[idx] = runnerResult{ServerID: id, Name: srv.Name, OK: false, Message: "invalid action"}
			}
		}(i, sid)
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "results": results})
}
