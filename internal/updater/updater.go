package updater

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"sync/atomic"
	"time"

	"github.com/htzserv/MControl/internal/version"
)

const (
	maxDownload     = 200 << 20 // 200 MB
	maxUnpacked     = 500 << 20 // 500 MB total uncompressed
	maxZipFiles     = 5000
	buildTimeoutMin = 10
)

// ErrAlreadyUpToDate is returned when the downloaded binary is byte-for-byte identical
// to the currently running executable, preventing pointless restart loops.
var ErrAlreadyUpToDate = errors.New("installed binary is already identical to the update package")


var (
	rawGHRe   = regexp.MustCompile(`^https?://raw\.githubusercontent\.com/([^/]+)/([^/]+)/.+`)
	ghRepoRe  = regexp.MustCompile(`^https?://github\.com/([^/]+)/([^/?#]+)`)
	dataDirMu sync.RWMutex
	dataDir   = "/var/lib/mcontrol"
)

// SetDataDir configures the MControl data directory used for .update_pending, .channel, and .beta_build markers.
func SetDataDir(dir string) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return
	}
	dataDirMu.Lock()
	dataDir = dir
	dataDirMu.Unlock()
}

func getDataDir() string {
	dataDirMu.RLock()
	d := dataDir
	dataDirMu.RUnlock()
	if d == "" {
		return "/var/lib/mcontrol"
	}
	return d
}

func normalizeReleaseURL(baseURL string) string {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if m := rawGHRe.FindStringSubmatch(baseURL); len(m) == 3 {
		return fmt.Sprintf("https://github.com/%s/%s/releases/latest/download", m[1], m[2])
	}
	if m := ghRepoRe.FindStringSubmatch(baseURL); len(m) == 3 {
		lower := strings.ToLower(baseURL)
		if !strings.Contains(lower, "/releases/") {
			return fmt.Sprintf("https://github.com/%s/%s/releases/latest/download", m[1], m[2])
		}
	}
	return baseURL
}

var validBase = regexp.MustCompile(`^https?://[A-Za-z0-9._~:/@%+-]{1,300}$`)


// dialSOCKS5 connects to target addr through a local SOCKS5 proxy (e.g. 127.0.0.1:10808)
// using domain-name addressing (ATYP=0x03) so DNS is resolved remotely through the outbound.
func dialSOCKS5(ctx context.Context, proxyAddr, network, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port: %s", portStr)
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	// Greeting: VER=5, NMETHODS=1, METHOD=0 (no auth)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		conn.Close()
		return nil, err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil || resp[0] != 0x05 || resp[1] != 0x00 {
		conn.Close()
		return nil, errors.New("socks5 handshake failed")
	}
	// CONNECT request with domain name (ATYP=0x03)
	if len(host) > 255 {
		conn.Close()
		return nil, errors.New("hostname too long for socks5")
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
	// Drain bound address
	var skip int
	switch hdr[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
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

type transportPoolKey struct {
	proxy    string
	insecure bool
}

var (
	transportPoolMu sync.Mutex
	transportPool   = map[transportPoolKey]*http.Transport{}
)

func getPooledTransport(socksProxy string, insecureSkipVerify bool) *http.Transport {
	key := transportPoolKey{proxy: strings.TrimSpace(socksProxy), insecure: insecureSkipVerify}
	transportPoolMu.Lock()
	defer transportPoolMu.Unlock()
	if tr, ok := transportPool[key]; ok {
		return tr
	}
	if len(transportPool) > 32 {
		for k, old := range transportPool {
			old.CloseIdleConnections()
			delete(transportPool, k)
		}
	}
	tr := &http.Transport{
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		ForceAttemptHTTP2:   true,
	}
	if key.insecure {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	if key.proxy != "" {
		px := key.proxy
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialSOCKS5(ctx, px, network, addr)
		}
	} else {
		tr.DialContext = dialIPv4First
	}
	transportPool[key] = tr
	return tr
}

func dialIPv4First(ctx context.Context, network, addr string) (net.Conn, error) {
	d4 := &net.Dialer{Timeout: 7 * time.Second, KeepAlive: 30 * time.Second}
	if conn, err := d4.DialContext(ctx, "tcp4", addr); err == nil {
		return conn, nil
	}
	dAny := &net.Dialer{Timeout: 6 * time.Second, KeepAlive: 30 * time.Second}
	return dAny.DialContext(ctx, network, addr)
}

// makeDownloadClient creates an HTTP/1.1 IPv4-first streaming client matching curl -4 throughput
// (avoids HTTP/2 flow-control stalls over SOCKS5 / lossy Iran links and broken IPv6 routes).
func makeDownloadClient(timeout time.Duration, socksProxy string) *http.Client {
	tr := &http.Transport{
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 35 * time.Second,
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
		TLSNextProto:          make(map[string]func(string, *tls.Conn) http.RoundTripper),
	}
	if px := strings.TrimSpace(socksProxy); px != "" {
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialSOCKS5(ctx, px, network, addr)
		}
	} else {
		tr.DialContext = dialIPv4First
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}
}

func MakeHTTPClient(timeout time.Duration, socksProxy string) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: getPooledTransport(socksProxy, false),
	}
}

func MakeHTTPClientInsecure(timeout time.Duration, socksProxy string) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: getPooledTransport(socksProxy, true),
	}
}

type SourceStatus struct {
	Version   string `json:"version"`
	Available bool   `json:"available"`
	UpToDate  bool   `json:"up_to_date"`
	Error     string `json:"error,omitempty"`
}

type BetaStatus struct {
	Enabled   bool   `json:"enabled"`
	Tag       string `json:"tag"`
	Version   string `json:"version"`
	Build     int    `json:"build"`
	Commit    string `json:"commit"`
	Available bool   `json:"available"`
	Changelog string `json:"changelog,omitempty"`
	Error     string `json:"error,omitempty"`
}

type CheckResult struct {
	CurrentVersion     string       `json:"current_version"`
	InstalledBetaBuild int          `json:"installed_beta_build"`
	ViaOutbound        bool         `json:"via_outbound"`
	UpdateAvailable    bool         `json:"update_available"`
	Changelog          string       `json:"changelog,omitempty"`
	ChangelogTitle     string       `json:"changelog_title,omitempty"`
	ChangelogKind      string       `json:"changelog_kind,omitempty"`
	GitHub          SourceStatus `json:"github"`
	Mirror          SourceStatus `json:"mirror"`
	Beta            BetaStatus   `json:"beta"`
	BetaMirror      BetaStatus   `json:"beta_mirror"`
	CheckedAt       int64        `json:"checked_at"`
}

type JobStatus struct {
	Running bool     `json:"running"`
	Done    bool     `json:"done"`
	Success bool     `json:"success"`
	Percent int      `json:"percent"`
	Stage   string   `json:"stage"`
	Error   string   `json:"error,omitempty"`
	Logs    []string `json:"logs"`
}

var (
	jobMu sync.Mutex
	job   = JobStatus{Logs: []string{}}
)

func GetJobStatus() JobStatus {
	jobMu.Lock()
	defer jobMu.Unlock()
	cp := job
	cp.Logs = append([]string(nil), job.Logs...)
	return cp
}

func resetJob(stage string) bool {
	jobMu.Lock()
	defer jobMu.Unlock()
	if job.Running {
		return false
	}
	job = JobStatus{
		Running: true,
		Done:    false,
		Success: false,
		Percent: 5,
		Stage:   stage,
		Logs:    []string{fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), stage)},
	}
	return true
}

func setProgress(pct int, stage string) {
	jobMu.Lock()
	defer jobMu.Unlock()
	job.Percent = pct
	if stage != "" {
		job.Stage = stage
		job.Logs = append(job.Logs, fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), stage))
	}
}

func setProgressLive(pct int, stage string) {
	jobMu.Lock()
	defer jobMu.Unlock()
	job.Percent = pct
	if stage != "" {
		job.Stage = stage
	}
}

func appendLog(line string) {
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return
	}
	jobMu.Lock()
	defer jobMu.Unlock()
	job.Logs = append(job.Logs, line)
	if len(job.Logs) > 300 {
		job.Logs = job.Logs[len(job.Logs)-300:]
	}
}

func finishJob(success bool, stage, errMsg string) {
	jobMu.Lock()
	defer jobMu.Unlock()
	job.Running = false
	job.Done = true
	job.Success = success
	if success {
		job.Percent = 100
	}
	job.Stage = stage
	job.Error = errMsg
	if errMsg != "" {
		job.Logs = append(job.Logs, "[ERROR] "+errMsg)
	} else {
		job.Logs = append(job.Logs, "[DONE] "+stage)
	}
}

func getNoCacheCtx(ctx context.Context, client *http.Client, rawURL string) (*http.Response, error) {
	sep := "?"
	if strings.Contains(rawURL, "?") {
		sep = "&"
	}
	req, err := http.NewRequestWithContext(ctx, "GET", rawURL+sep+"t="+fmt.Sprint(time.Now().UnixNano()), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Cache-Control", "no-cache, no-store, max-age=0")
	req.Header.Set("Pragma", "no-cache")
	return client.Do(req)
}

func getNoCache(client *http.Client, rawURL string) (*http.Response, error) {
	return getNoCacheCtx(context.Background(), client, rawURL)
}

func fetchRemoteVersion(baseURL, socksProxy string) SourceStatus {
	baseURL = normalizeReleaseURL(baseURL)
	if baseURL == "" {
		return SourceStatus{Error: "URL not configured"}
	}
	if !validBase.MatchString(baseURL) {
		return SourceStatus{Error: "invalid URL"}
	}
	client := MakeHTTPClient(8*time.Second, socksProxy)
	resp, err := getNoCache(client, baseURL+"/VERSION")
	if err != nil {
		return SourceStatus{Error: "unreachable"}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return SourceStatus{Error: fmt.Sprintf("HTTP %d", resp.StatusCode)}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil {
		return SourceStatus{Error: "read error"}
	}
	ver := strings.TrimSpace(string(raw))
	ver = strings.TrimPrefix(strings.ToLower(ver), "v")
	if ver == "" || len(ver) > 32 {
		return SourceStatus{Error: "invalid VERSION file"}
	}
	cmp := version.Compare(ver, version.Current)
	return SourceStatus{
		Version:   ver,
		Available: cmp > 0,
		UpToDate:  cmp == 0,
	}
}


func releaseDownloadRoot(baseURL string) string {
	u := normalizeReleaseURL(baseURL)
	if m := ghRepoRe.FindStringSubmatch(u); len(m) == 3 {
		return fmt.Sprintf("https://github.com/%s/%s/releases", m[1], m[2])
	}
	u = strings.TrimSuffix(u, "/latest/download")
	if idx := strings.Index(u, "/download/"); idx > 0 {
		u = u[:idx]
	}
	return strings.TrimRight(u, "/")
}

func fetchBetaStatus(githubURL, mirrorURL, socksProxy string, installedBuild int) BetaStatus {
	st := BetaStatus{Enabled: true}
	var candidates []string
	if ghRoot := releaseDownloadRoot(githubURL); ghRoot != "" && validBase.MatchString(ghRoot) {
		candidates = append(candidates, ghRoot+"/download/beta-latest/beta-meta.json")
	}
	if ir := strings.TrimRight(strings.TrimSpace(mirrorURL), "/"); ir != "" && validBase.MatchString(ir) {
		candidates = append(candidates, ir+"/beta-latest/beta-meta.json")
	}
	var lastErr string
	for idx, u := range candidates {
		proxy := ""
		if idx == 0 {
			proxy = socksProxy
		}
		client := MakeHTTPClient(8*time.Second, proxy)
		resp, err := getNoCache(client, u)
		if err != nil {
			lastErr = "unreachable"
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			lastErr = fmt.Sprintf("HTTP %d", resp.StatusCode)
			continue
		}
		var meta struct {
			Version   string `json:"version"`
			Build     int    `json:"build"`
			Commit    string `json:"commit"`
			Channel   string `json:"channel"`
			Tag       string `json:"tag"`
			Changelog string `json:"changelog"`
		}
		decErr := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&meta)
		resp.Body.Close()
		if decErr != nil || meta.Build <= 0 {
			lastErr = "invalid beta-meta.json"
			continue
		}
		st.Version = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(meta.Version)), "v")
		st.Build = meta.Build
		st.Commit = meta.Commit
		st.Tag = meta.Tag
		st.Changelog = strings.TrimSpace(meta.Changelog)
		if st.Tag == "" {
			st.Tag = fmt.Sprintf("%s-beta.%d", st.Version, st.Build)
		}
		cmp := version.Compare(st.Version, version.Current)
		if cmp > 0 {
			st.Available = true
		} else if cmp == 0 {
			// If beta-latest was just mirrored from the exact same official release, don't nag Stable users.
			// Otherwise (a true post-release Rolling Beta build), offer it whenever build > installedBuild!
			if strings.EqualFold(strings.TrimSpace(meta.Channel), "release") && installedBuild == 0 {
				st.Available = false
			} else {
				st.Available = st.Build > installedBuild
			}
		}
		return st
	}
	if lastErr == "" {
		lastErr = "no beta source configured"
	}
	st.Error = lastErr
	return st
}


var clHeaderRe = regexp.MustCompile(`(?m)^##\s+v?([0-9]+(?:\.[0-9]+)+)`)

func extractChangelogRange(md, fromVer, toVer string) string {
	locs := clHeaderRe.FindAllStringSubmatchIndex(md, -1)
	if len(locs) == 0 {
		return ""
	}
	var out []string
	for i, loc := range locs {
		secVer := md[loc[2]:loc[3]]
		start := loc[0]
		end := len(md)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		if version.Compare(secVer, fromVer) > 0 && version.Compare(secVer, toVer) <= 0 {
			out = append(out, strings.TrimSpace(md[start:end]))
		}
	}
	if len(out) == 0 && len(locs) > 0 {
		end := len(md)
		if len(locs) > 1 {
			end = locs[1][0]
		}
		return strings.TrimSpace(md[locs[0][0]:end])
	}
	return strings.Join(out, "\n\n")
}

func fetchReleaseChangelog(githubURL, mirrorURL, socksProxy, fromVer, toVer string) string {
	var urls []string
	if gh := normalizeReleaseURL(githubURL); gh != "" && validBase.MatchString(gh) {
		urls = append(urls, gh+"/CHANGELOG.md")
	}
	urls = append(urls, "https://raw.githubusercontent.com/htzserv/MControl/main/CHANGELOG.md")
	if ir := strings.TrimRight(strings.TrimSpace(mirrorURL), "/"); ir != "" && validBase.MatchString(ir) {
		urls = append(urls, ir+"/CHANGELOG.md")
	}
	mir := strings.TrimRight(strings.TrimSpace(mirrorURL), "/")
	for idx, u := range urls {
		px := socksProxy
		if mir != "" && idx == len(urls)-1 && strings.HasPrefix(u, mir) {
			px = ""
		}
		client := MakeHTTPClient(6*time.Second, px)
		resp, err := getNoCache(client, u)
		if err != nil {
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
		resp.Body.Close()
		if err == nil && len(raw) > 0 {
			if txt := extractChangelogRange(string(raw), fromVer, toVer); txt != "" {
				return txt
			}
		}
	}
	return ""
}

func CheckAll(githubURL, mirrorURL, socksProxy string, betaEnabled bool, installedBetaBuild int) CheckResult {
	res := CheckResult{
		CurrentVersion:     version.Current,
		InstalledBetaBuild: installedBetaBuild,
		ViaOutbound:        socksProxy != "",
		CheckedAt:          time.Now().Unix(),
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		res.GitHub = fetchRemoteVersion(githubURL, socksProxy)
	}()
	go func() {
		defer wg.Done()
		res.Mirror = fetchRemoteVersion(mirrorURL, "")
	}()
	if betaEnabled {
		wg.Add(2)
		go func() {
			defer wg.Done()
			res.Beta = fetchBetaStatus(githubURL, "", socksProxy, installedBetaBuild)
		}()
		go func() {
			defer wg.Done()
			res.BetaMirror = fetchBetaStatus("", mirrorURL, "", installedBetaBuild)
		}()
	}
	wg.Wait()
	res.UpdateAvailable = res.GitHub.Available || res.Mirror.Available || (betaEnabled && (res.Beta.Available || res.BetaMirror.Available))
	if res.GitHub.Available || res.Mirror.Available {
		targetVer := ""
		if res.GitHub.Available {
			targetVer = res.GitHub.Version
		}
		if res.Mirror.Available && (targetVer == "" || version.Compare(res.Mirror.Version, targetVer) > 0) {
			targetVer = res.Mirror.Version
		}
		if targetVer == "" {
			targetVer = res.GitHub.Version
			if targetVer == "" {
				targetVer = res.Mirror.Version
			}
		}
		res.ChangelogKind = "release"
		res.ChangelogTitle = fmt.Sprintf("Release Changelog (v%s → v%s)", version.Current, targetVer)
		res.Changelog = fetchReleaseChangelog(githubURL, mirrorURL, socksProxy, version.Current, targetVer)
	} else if betaEnabled && (res.Beta.Available || res.BetaMirror.Available) {
		bSrc := res.Beta
		if !bSrc.Available {
			bSrc = res.BetaMirror
		}
		res.ChangelogKind = "beta"
		res.ChangelogTitle = fmt.Sprintf("Beta #%d Changelog (%s)", bSrc.Build, bSrc.Commit)
		res.Changelog = bSrc.Changelog
		if res.Changelog == "" {
			res.Changelog = fmt.Sprintf("Rolling Beta build #%d (%s)", bSrc.Build, bSrc.Tag)
		}
	}
	return res
}

// ---------------------------------------------------------------------------
// Integrity helpers
// ---------------------------------------------------------------------------

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func fetchSHA256Ctx(ctx context.Context, client *http.Client, url string) (string, error) {
	resp, err := getNoCacheCtx(ctx, client, url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return "", errors.New("empty checksum file")
	}
	sum := strings.ToLower(fields[0])
	if len(sum) != 64 {
		return "", errors.New("invalid checksum format")
	}
	if _, err := hex.DecodeString(sum); err != nil {
		return "", errors.New("invalid checksum format")
	}
	return sum, nil
}

func fetchSHA256(client *http.Client, url string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return fetchSHA256Ctx(ctx, client, url)
}

func verifyChecksumWithActual(expected, fetchErrStr, actual, fileURL string, allowUnverified bool) error {
	if fetchErrStr != "" {
		if allowUnverified {
			appendLog("[WARN] no checksum available (" + fetchErrStr + "); continuing because unverified updates are allowed")
			return nil
		}
		return fmt.Errorf("checksum file %s.sha256 is unavailable (%s). Publish it next to the package, or enable \"Allow unverified updates\" in Settings", fileURL, fetchErrStr)
	}
	if actual != expected {
		return errors.New("SHA-256 mismatch: the downloaded file is corrupted or CDN cache is out of sync")
	}
	appendLog("[OK] SHA-256 verified: " + actual)
	return nil
}

// verifyChecksum compares the file with <fileURL>.sha256. A present-but-wrong checksum always fails;
// a missing checksum only passes when allowUnverified is set.
func verifyChecksum(client *http.Client, fileURL, path string, allowUnverified bool) error {
	expected, err := fetchSHA256(client, fileURL+".sha256")
	errStr := ""
	if err != nil {
		errStr = err.Error()
	}
	actual := ""
	if err == nil {
		actual, err = fileSHA256(path)
		if err != nil {
			return err
		}
	}
	return verifyChecksumWithActual(expected, errStr, actual, fileURL, allowUnverified)
}

func fmtBytesShort(b int64) string {
	switch {
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

// downloadToTracked streams url into a temp file with cache-busting, IPv4-first HTTP/1.1 client,
// 256 KB write buffering, on-the-fly SHA-256 calculation, live progress telemetry, and a low-speed
// stall watchdog (<8 KB/s over 10s, matching CLI curl --speed-limit 8192 --speed-time 8).
func downloadToTracked(client *http.Client, url, pattern, label string, pctStart, pctEnd int) (string, string, int, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	req, rerr := http.NewRequestWithContext(ctx, "GET", url, nil)
	if rerr != nil {
		return "", "", 0, rerr
	}
	req.Header.Set("Cache-Control", "no-cache, no-store, max-age=0")
	req.Header.Set("Pragma", "no-cache")
	resp, err := client.Do(req)
	if err != nil {
		return "", "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", resp.StatusCode, nil
	}

	tmp, err := os.CreateTemp("", pattern)
	if err != nil {
		return "", "", resp.StatusCode, err
	}
	tmpName := tmp.Name()

	var totalRead atomic.Int64
	var stalled atomic.Bool
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		// Ring buffer of last 15 samples (30s window) so slow Iran/SOCKS5 links never falsely abort
		var hist [15]int64
		idx := 0
		ticks := 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				cur := totalRead.Load()
				ticks++
				if ticks >= 15 {
					delta := cur - hist[idx]
					// < 2 KB/s average over 30 seconds -> genuinely stalled
					if delta < 2048*30 {
						stalled.Store(true)
						cancel()
						return
					}
				}
				hist[idx] = cur
				idx = (idx + 1) % len(hist)
			}
		}
	}()

	bw := bufio.NewWriterSize(tmp, 256*1024)
	hasher := sha256.New()
	buf := make([]byte, 128*1024)
	contentLen := resp.ContentLength
	started := time.Now()
	lastUI := started
	var n int64
	var copyErr error

	for {
		nr, rerr := resp.Body.Read(buf)
		if nr > 0 {
			n += int64(nr)
			if n > maxDownload {
				copyErr = fmt.Errorf("download exceeds the %d MB limit", maxDownload>>20)
				break
			}
			totalRead.Store(n)
			_, _ = hasher.Write(buf[:nr])
			if _, werr := bw.Write(buf[:nr]); werr != nil {
				copyErr = werr
				break
			}
			now := time.Now()
			if now.Sub(lastUI) >= 350*time.Millisecond {
				lastUI = now
				elapsed := now.Sub(started).Seconds()
				speedStr := ""
				if elapsed > 0.2 {
					bps := int64(float64(n) / elapsed)
					speedStr = " (" + fmtBytesShort(bps) + "/s)"
				}
				pct := pctStart
				if contentLen > 0 {
					ratio := float64(n) / float64(contentLen)
					if ratio > 1 {
						ratio = 1
					}
					pct = pctStart + int(ratio*float64(pctEnd-pctStart))
					setProgressLive(pct, fmt.Sprintf("%s %s / %s%s", label, fmtBytesShort(n), fmtBytesShort(contentLen), speedStr))
				} else {
					pct = pctStart + int(n/(256<<10))
					if pct > pctEnd-2 {
						pct = pctEnd - 2
					}
					setProgressLive(pct, fmt.Sprintf("%s %s%s", label, fmtBytesShort(n), speedStr))
				}
			}
		}
		if rerr != nil {
			if rerr != io.EOF {
				copyErr = rerr
			}
			break
		}
	}

	cancel()
	<-watchDone

	if copyErr == nil {
		copyErr = bw.Flush()
	}
	closeErr := tmp.Close()
	if copyErr == nil && closeErr != nil {
		copyErr = closeErr
	}
	if copyErr != nil {
		_ = os.Remove(tmpName)
		if stalled.Load() {
			return "", "", resp.StatusCode, errors.New("download stalled (<2 KB/s for 30s)")
		}
		return "", "", resp.StatusCode, copyErr
	}
	if n == 0 {
		_ = os.Remove(tmpName)
		return "", "", resp.StatusCode, errors.New("downloaded file is empty")
	}
	elapsed := time.Since(started).Seconds()
	if elapsed < 0.05 {
		elapsed = 0.05
	}
	appendLog(fmt.Sprintf("[OK] Downloaded %s in %.1fs (%s/s)", fmtBytesShort(n), elapsed, fmtBytesShort(int64(float64(n)/elapsed))))
	return tmpName, hex.EncodeToString(hasher.Sum(nil)), resp.StatusCode, nil
}

func isELFBytes(hdr []byte) bool {
	if len(hdr) < 20 || !bytes.Equal(hdr[:4], []byte{0x7f, 'E', 'L', 'F'}) {
		return false
	}
	var eMachine uint16
	if hdr[5] == 2 { // ELFDATA2MSB
		eMachine = binary.BigEndian.Uint16(hdr[18:20])
	} else {
		eMachine = binary.LittleEndian.Uint16(hdr[18:20])
	}
	switch runtime.GOARCH {
	case "amd64":
		return eMachine == 62 // EM_X86_64
	case "arm64":
		return eMachine == 183 // EM_AARCH64
	case "386":
		return eMachine == 3 // EM_386
	case "arm":
		return eMachine == 40 // EM_ARM
	default:
		return true
	}
}

func isELF(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	hdr := make([]byte, 20)
	if _, err := io.ReadFull(f, hdr); err != nil {
		return false
	}
	return isELFBytes(hdr)
}

// ---------------------------------------------------------------------------
// Archive handling
// ---------------------------------------------------------------------------

func extractZip(zipPath, destDir string) error {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer r.Close()

	if len(r.File) > maxZipFiles {
		return errors.New("zip contains too many files")
	}

	cleanDest := filepath.Clean(destDir) + string(os.PathSeparator)
	var total int64
	for _, f := range r.File {
		target := filepath.Join(destDir, f.Name)
		if !strings.HasPrefix(filepath.Clean(target)+string(os.PathSeparator), cleanDest) && filepath.Clean(target) != filepath.Clean(destDir) {
			return fmt.Errorf("illegal path in zip: %s", f.Name)
		}
		if f.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlinks are not allowed in update packages: %s", f.Name)
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		mode := f.Mode().Perm()
		if mode == 0 {
			mode = 0644
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			rc.Close()
			return err
		}
		n, copyErr := io.Copy(out, io.LimitReader(rc, maxUnpacked-total+1))
		out.Close()
		rc.Close()
		if copyErr != nil {
			return copyErr
		}
		total += n
		if total > maxUnpacked {
			return errors.New("zip expands beyond the allowed size")
		}
	}
	return nil
}

// extractTarArchive safely extracts a .tar.gz (.tgz) or uncompressed .tar archive into destDir.
func extractTarArchive(tarPath, destDir string, isGzip bool) error {
	f, err := os.Open(tarPath)
	if err != nil {
		return err
	}
	defer f.Close()

	var r io.Reader = f
	if isGzip {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return fmt.Errorf("invalid gzip stream: %w", err)
		}
		defer gz.Close()
		r = gz
	}

	tr := tar.NewReader(r)
	cleanDest := filepath.Clean(destDir) + string(os.PathSeparator)
	var total int64
	files := 0

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("corrupt tar archive: %w", err)
		}
		switch hdr.Typeflag {
		case tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNULongName, tar.TypeGNULongLink:
			continue
		case tar.TypeSymlink, tar.TypeLink:
			// Skip symlinks safely rather than failing on GitHub/tar archives that include non-essential links.
			continue
		}
		files++
		if files > maxZipFiles {
			return errors.New("tar.gz contains too many files")
		}
		name := strings.TrimLeft(filepath.ToSlash(hdr.Name), "/")
		if name == "" || name == "." {
			continue
		}
		target := filepath.Join(destDir, filepath.FromSlash(name))
		if !strings.HasPrefix(filepath.Clean(target)+string(os.PathSeparator), cleanDest) && filepath.Clean(target) != filepath.Clean(destDir) {
			return fmt.Errorf("illegal path in tar.gz: %s", hdr.Name)
		}
		if hdr.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(target, 0755); err != nil {
				return err
			}
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return err
		}
		mode := os.FileMode(hdr.Mode).Perm()
		if mode == 0 {
			mode = 0644
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			return err
		}
		n, copyErr := io.Copy(out, io.LimitReader(tr, maxUnpacked-total+1))
		out.Close()
		if copyErr != nil {
			return copyErr
		}
		total += n
		if total > maxUnpacked {
			return errors.New("tar.gz expands beyond the allowed size (500MB)")
		}
	}
	return nil
}

// detectPackageFormat inspects magic bytes to identify targz, zip, elf, or tar packages reliably.
func detectPackageFormat(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	var hdr [265]byte
	n, _ := io.ReadFull(f, hdr[:])
	if n >= 4 && hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F' {
		return "elf"
	}
	if n >= 2 && hdr[0] == 0x1f && hdr[1] == 0x8b {
		return "targz"
	}
	if n >= 4 && hdr[0] == 'P' && hdr[1] == 'K' && (hdr[2] == 0x03 || hdr[2] == 0x05) {
		return "zip"
	}
	if n >= 262 && string(hdr[257:262]) == "ustar" {
		return "tar"
	}
	return ""
}

// cacheCompanionOfflineAssets copies optional companion assets inside a full offline tar.gz
// (such as mcontrol-agent binaries or nested engine bundles) into Master's cache directory.
func cacheCompanionOfflineAssets(rootDir string) {
	cacheBase := filepath.Join(getDataDir(), "cache")
	_ = filepath.Walk(rootDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		base := filepath.Base(path)
		var dst string
		switch base {
		case "mcontrol-agent-linux-amd64", "mcontrol-agent-linux-arm64":
			dst = filepath.Join(cacheBase, "agents", base)
		case "mcontrol-bundle-linux-amd64.tar.gz", "mcontrol-bundle-linux-arm64.tar.gz":
			dst = filepath.Join(cacheBase, "bundle", base)
		default:
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0750); err != nil {
			return nil
		}
		if in, oerr := os.Open(path); oerr == nil {
			if out, cerr := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755); cerr == nil {
				if _, cerr2 := io.Copy(out, in); cerr2 == nil {
					appendLog("Cached offline companion asset: " + base)
				}
				_ = out.Close()
			}
			_ = in.Close()
		}
		return nil
	})
}

func findRoot(dir string) (binPath string, srcDir string) {
	_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		base := filepath.Base(path)
		if base == "mcontrol" || base == "mcontrol-linux-"+runtime.GOARCH {
			if isELF(path) {
				binPath = path
			}
		}
		if base == "go.mod" && srcDir == "" {
			srcDir = filepath.Dir(path)
		}
		return nil
	})
	return binPath, srcDir
}

func resolveCurrentExePath() string {
	exePath, err := os.Executable()
	if err != nil {
		exePath = "/opt/mcontrol/mcontrol"
	}
	if realPath, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = realPath
	}
	return exePath
}

func swapPreparedBinary(exePath, tmpDst string) error {
	if curSum, e1 := fileSHA256(exePath); e1 == nil && curSum != "" {
		if newSum, e2 := fileSHA256(tmpDst); e2 == nil && curSum == newSum {
			_ = os.Remove(tmpDst)
			return ErrAlreadyUpToDate
		}
	}
	oldPath := exePath + ".old"
	_ = os.Remove(oldPath)
	// Preserve previous binary via hardlink (or copy fallback) before a single atomic rename onto exePath.
	if err := os.Link(exePath, oldPath); err != nil {
		if srcOld, oerr := os.Open(exePath); oerr == nil {
			if dstOld, cerr := os.OpenFile(oldPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755); cerr == nil {
				_, _ = io.Copy(dstOld, srcOld)
				_ = dstOld.Close()
			}
			_ = srcOld.Close()
		}
	}
	if err := os.Rename(tmpDst, exePath); err != nil {
		_ = os.Remove(tmpDst)
		return err
	}
	dDir := getDataDir()
	_ = os.MkdirAll(dDir, 0700)
	_ = os.WriteFile(filepath.Join(dDir, ".update_pending"), []byte(exePath+"\n"+oldPath), 0600)
	return nil
}

// replaceCurrentBinary swaps the running executable and keeps the previous one as <exe>.old
// so an operator can roll back manually.
func replaceCurrentBinary(newBinPath string) error {
	exePath := resolveCurrentExePath()
	tmpDst := exePath + ".new"
	in, err := os.Open(newBinPath)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(tmpDst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(out, 256*1024)
	if _, err := io.Copy(bw, in); err != nil {
		out.Close()
		_ = os.Remove(tmpDst)
		return err
	}
	if err := bw.Flush(); err != nil {
		out.Close()
		_ = os.Remove(tmpDst)
		return err
	}
	_ = out.Sync()
	if err := out.Close(); err != nil {
		_ = os.Remove(tmpDst)
		return err
	}
	return swapPreparedBinary(exePath, tmpDst)
}

func syncChannelMarkers(isBeta, isMirror bool, betaBuild int, betaMetaRaw []byte) {
	dDir := getDataDir()
	_ = os.MkdirAll(dDir, 0700)
	ch := "stable"
	if isBeta {
		ch = "beta"
	}
	src := "direct"
	if isMirror {
		src = "mirror"
	}
	_ = os.WriteFile(filepath.Join(dDir, ".channel"), []byte(ch+"\n"), 0600)
	_ = os.WriteFile(filepath.Join(dDir, ".source"), []byte(src+"\n"), 0600)
	if isBeta {
		if betaBuild > 0 {
			_ = os.WriteFile(filepath.Join(dDir, ".beta_build"), []byte(strconv.Itoa(betaBuild)+"\n"), 0600)
		}
		if len(betaMetaRaw) > 0 {
			_ = os.WriteFile(filepath.Join(dDir, "beta-meta.json"), betaMetaRaw, 0600)
		}
	} else {
		_ = os.Remove(filepath.Join(dDir, ".beta_build"))
		_ = os.Remove(filepath.Join(dDir, "beta-meta.json"))
	}
}

// installBinaryFromZipFast streams a pre-built Linux ELF binary straight from the ZIP archive
// to <exePath>.new without extracting to a temp directory or double-copying on disk.
func installBinaryFromZipFast(zipPath string) (bool, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return false, fmt.Errorf("invalid zip archive: %w", err)
	}
	defer zr.Close()
	if len(zr.File) > maxZipFiles {
		return false, errors.New("zip contains too many files")
	}
	wantArchBin := "mcontrol-linux-" + runtime.GOARCH
	var binEntry, cliEntry *zip.File
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || f.Mode()&os.ModeSymlink != 0 {
			continue
		}
		base := filepath.Base(f.Name)
		if base == wantArchBin {
			binEntry = f
		} else if base == "mcontrol" && binEntry == nil {
			binEntry = f
		} else if base == "mcontrol-cli.sh" {
			cliEntry = f
		} else if base == "main.sh" && cliEntry == nil {
			cliEntry = f
		}
	}
	if binEntry == nil {
		return false, nil
	}
	rc, err := binEntry.Open()
	if err != nil {
		return false, err
	}
	hdr := make([]byte, 20)
	if _, err := io.ReadFull(rc, hdr); err != nil {
		rc.Close()
		return false, nil
	}
	if !isELFBytes(hdr) {
		rc.Close()
		return false, nil
	}

	setProgress(86, "Installing pre-built binary (zero-copy stream)...")
	exePath := resolveCurrentExePath()
	tmpDst := exePath + ".new"
	out, err := os.OpenFile(tmpDst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		rc.Close()
		return true, fmt.Errorf("failed to create %s: %w", tmpDst, err)
	}
	bw := bufio.NewWriterSize(out, 256*1024)
	if _, err := bw.Write(hdr); err != nil {
		out.Close()
		rc.Close()
		_ = os.Remove(tmpDst)
		return true, err
	}
	n, copyErr := io.Copy(bw, io.LimitReader(rc, maxUnpacked-int64(len(hdr))+1))
	rc.Close()
	if copyErr == nil && n+int64(len(hdr)) > maxUnpacked {
		copyErr = errors.New("binary inside zip exceeds allowed size")
	}
	if copyErr == nil {
		copyErr = bw.Flush()
	}
	if copyErr == nil {
		_ = out.Sync()
	}
	if cerr := out.Close(); copyErr == nil && cerr != nil {
		copyErr = cerr
	}
	if copyErr != nil {
		_ = os.Remove(tmpDst)
		return true, copyErr
	}

	if cliEntry != nil {
		if crc, cerr := cliEntry.Open(); cerr == nil {
			if cliBytes, rerr := io.ReadAll(io.LimitReader(crc, 2<<20)); rerr == nil && len(cliBytes) > 0 {
				_ = os.WriteFile("/usr/local/bin/mcontrol", cliBytes, 0755)
			}
			crc.Close()
		}
	}

	if err := swapPreparedBinary(exePath, tmpDst); err != nil {
		return true, fmt.Errorf("failed to install binary: %w", err)
	}
	setProgress(96, "Binary replaced (previous kept as mcontrol.old). Restarting panel...")
	return true, nil
}

func runStreamedCmd(dir, shellCmd string) error {
	ctx, cancel := context.WithTimeout(context.Background(), buildTimeoutMin*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(ctx, "bash", "-c", shellCmd)
	cmd.Dir = dir
	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		pw.Close()
		return err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			appendLog(sc.Text())
		}
	}()
	err := cmd.Wait()
	pw.Close()
	<-done
	return err
}

func applyZipInternal(zipPath string, enforceNewer bool) error {
	// Fast zero-copy path for official & beta pre-built binary ZIPs (avoids extracting to temp dir + double disk copy).
	if handled, err := installBinaryFromZipFast(zipPath); handled || err != nil {
		return err
	}

	tmpDir, err := os.MkdirTemp("", "mcontrol-upd-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	setProgress(20, "Extracting ZIP archive...")
	if err := extractZip(zipPath, tmpDir); err != nil {
		return fmt.Errorf("invalid zip archive: %w", err)
	}

	binPath, srcDir := findRoot(tmpDir)
	if binPath != "" {
		setProgress(75, "Pre-built binary detected. Installing...")
		if cliBytes, err := os.ReadFile(filepath.Join(filepath.Dir(binPath), "mcontrol-cli.sh")); err == nil {
			_ = os.WriteFile("/usr/local/bin/mcontrol", cliBytes, 0755)
		}
		if err := replaceCurrentBinary(binPath); err != nil {
			return fmt.Errorf("failed to install binary: %w", err)
		}
		setProgress(95, "Binary replaced (previous one kept as mcontrol.old). Restarting MControl service...")
		return nil
	}

	if srcDir == "" {
		return errors.New("zip does not contain a valid mcontrol binary or Go source (go.mod)")
	}

	if enforceNewer {
		if raw, err := os.ReadFile(filepath.Join(srcDir, "VERSION")); err == nil {
			pkgVer := strings.TrimSpace(string(raw))
			if pkgVer != "" && version.Compare(pkgVer, version.Current) <= 0 {
				return fmt.Errorf("package version %s is not newer than the installed version %s", pkgVer, version.Current)
			}
		}
	}

	envPrefix := `export HOME=/root GOPATH=/root/go GOMODCACHE=/root/go/pkg/mod GOCACHE=/tmp/mcontrol-gocache PATH=$PATH:/usr/local/go/bin; mkdir -p "$GOCACHE" "$GOMODCACHE"; `

	setProgress(40, "Resolving Go modules (go mod tidy)...")
	if err := runStreamedCmd(srcDir, envPrefix+`go mod tidy`); err != nil {
		return fmt.Errorf("go mod tidy failed: %w", err)
	}

	setProgress(68, "Compiling MControl single binary (go build)...")
	if err := runStreamedCmd(srcDir, envPrefix+`CGO_ENABLED=0 GOOS=linux go build -v -trimpath -ldflags="-s -w" -o mcontrol .`); err != nil {
		return fmt.Errorf("go build failed: %w", err)
	}

	setProgress(90, "Installing compiled binary & CLI...")
	if cliBytes, err := os.ReadFile(filepath.Join(srcDir, "mcontrol-cli.sh")); err == nil {
		_ = os.WriteFile("/usr/local/bin/mcontrol", cliBytes, 0755)
	}
	if err := replaceCurrentBinary(filepath.Join(srcDir, "mcontrol")); err != nil {
		return fmt.Errorf("failed to install built binary: %w", err)
	}
	setProgress(96, "Update installed! Restarting MControl service...")
	return nil
}

func applyTarInternal(tarPath string, isGzip bool, enforceNewer bool) error {
	tmpDir, err := os.MkdirTemp("", "mcontrol-tar-upd-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	if isGzip {
		setProgress(22, "Extracting .tar.gz offline package...")
	} else {
		setProgress(22, "Extracting .tar offline package...")
	}
	if err := extractTarArchive(tarPath, tmpDir, isGzip); err != nil {
		return fmt.Errorf("invalid tar.gz archive: %w", err)
	}

	setProgress(52, "Inspecting extracted offline package...")
	binPath, srcDir := findRoot(tmpDir)
	if binPath != "" {
		setProgress(70, "Pre-built MControl binary detected ("+runtime.GOARCH+"). Installing...")
		// Install CLI script if bundled anywhere near the binary or archive root
		for _, candCLI := range []string{
			filepath.Join(filepath.Dir(binPath), "mcontrol-cli.sh"),
			filepath.Join(tmpDir, "mcontrol-cli.sh"),
		} {
			if cliBytes, cerr := os.ReadFile(candCLI); cerr == nil && len(cliBytes) > 64 {
				_ = os.WriteFile("/usr/local/bin/mcontrol", cliBytes, 0755)
				appendLog("Updated /usr/local/bin/mcontrol CLI from offline archive.")
				break
			}
		}
		cacheCompanionOfflineAssets(tmpDir)
		if err := replaceCurrentBinary(binPath); err != nil {
			return fmt.Errorf("failed to install binary from tar.gz: %w", err)
		}
		setProgress(95, "Offline package installed (previous binary kept as mcontrol.old). Restarting MControl...")
		return nil
	}

	if srcDir == "" {
		// Check if user uploaded a wrong-arch binary or an engines-only bundle
		wrongArch := ""
		hasEngineBin := false
		_ = filepath.Walk(tmpDir, func(path string, info os.FileInfo, werr error) error {
			if werr != nil || info.IsDir() {
				return nil
			}
			b := filepath.Base(path)
			if strings.HasPrefix(b, "mcontrol-linux-") && b != "mcontrol-linux-"+runtime.GOARCH {
				wrongArch = b
			}
			if b == "mpulse" || b == "bh" || b == "xray" {
				hasEngineBin = true
			}
			return nil
		})
		if wrongArch != "" {
			return fmt.Errorf("architecture mismatch: archive contains %s, but this server is linux/%s", wrongArch, runtime.GOARCH)
		}
		if hasEngineBin {
			return errors.New("this tar.gz is an engines bundle (no mcontrol panel binary or go.mod found); upload a full MControl release .tar.gz")
		}
		return errors.New("tar.gz does not contain a valid mcontrol binary for linux/" + runtime.GOARCH + " or Go source (go.mod)")
	}

	if enforceNewer {
		if raw, err := os.ReadFile(filepath.Join(srcDir, "VERSION")); err == nil {
			pkgVer := strings.TrimSpace(string(raw))
			if pkgVer != "" && version.Compare(pkgVer, version.Current) <= 0 {
				return fmt.Errorf("package version %s is not newer than installed version %s", pkgVer, version.Current)
			}
		}
	}

	setProgress(62, "Go source tar.gz detected — compiling MControl offline...")
	envPrefix := `export HOME=/root GOPATH=/root/go GOMODCACHE=/root/go/pkg/mod GOCACHE=/tmp/mcontrol-gocache PATH=$PATH:/usr/local/go/bin; mkdir -p "$GOCACHE" "$GOMODCACHE"; `
	verFlag := ""
	if rawV, verr := os.ReadFile(filepath.Join(srcDir, "VERSION")); verr == nil {
		if vStr := strings.TrimSpace(string(rawV)); vStr != "" {
			verFlag = fmt.Sprintf(` -X github.com/htzserv/MControl/internal/version.Current=%s`, vStr)
		}
	}
	buildCmd := fmt.Sprintf(`CGO_ENABLED=0 GOOS=linux go build -v -trimpath -ldflags="-s -w%s" -o mcontrol .`, verFlag)
	if err := runStreamedCmd(srcDir, envPrefix+buildCmd); err != nil {
		appendLog("Direct offline build failed; attempting go mod tidy + build...")
		if err2 := runStreamedCmd(srcDir, envPrefix+`go mod tidy && `+buildCmd); err2 != nil {
			return fmt.Errorf("source build from tar.gz failed: %w", err2)
		}
	}

	setProgress(90, "Installing compiled binary & CLI...")
	if cliBytes, err := os.ReadFile(filepath.Join(srcDir, "mcontrol-cli.sh")); err == nil {
		_ = os.WriteFile("/usr/local/bin/mcontrol", cliBytes, 0755)
	}
	if err := replaceCurrentBinary(filepath.Join(srcDir, "mcontrol")); err != nil {
		return fmt.Errorf("failed to install built binary: %w", err)
	}
	setProgress(96, "Offline source update installed! Restarting MControl service...")
	return nil
}

// StartOfflinePackageUpdate installs an offline update package uploaded by the administrator.
// Supports full .tar.gz / .tgz archives (binary or source), uncompressed .tar, .zip, and raw Linux ELF binaries.
func StartOfflinePackageUpdate(pkgPath, origName string, onRestart func()) error {
	label := strings.TrimSpace(origName)
	if label == "" {
		label = filepath.Base(pkgPath)
	}
	if !resetJob("Starting offline update (" + label + ")...") {
		return errors.New("an update is already in progress")
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				finishJob(false, "Offline update failed", fmt.Sprintf("internal error: %v", r))
			}
		}()
		defer os.Remove(pkgPath)

		fmtKind := detectPackageFormat(pkgPath)
		appendLog(fmt.Sprintf("Detected offline package format: %s (file=%s, arch=linux/%s)", fmtKind, label, runtime.GOARCH))

		var err error
		switch fmtKind {
		case "targz":
			err = applyTarInternal(pkgPath, true, false)
		case "tar":
			err = applyTarInternal(pkgPath, false, false)
		case "zip":
			err = applyZipInternal(pkgPath, false)
		case "elf":
			setProgress(45, "Validating uploaded Linux ELF binary...")
			if !isELF(pkgPath) {
				err = fmt.Errorf("uploaded binary is not a valid Linux/%s ELF executable", runtime.GOARCH)
			} else {
				setProgress(75, "Installing uploaded binary...")
				err = replaceCurrentBinary(pkgPath)
			}
		default:
			err = errors.New("unsupported file format — upload a full .tar.gz (.tgz), .zip, or Linux binary package")
		}

		if err != nil {
			if errors.Is(err, ErrAlreadyUpToDate) {
				syncChannelMarkers(false, false, 0, nil)
				finishJob(true, "Uploaded package is identical to the running binary (no restart needed).", "")
				return
			}
			finishJob(false, "Offline update failed", err.Error())
			return
		}
		syncChannelMarkers(false, false, 0, nil)
		finishJob(true, "Offline update complete! Restarting panel...", "")
		if onRestart != nil {
			onRestart()
		}
	}()
	return nil
}

// StartZipUpdate installs a package uploaded by the administrator (backward-compatible wrapper).
func StartZipUpdate(zipPath string, onRestart func()) error {
	return StartOfflinePackageUpdate(zipPath, filepath.Base(zipPath), onRestart)
}

type updateCandidate struct {
	name     string
	baseURL  string
	proxy    string
	isMirror bool
	isBeta   bool
}

func fetchBetaMetaFromBase(client *http.Client, baseURL string) (int, []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	resp, err := getNoCacheCtx(ctx, client, baseURL+"/beta-meta.json")
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil || len(raw) == 0 {
		return 0, nil
	}
	var meta struct {
		Build int `json:"build"`
	}
	if json.Unmarshal(raw, &meta) != nil || meta.Build <= 0 {
		return 0, nil
	}
	return meta.Build, raw
}

func refreshCLIFromBase(client *http.Client, baseURL string) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	for _, name := range []string{"mcontrol-cli.sh", "main.sh"} {
		resp, err := getNoCacheCtx(ctx, client, baseURL+"/"+name)
		if err != nil {
			continue
		}
		if resp.StatusCode == http.StatusOK {
			raw, rerr := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
			resp.Body.Close()
			if rerr == nil && len(raw) > 200 && bytes.HasPrefix(raw, []byte("#!")) {
				_ = os.WriteFile("/usr/local/bin/mcontrol", raw, 0755)
				return
			}
			continue
		}
		resp.Body.Close()
	}
}

// StartRemoteUpdate downloads and installs the latest package from the chosen source, verifying its SHA-256.
// Uses IPv4-first HTTP/1.1 streaming with stall detection, cache-busting (critical for rolling beta-latest),
// concurrent SHA-256 prefetch + on-the-fly hashing, zero-copy ZIP install, and automatic source/format failover.
func StartRemoteUpdate(source, githubURL, mirrorURL, socksProxy string, allowUnverified bool, onBetaInstalled func(int), onRestart func()) error {
	if !resetJob("Starting remote update from " + source + "...") {
		return errors.New("an update is already in progress")
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				finishJob(false, "Update failed", fmt.Sprintf("internal error: %v", r))
			}
		}()

		ghStable := normalizeReleaseURL(githubURL)
		ghBeta := ""
		if ghRoot := releaseDownloadRoot(githubURL); ghRoot != "" {
			ghBeta = ghRoot + "/download/beta-latest"
		}
		irStable := strings.TrimRight(strings.TrimSpace(mirrorURL), "/")
		irBeta := ""
		if irStable != "" {
			irBeta = irStable + "/beta-latest"
		}

		var candidates []updateCandidate
		addCand := func(name, u, px string, isMir, beta bool) {
			u = strings.TrimRight(strings.TrimSpace(u), "/")
			if u != "" && validBase.MatchString(u) {
				candidates = append(candidates, updateCandidate{
					name: name, baseURL: u, proxy: px, isMirror: isMir, isBeta: beta,
				})
			}
		}
		switch source {
		case "mirror":
			addCand("mirror", irStable, "", true, false)
			addCand("github", ghStable, socksProxy, false, false)
		case "beta_mirror":
			addCand("beta_mirror", irBeta, "", true, true)
			addCand("beta", ghBeta, socksProxy, false, true)
		case "beta":
			addCand("beta", ghBeta, socksProxy, false, true)
			addCand("beta_mirror", irBeta, "", true, true)
		default:
			addCand("github", ghStable, socksProxy, false, false)
			addCand("mirror", irStable, "", true, false)
		}
		if len(candidates) == 0 {
			finishJob(false, "Update failed", "no valid update source URL configured")
			return
		}

		zipName := "MControl-latest.zip"
		if runtime.GOARCH == "arm64" {
			zipName = "MControl-linux-arm64.zip"
		}
		binName := "mcontrol-linux-" + runtime.GOARCH

		var lastErr string
		for idx, cand := range candidates {
			if idx > 0 {
				appendLog("[FAILOVER] Switching to alternate source: " + cand.name + " (" + cand.baseURL + ")")
			}
			if cand.proxy != "" {
				appendLog("[OUTBOUND] Routing " + cand.name + " via Master Outbound (" + cand.proxy + ")")
			}
			client := makeDownloadClient(10*time.Minute, cand.proxy)
			if tr, ok := client.Transport.(*http.Transport); ok {
				defer tr.CloseIdleConnections()
			}
			metaClient := MakeHTTPClient(10*time.Second, cand.proxy)

			// Prefetch beta-meta.json concurrently so it adds 0ms latency to download start.
			type metaRes struct {
				build int
				raw   []byte
			}
			metaCh := make(chan metaRes, 1)
			if cand.isBeta {
				go func(c *http.Client, base string) {
					b, r := fetchBetaMetaFromBase(c, base)
					metaCh <- metaRes{build: b, raw: r}
				}(metaClient, cand.baseURL)
			}

			finishSuccess := func(restart bool) {
				betaBuild := 0
				var betaRaw []byte
				if cand.isBeta {
					select {
					case mr := <-metaCh:
						betaBuild = mr.build
						betaRaw = mr.raw
					case <-time.After(8 * time.Second):
					}
					if betaBuild == 0 {
						for _, alt := range []string{irBeta, ghBeta} {
							if alt != "" && alt != cand.baseURL && validBase.MatchString(alt) {
								altPx := ""
								if alt == ghBeta {
									altPx = socksProxy
								}
								if b, r := fetchBetaMetaFromBase(MakeHTTPClient(6*time.Second, altPx), alt); b > 0 {
									betaBuild, betaRaw = b, r
									break
								}
							}
						}
					}
					if betaBuild > 0 {
						appendLog(fmt.Sprintf("[BETA] Installed Rolling Beta #%d from %s", betaBuild, cand.name))
					}
				}
				syncChannelMarkers(cand.isBeta, cand.isMirror, betaBuild, betaRaw)
				if onBetaInstalled != nil {
					if cand.isBeta {
						if betaBuild > 0 {
							onBetaInstalled(betaBuild)
						}
					} else {
						onBetaInstalled(0)
					}
				}
				if !restart {
					finishJob(true, "Already running the latest identical binary (no restart needed).", "")
					return
				}
				finishJob(true, "Update complete! Restarting panel...", "")
				if onRestart != nil {
					onRestart()
				}
			}

			// Attempt 1: Compressed package ZIP (~2.5x smaller than raw binary + includes mcontrol-cli.sh).
			zipURL := cand.baseURL + "/" + zipName
			type shaRes struct {
				sum string
				err error
			}
			zipSHACh := make(chan shaRes, 1)
			go func(c *http.Client, u string) {
				s, e := fetchSHA256(c, u+".sha256")
				zipSHACh <- shaRes{sum: s, err: e}
			}(metaClient, zipURL)

			setProgress(12, "Downloading "+zipName+" from "+cand.name+"...")
			zipPath, actualSHA, status, err := downloadToTracked(client, zipURL, "mcontrol-remote-*.zip", "Downloading "+zipName, 14, 80)
			if err == nil && status == http.StatusOK {
				sr := <-zipSHACh
				errStr := ""
				if sr.err != nil {
					errStr = sr.err.Error()
				}
				if verr := verifyChecksumWithActual(sr.sum, errStr, actualSHA, zipURL, allowUnverified); verr == nil {
					if aerr := applyZipInternal(zipPath, !cand.isBeta); aerr == nil {
						_ = os.Remove(zipPath)
						finishSuccess(true)
						return
					} else if errors.Is(aerr, ErrAlreadyUpToDate) {
						_ = os.Remove(zipPath)
						finishSuccess(false)
						return
					} else {
						_ = os.Remove(zipPath)
						lastErr = aerr.Error()
						appendLog("[WARN] ZIP apply failed on " + cand.name + ": " + lastErr)
						// Do not fall back on deliberate version-not-newer errors for stable
						if strings.Contains(lastErr, "not newer than") {
							finishJob(false, "Update failed", lastErr)
							return
						}
					}
				} else {
					_ = os.Remove(zipPath)
					lastErr = verr.Error()
					appendLog("[WARN] ZIP checksum failed on " + cand.name + " (" + lastErr + "); trying raw binary...")
				}
			} else {
				if err != nil {
					lastErr = err.Error()
					appendLog("[WARN] " + cand.name + " ZIP error (" + lastErr + "); trying raw binary...")
				} else {
					lastErr = fmt.Sprintf("HTTP %d from %s", status, zipURL)
					appendLog("[WARN] " + cand.name + " ZIP returned " + fmt.Sprintf("HTTP %d", status) + "; trying raw binary...")
				}
			}

			// Attempt 2: Direct raw Linux ELF binary (same as CLI mcontrol-cli.sh!).
			binURL := cand.baseURL + "/" + binName
			binSHACh := make(chan shaRes, 1)
			go func(c *http.Client, u string) {
				s, e := fetchSHA256(c, u+".sha256")
				binSHACh <- shaRes{sum: s, err: e}
			}(metaClient, binURL)

			setProgress(20, "Downloading "+binName+" from "+cand.name+"...")
			binPath, binActualSHA, status, err := downloadToTracked(client, binURL, "mcontrol-bin-*", "Downloading "+binName, 22, 82)
			if err != nil {
				lastErr = err.Error()
				appendLog("[WARN] " + cand.name + " raw binary error: " + lastErr)
				continue
			}
			if status != http.StatusOK {
				lastErr = fmt.Sprintf("HTTP %d from %s", status, binURL)
				appendLog("[WARN] " + cand.name + " raw binary returned " + fmt.Sprintf("HTTP %d", status))
				continue
			}
			sr := <-binSHACh
			errStr := ""
			if sr.err != nil {
				errStr = sr.err.Error()
			}
			if verr := verifyChecksumWithActual(sr.sum, errStr, binActualSHA, binURL, allowUnverified); verr != nil {
				_ = os.Remove(binPath)
				lastErr = verr.Error()
				appendLog("[WARN] " + cand.name + " raw binary checksum failed: " + lastErr)
				continue
			}
			if !isELF(binPath) {
				_ = os.Remove(binPath)
				lastErr = "downloaded file is not a valid " + runtime.GOARCH + " Linux executable"
				appendLog("[WARN] " + cand.name + ": " + lastErr)
				continue
			}
			setProgress(88, "Installing downloaded binary...")
			if ierr := replaceCurrentBinary(binPath); ierr != nil {
				_ = os.Remove(binPath)
				if errors.Is(ierr, ErrAlreadyUpToDate) {
					refreshCLIFromBase(metaClient, cand.baseURL)
					finishSuccess(false)
					return
				}
				finishJob(false, "Update failed", ierr.Error())
				return
			}
			_ = os.Remove(binPath)
			refreshCLIFromBase(metaClient, cand.baseURL)
			setProgress(96, "Binary replaced (previous kept as mcontrol.old). Restarting panel...")
			finishSuccess(true)
			return
		}

		if lastErr == "" {
			lastErr = "all update sources failed"
		}
		finishJob(false, "Update failed", lastErr)
	}()
	return nil
}

// StartDirectURLUpdate downloads and installs a specific .zip or Linux binary URL (e.g. from a signed license UpdateCommand).
func StartDirectURLUpdate(directURL, socksProxy string, allowUnverified bool, onRestart func()) error {
	directURL = strings.TrimSpace(directURL)
	if !validBase.MatchString(directURL) {
		return errors.New("direct update URL is invalid")
	}
	if !resetJob("Starting direct remote update...") {
		return errors.New("an update is already in progress")
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				finishJob(false, "Update failed", fmt.Sprintf("internal error: %v", r))
			}
		}()
		client := makeDownloadClient(10*time.Minute, socksProxy)
		if tr, ok := client.Transport.(*http.Transport); ok {
			defer tr.CloseIdleConnections()
		}
		metaClient := MakeHTTPClient(12*time.Second, socksProxy)

		type shaRes struct {
			sum string
			err error
		}
		shaBase := strings.SplitN(directURL, "?", 2)[0]
		shaCh := make(chan shaRes, 1)
		go func() {
			s, e := fetchSHA256(metaClient, shaBase+".sha256")
			shaCh <- shaRes{sum: s, err: e}
		}()

		setProgress(12, "Downloading update package...")
		tmpPath, actualSHA, status, err := downloadToTracked(client, directURL, "mcontrol-direct-*", "Downloading package", 14, 80)
		if err != nil {
			finishJob(false, "Update failed", err.Error())
			return
		}
		if status != http.StatusOK {
			finishJob(false, "Update failed", fmt.Sprintf("remote package not found (HTTP %d)", status))
			return
		}
		defer os.Remove(tmpPath)

		setProgress(82, "Verifying package checksum...")
		sr := <-shaCh
		errStr := ""
		if sr.err != nil {
			errStr = sr.err.Error()
		}
		if err := verifyChecksumWithActual(sr.sum, errStr, actualSHA, directURL, allowUnverified); err != nil {
			finishJob(false, "Update failed", err.Error())
			return
		}

		if strings.HasSuffix(strings.ToLower(strings.SplitN(directURL, "?", 2)[0]), ".zip") {
			if err := applyZipInternal(tmpPath, true); err != nil {
				if errors.Is(err, ErrAlreadyUpToDate) {
					syncChannelMarkers(false, false, 0, nil)
					finishJob(true, "Already running the latest identical binary (no restart needed).", "")
					return
				}
				finishJob(false, "Update failed", err.Error())
				return
			}
		} else {
			if !isELF(tmpPath) {
				finishJob(false, "Update failed", "downloaded file is not a Linux executable")
				return
			}
			setProgress(88, "Installing downloaded binary...")
			if err := replaceCurrentBinary(tmpPath); err != nil {
				if errors.Is(err, ErrAlreadyUpToDate) {
					syncChannelMarkers(false, false, 0, nil)
					finishJob(true, "Already running the latest identical binary (no restart needed).", "")
					return
				}
				finishJob(false, "Update failed", err.Error())
				return
			}
		}

		syncChannelMarkers(false, false, 0, nil)
		finishJob(true, "Update complete! Restarting panel...", "")
		if onRestart != nil {
			onRestart()
		}
	}()
	return nil
}
