package api

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/htzserv/MControl/internal/db"
	"github.com/htzserv/MControl/internal/sshclient"
	"github.com/htzserv/MControl/internal/sysinfo"
	"github.com/htzserv/MControl/internal/updater"
	"github.com/htzserv/MControl/internal/version"
)

const bundleFileName = "mcontrol-bundle-linux-amd64.tar.gz"
const defaultBundleGH = "https://github.com/htzserv/MControl/releases/download/bundle-latest/" + bundleFileName

func normalizeLinuxArch(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if strings.Contains(s, "aarch64") || strings.Contains(s, "arm64") {
		return "arm64"
	}
	return "amd64"
}

func bundleFileForArch(arch string) string {
	return "mcontrol-bundle-linux-" + normalizeLinuxArch(arch) + ".tar.gz"
}

func bundleGHForArch(arch string) string {
	return "https://github.com/htzserv/MControl/releases/download/bundle-latest/" + bundleFileForArch(arch)
}

func (h *Handler) detectServerArch(srv *db.Server) string {
	if srv == nil {
		return "amd64"
	}
	res := h.runOnServer(srv, "uname -m 2>/dev/null || echo x86_64", 8*time.Second)
	if res.Err == nil {
		return normalizeLinuxArch(res.Output)
	}
	return "amd64"
}

// mcArchSelfHealSh checks host CPU arch, deletes any wrong-architecture ELF binaries
// previously placed in /usr/local/bin/ (e.g. amd64 curl/bh on an aarch64 host), and
// provides mc_elf_arch_ok <file> to refuse installing mismatched binaries.
const mcArchSelfHealSh = `MC_WANT_EM="3e00"
case "$(uname -m 2>/dev/null || echo x86_64)" in
  aarch64|arm64) MC_WANT_EM="b700" ;;
esac
mc_elf_arch_ok() {
  local fp="$1" mg em
  [ -s "$fp" ] || return 1
  if command -v od >/dev/null 2>&1; then
    mg=$(od -An -tx1 -N4 "$fp" 2>/dev/null | tr -d ' 

')
    case "$mg" in
      7f454c46*)
        em=$(od -An -tx1 -j18 -N2 "$fp" 2>/dev/null | tr -d ' 

')
        [ "$em" = "$MC_WANT_EM" ] || return 1
        return 0
        ;;
      2321*) return 0 ;;
      *) return 1 ;;
    esac
  fi
  return 0
}
for _b in curl unzip jq iperf3 speedtest bh backhaul xray rathole paqet realm gost mpulse backpack eztunnel wattun; do
  if [ -f "/usr/local/bin/$_b" ] && ! [ -L "/usr/local/bin/$_b" ]; then
    mc_elf_arch_ok "/usr/local/bin/$_b" || rm -f "/usr/local/bin/$_b" 2>/dev/null || true
  fi
done
hash -r 2>/dev/null || true
`

// mcFetchFileSh provides a resilient, IPv4-first, stall-protected downloader for remote servers:
//   - Prefers IPv4 (-4), falls back to dual-stack on resolve/connect failure (exit 6/7).
//   - Tolerates slow/throttled links (--speed-limit 1024 --speed-time 15) instead of aborting early.
//   - Retries with --http1.1 --retry 1 on HTTP/2 resets/stalls (exit 18/28/35/52/55/56/92).
//   - Actually retries with -k --http1.1 on TLS/CA errors (exit 35/51/60/77) when insecure != 1.
//   - Falls back to wget (including --no-check-certificate on exit 5) when curl is unavailable.
const mcFetchFileSh = `MC_LAST_DL_ERR=""
mc_fetch_file() {
  local u="$1" out="$2" cto="${3:-10}" mto="${4:-60}" insec="${5:-0}"
  MC_LAST_DL_ERR=""
  rm -f "$out" 2>/dev/null || true
  if command -v curl >/dev/null 2>&1; then
    local kflag="" rc=0 err=""
    [ "$insec" = "1" ] && kflag="-k"
    err=$(curl -4 -fsSL $kflag --connect-timeout "$cto" --speed-limit 1024 --speed-time 15 --max-time "$mto" "$u" -o "$out" 2>&1) || rc=$?
    if [ "$rc" -eq 0 ] && [ -s "$out" ]; then return 0; fi
    [ "$rc" -eq 0 ] && rc=1
    case "$rc" in
      6|7)
        rm -f "$out" 2>/dev/null || true
        rc=0
        err=$(curl -fsSL $kflag --connect-timeout "$cto" --speed-limit 1024 --speed-time 15 --max-time "$mto" "$u" -o "$out" 2>&1) || rc=$?
        if [ "$rc" -eq 0 ] && [ -s "$out" ]; then return 0; fi
        [ "$rc" -eq 0 ] && rc=1
        ;;
    esac
    case "$rc" in
      18|28|35|52|55|56|92)
        rm -f "$out" 2>/dev/null || true
        rc=0
        err=$(curl -fsSL $kflag --http1.1 --retry 1 --retry-delay 1 --connect-timeout "$cto" --speed-limit 1024 --speed-time 15 --max-time "$mto" "$u" -o "$out" 2>&1) || rc=$?
        if [ "$rc" -eq 0 ] && [ -s "$out" ]; then return 0; fi
        [ "$rc" -eq 0 ] && rc=1
        ;;
    esac
    if [ "$insec" != "1" ]; then
      case "$rc" in
        35|51|60|77)
          rm -f "$out" 2>/dev/null || true
          rc=0
          err=$(curl -fsSL -k --http1.1 --connect-timeout "$cto" --speed-limit 1024 --speed-time 15 --max-time "$mto" "$u" -o "$out" 2>&1) || rc=$?
          if [ "$rc" -eq 0 ] && [ -s "$out" ]; then return 0; fi
          [ "$rc" -eq 0 ] && rc=1
          ;;
      esac
    fi
    MC_LAST_DL_ERR=$(printf '%s\n' "$err" | tr '\r\n' ' ' | sed -E 's/[[:space:]]+/ /g' | cut -c1-180)
    rm -f "$out" 2>/dev/null || true
    return "$rc"
  fi
  if command -v wget >/dev/null 2>&1; then
    local wrc=0 werr="" wk=""
    [ "$insec" = "1" ] && wk="--no-check-certificate"
    if command -v timeout >/dev/null 2>&1; then
      werr=$(timeout "$mto" wget -4 --tries=2 --timeout="$cto" $wk -O "$out" "$u" 2>&1) || wrc=$?
      if [ "$wrc" -eq 0 ] && [ -s "$out" ]; then return 0; fi
      [ "$wrc" -eq 0 ] && wrc=1
      rm -f "$out" 2>/dev/null || true
      case "$wrc" in
        4)
          wrc=0
          werr=$(timeout "$mto" wget --tries=1 --timeout="$cto" $wk -O "$out" "$u" 2>&1) || wrc=$?
          if [ "$wrc" -eq 0 ] && [ -s "$out" ]; then return 0; fi
          [ "$wrc" -eq 0 ] && wrc=1
          ;;
        5)
          if [ "$insec" != "1" ]; then
            wrc=0
            werr=$(timeout "$mto" wget --no-check-certificate --tries=1 --timeout="$cto" -O "$out" "$u" 2>&1) || wrc=$?
            if [ "$wrc" -eq 0 ] && [ -s "$out" ]; then return 0; fi
            [ "$wrc" -eq 0 ] && wrc=1
          fi
          ;;
      esac
    else
      werr=$(wget --tries=2 --timeout="$cto" $wk -O "$out" "$u" 2>&1) || wrc=$?
      if [ "$wrc" -eq 0 ] && [ -s "$out" ]; then return 0; fi
      [ "$wrc" -eq 0 ] && wrc=1
    fi
    MC_LAST_DL_ERR=$(printf '%s\n' "$werr" | tail -n 2 | tr '\r\n' ' ' | sed -E 's/[[:space:]]+/ /g' | cut -c1-180)
    rm -f "$out" 2>/dev/null || true
    return "$wrc"
  fi
  MC_LAST_DL_ERR="neither curl nor wget installed"
  return 127
}
`

func dedupeNonEmpty(items ...string) []string {
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, it := range items {
		it = strings.TrimSpace(it)
		if it == "" || seen[it] {
			continue
		}
		seen[it] = true
		out = append(out, it)
	}
	return out
}

func isMirrorURL(rawURL, irBase string) bool {
	u := strings.ToLower(strings.TrimSpace(rawURL))
	if u == "" {
		return false
	}
	if strings.Contains(u, "parspack.net") {
		return true
	}
	if b := strings.ToLower(strings.TrimRight(strings.TrimSpace(irBase), "/")); b != "" && strings.HasPrefix(u, b) {
		return true
	}
	return false
}

func (h *Handler) httpClientForURL(timeout time.Duration, rawURL, irBase string) *http.Client {
	proxy := ""
	if !isMirrorURL(rawURL, irBase) {
		proxy = h.githubSocksProxy()
	}
	return updater.MakeHTTPClient(timeout, proxy)
}

func isELFForArch(path, arch string) bool {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() || fi.Size() < 65536 {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	hdr := make([]byte, 20)
	if _, err := io.ReadFull(f, hdr); err != nil {
		return false
	}
	if hdr[0] != 0x7f || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F' {
		return false
	}
	var eMachine uint16
	if hdr[5] == 2 {
		eMachine = binary.BigEndian.Uint16(hdr[18:20])
	} else {
		eMachine = binary.LittleEndian.Uint16(hdr[18:20])
	}
	switch normalizeLinuxArch(arch) {
	case "arm64":
		return eMachine == 183 // EM_AARCH64
	default:
		return eMachine == 62 // EM_X86_64
	}
}

type stallCheckReader struct {
	r         io.Reader
	startedAt time.Time
	total     int64
	minBytes  int64
	grace     time.Duration
}

func (s *stallCheckReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	s.total += int64(n)
	if n > 0 && time.Since(s.startedAt) >= s.grace && s.total < s.minBytes {
		return n, fmt.Errorf("download stalled (%d bytes in %s)", s.total, time.Since(s.startedAt).Round(time.Second))
	}
	return n, err
}


func (h *Handler) cacheDir() string {
	dir := filepath.Join(h.store.DataDir(), "cache")
	_ = os.MkdirAll(dir, 0750)
	return dir
}

func (h *Handler) createDistToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	tok := hex.EncodeToString(b)
	h.distMu.Lock()
	defer h.distMu.Unlock()
	if h.distTokens == nil {
		h.distTokens = make(map[string]time.Time)
	}
	now := time.Now()
	for k, exp := range h.distTokens {
		if now.After(exp) {
			delete(h.distTokens, k)
		}
	}
	h.distTokens[tok] = now.Add(15 * time.Minute)
	return tok
}

func (h *Handler) validDistToken(tok string) bool {
	h.distMu.Lock()
	defer h.distMu.Unlock()
	if h.distTokens == nil {
		return false
	}
	exp, ok := h.distTokens[tok]
	return ok && time.Now().Before(exp)
}


func (h *Handler) HasDistToken(r *http.Request) bool {
	rest := strings.TrimPrefix(r.URL.Path, "/_mc_dist/")
	parts := strings.SplitN(rest, "/", 2)
	return len(parts) == 2 && h.validDistToken(parts[0])
}

func (h *Handler) ServeDist(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/_mc_dist/")
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) != 2 || !h.validDistToken(parts[0]) {
		http.NotFound(w, r)
		return
	}
	rel := strings.TrimPrefix(filepath.Clean("/"+parts[1]), "/")
	if rel == "" || strings.Contains(rel, "..") {
		http.NotFound(w, r)
		return
	}
	base := h.cacheDir()
	full := filepath.Join(base, rel)
	if !strings.HasPrefix(full, base+string(os.PathSeparator)) {
		http.NotFound(w, r)
		return
	}
	fi, err := os.Stat(full)
	if err != nil || fi.IsDir() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeFile(w, r, full)
}

func (h *Handler) masterDistBaseURL(token string) string {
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
		stats := sysinfo.Collect()
		if stats.IPv4 != "" && stats.IPv4 != "N/A" {
			host = stats.IPv4
		} else {
			host = "127.0.0.1"
		}
	}
	port := st.PanelPort
	if port == "" {
		port = h.currentPort
	}
	if port == "" {
		port = "2053"
	}
	return fmt.Sprintf("%s://%s:%s/_mc_dist/%s", scheme, host, port, token)
}

var setupCacheMu sync.Mutex

func (h *Handler) ensureCachedFile(relPath string, urls ...string) error {
	return h.ensureCachedFileValidated(false, relPath, nil, urls...)
}

func (h *Handler) ensureCachedFileEx(force bool, relPath string, urls ...string) error {
	return h.ensureCachedFileValidated(force, relPath, nil, urls...)
}

func (h *Handler) ensureCachedFileValidated(force bool, relPath string, validate func(string) bool, urls ...string) error {
	setupCacheMu.Lock()
	defer setupCacheMu.Unlock()
	base := h.cacheDir()
	dest := filepath.Join(base, filepath.FromSlash(relPath))
	hasStale := false
	if fi, err := os.Stat(dest); err == nil && !fi.IsDir() && fi.Size() > 16 {
		if validate == nil || validate(dest) {
			if !force && time.Since(fi.ModTime()) < 6*time.Hour {
				return nil
			}
			hasStale = true
		}
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0750); err != nil {
		return err
	}
	st := h.store.GetSettings()
	irBase := strings.TrimRight(strings.TrimSpace(st.IranMirrorURL), "/")
	cleanURLs := dedupeNonEmpty(urls...)
	var lastErr error
	for _, u := range cleanURLs {
		tmo := 60 * time.Second
		reqURL := u
		if isMirrorURL(u, irBase) {
			tmo = 30 * time.Second
			sep := "?"
			if strings.Contains(reqURL, "?") {
				sep = "&"
			}
			reqURL = reqURL + sep + "t=" + strconv.FormatInt(time.Now().Unix(), 10)
		}
		req, rerr := http.NewRequest("GET", reqURL, nil)
		if rerr != nil {
			lastErr = rerr
			continue
		}
		req.Header.Set("Cache-Control", "no-cache, no-store, max-age=0")
		req.Header.Set("Pragma", "no-cache")
		client := h.httpClientForURL(tmo, u, irBase)
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			lastErr = fmt.Errorf("HTTP %d from %s", resp.StatusCode, u)
			continue
		}
		tmp := dest + ".dl.tmp"
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		if err != nil {
			resp.Body.Close()
			return err
		}
		sr := &stallCheckReader{
			r:         io.LimitReader(resp.Body, 200<<20),
			startedAt: time.Now(),
			minBytes:  4096,
			grace:     20 * time.Second,
		}
		n, copyErr := io.Copy(f, sr)
		f.Close()
		resp.Body.Close()
		if copyErr != nil {
			_ = os.Remove(tmp)
			lastErr = copyErr
			continue
		}
		if n <= 16 {
			_ = os.Remove(tmp)
			lastErr = fmt.Errorf("empty response (%d bytes) from %s", n, u)
			continue
		}
		if validate != nil && !validate(tmp) {
			_ = os.Remove(tmp)
			lastErr = fmt.Errorf("downloaded file from %s failed integrity check", u)
			continue
		}
		if err := os.Rename(tmp, dest); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		return nil
	}
	if hasStale {
		return nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no download URL available for %s", relPath)
	}
	return lastErr
}

const setupInspectScript = `
arch=$(uname -m 2>/dev/null || echo x86_64)
case "$arch" in aarch64|arm64) arch="arm64" ;; *) arch="amd64" ;; esac
os_name=$(awk -F= '/^PRETTY_NAME=/{gsub(/"/,""); print $2; exit}' /etc/os-release 2>/dev/null || uname -s)

is_valid_bin() {
  local p="$1" magic=""
  [ -f "$p" ] && [ -s "$p" ] && [ -x "$p" ] || return 1
  if command -v od >/dev/null 2>&1; then
    magic=$(od -An -tx1 -N4 "$p" 2>/dev/null | tr -d ' \n\r')
    case "$magic" in
      7f454c46*|2321*) ;;
      *) return 1 ;;
    esac
  fi
  return 0
}

find_bin() {
  local b="$1" d="" p=""
  for d in /usr/local/bin /usr/bin /bin "/opt/$b"; do
    p="$d/$b"
    if is_valid_bin "$p"; then
      echo "$p"
      return 0
    fi
  done
  p=$(command -v "$b" 2>/dev/null || true)
  if [ -n "$p" ] && is_valid_bin "$p"; then
    echo "$p"
    return 0
  fi
  return 1
}

extract_semver() {
  printf '%s\n' "$1" | head -n 6 | sed -E 's/\x1B\[[0-9;]*[mK]//g' | grep -oE 'v?[0-9]+\.[0-9]+(\.[0-9]+)?([-._][A-Za-z0-9]+)*' | head -n 1
}

# Single-pass fast probe: checks binary executability AND extracts version in 1 invocation
probe_bin_ver() {
  local b="$1" p="$2" raw="" rc=0 rv="" v=""
  [ -n "$p" ] || return 1
  case "$b" in
    bh|backhaul)
      raw=$(timeout 1 "$p" -v 2>&1); rc=$?
      [ "$rc" -eq 126 ] || [ "$rc" -eq 127 ] && return 1
      v=$(extract_semver "$raw")
      [ -z "$v" ] && { raw=$(timeout 1 "$p" --version 2>&1 || true); v=$(extract_semver "$raw"); }
      printf '%s\n' "$v"
      return 0
      ;;
    xray)
      raw=$(timeout 1 "$p" version 2>&1); rc=$?
      [ "$rc" -eq 126 ] || [ "$rc" -eq 127 ] && return 1
      extract_semver "$(printf '%s\n' "$raw" | head -n 2)"
      return 0
      ;;
    paqet)
      raw=$(timeout 1 "$p" version 2>&1); rc=$?
      [ "$rc" -eq 126 ] || [ "$rc" -eq 127 ] && return 1
      printf '%s\n' "$raw" | grep -qiE 'GLIBC_|cannot open shared object|Exec format error' && return 1
      rv=$(printf '%s\n' "$raw" | grep -i '^Version:' | head -n 1 || true)
      [ -z "$rv" ] && rv="$raw"
      v=$(extract_semver "$rv")
      [ -z "$v" ] && { raw=$(timeout 1 "$p" --version 2>&1 || true); v=$(extract_semver "$raw"); }
      [ -z "$v" ] && { raw=$(timeout 1 "$p" -v 2>&1 || true); v=$(extract_semver "$raw"); }
      [ -z "$v" ] && [ "$rc" -ne 0 ] && return 1
      [ -n "$v" ] && [ -f /usr/local/etc/mc-paqet-static ] && v="${v} (static)"
      printf '%s\n' "$v"
      return 0
      ;;
    rathole)
      raw=$(timeout 1 "$p" --version 2>&1); rc=$?
      [ "$rc" -eq 126 ] || [ "$rc" -eq 127 ] && return 1
      rv=$(printf '%s\n' "$raw" | grep -iE 'Build[[:space:]]+Version|Package[[:space:]]+Version|Semver' | head -n 1 || true)
      [ -z "$rv" ] && rv=$(printf '%s\n' "$raw" | grep -iE '^rathole[[:space:]]+v?[0-9]+\.[0-9]+' | head -n 1 || true)
      [ -z "$rv" ] && rv=$(printf '%s\n' "$raw" | grep -ivE 'timestamp|commit|rustc|cargo|target|profile|features|date' | grep -E 'v?[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1 || true)
      extract_semver "$rv"
      return 0
      ;;
    speedtest|speedtest-cli)
      raw=$(timeout 1 "$p" --accept-license --accept-gdpr --version 2>&1); rc=$?
      [ "$rc" -eq 126 ] || [ "$rc" -eq 127 ] && return 1
      extract_semver "$raw"
      return 0
      ;;
    unzip)
      raw=$(timeout 1 "$p" -v 2>&1); rc=$?
      [ "$rc" -eq 126 ] || [ "$rc" -eq 127 ] && return 1
      extract_semver "$(printf '%s\n' "$raw" | head -n 2)"
      return 0
      ;;
    gost)
      raw=$(timeout 1 "$p" -V 2>&1); rc=$?
      [ "$rc" -eq 126 ] || [ "$rc" -eq 127 ] && return 1
      extract_semver "$(printf '%s\n' "$raw" | head -n 1)"
      return 0
      ;;
    mpulse)
      raw=$(timeout 1 "$p" --version 2>&1); rc=$?
      [ "$rc" -eq 126 ] || [ "$rc" -eq 127 ] && return 1
      extract_semver "$(printf '%s\n' "$raw" | head -n 1)"
      return 0
      ;;
    wattun)
      raw=$(timeout 1 "$p" -version 2>&1); rc=$?
      [ "$rc" -eq 126 ] || [ "$rc" -eq 127 ] && return 1
      extract_semver "$(printf '%s\n' "$raw" | head -n 1)"
      return 0
      ;;
    backpack)
      raw=$(timeout 1 "$p" -v 2>&1); rc=$?
      [ "$rc" -eq 126 ] || [ "$rc" -eq 127 ] && return 1
      extract_semver "$(printf '%s\n' "$raw" | head -n 1)"
      return 0
      ;;
    eztunnel)
      raw=$(timeout 1 "$p" --version 2>&1); rc=$?
      [ "$rc" -eq 126 ] || [ "$rc" -eq 127 ] && return 1
      extract_semver "$(printf '%s\n' "$raw" | head -n 1)"
      return 0
      ;;
    curl)
      raw=$(timeout 1 "$p" --version 2>&1); rc=$?
      [ "$rc" -eq 126 ] || [ "$rc" -eq 127 ] && return 1
      extract_semver "$(printf '%s\n' "$raw" | head -n 1)"
      return 0
      ;;
    *)
      raw=$(timeout 1 "$p" --version 2>&1); rc=$?
      [ "$rc" -eq 126 ] || [ "$rc" -eq 127 ] && return 1
      v=$(extract_semver "$raw")
      if [ -z "$v" ]; then
        raw=$(timeout 1 "$p" -v 2>&1 || true)
        v=$(extract_semver "$raw")
      fi
      printf '%s\n' "$v"
      return 0
      ;;
  esac
}

ip3=0; ip3_v=""; p=$(find_bin iperf3 || true); [ -n "$p" ] && ip3_v=$(probe_bin_ver iperf3 "$p") && ip3=1
sp=0;  sp_v="";  p=$(find_bin speedtest || find_bin speedtest-cli || true); [ -n "$p" ] && sp_v=$(probe_bin_ver speedtest "$p") && sp=1
jqo=0; jq_v="";  p=$(find_bin jq || true); [ -n "$p" ] && jq_v=$(probe_bin_ver jq "$p") && jqo=1
bh=0;  bh_v="";  p=$(find_bin bh || find_bin backhaul || true); [ -n "$p" ] && bh_v=$(probe_bin_ver bh "$p") && bh=1
xr=0;  xr_v="";  p=$(find_bin xray || true); [ -n "$p" ] && xr_v=$(probe_bin_ver xray "$p") && xr=1
rh=0;  rh_v="";  p=$(find_bin rathole || true); [ -n "$p" ] && rh_v=$(probe_bin_ver rathole "$p") && rh=1
pq=0;  pq_v="";  p=$(find_bin paqet || true); [ -n "$p" ] && pq_v=$(probe_bin_ver paqet "$p") && pq=1
rl=0;  rl_v="";  p=$(find_bin realm || true); [ -n "$p" ] && rl_v=$(probe_bin_ver realm "$p") && rl=1
gs=0;  gs_v="";  p=$(find_bin gost || true); [ -n "$p" ] && gs_v=$(probe_bin_ver gost "$p") && gs=1
mp=0;  mp_v="";  p=$(find_bin mpulse || true); [ -n "$p" ] && mp_v=$(probe_bin_ver mpulse "$p") && mp=1
wt=0;  wt_v="";  p=$(find_bin wattun || true); [ -n "$p" ] && wt_v=$(probe_bin_ver wattun "$p") && wt=1
bp=0;  bp_v="";  p=$(find_bin backpack || true); [ -n "$p" ] && bp_v=$(probe_bin_ver backpack "$p") && bp=1
ez=0;  ez_v="";  p=$(find_bin eztunnel || true); [ -n "$p" ] && ez_v=$(probe_bin_ver eztunnel "$p") && ez=1
cu=0;  cu_v="";  p=$(find_bin curl || true); [ -n "$p" ] && cu_v=$(probe_bin_ver curl "$p") && cu=1
uz=0;  uz_v="";  p=$(find_bin unzip || true); [ -n "$p" ] && uz_v=$(probe_bin_ver unzip "$p") && uz=1
ap=0;  ap_v=""
if command -v apt-get >/dev/null 2>&1; then
  ap=1; ap_v=$(extract_semver "$(timeout 1 apt-get --version 2>&1 | head -n 1 || true)")
elif command -v apt >/dev/null 2>&1; then
  ap=1; ap_v=$(extract_semver "$(timeout 1 apt --version 2>&1 | head -n 1 || true)")
elif command -v dnf >/dev/null 2>&1; then
  ap=1; ap_v="dnf $(extract_semver "$(timeout 1 dnf --version 2>&1 | head -n 1 || true)")"
elif command -v yum >/dev/null 2>&1; then
  ap=1; ap_v="yum $(extract_semver "$(timeout 1 yum --version 2>&1 | head -n 1 || true)")"
fi
km=0; [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = "1" ] && km=1
ag=0; ag_v=""; if systemctl list-units --type=service --state=active 'mcontrol-agent*.service' --no-legend 2>/dev/null | grep -q 'mcontrol-agent'; then ag=1; ag_v="v4.1"; fi
mc_tuns=""
for _f in /etc/systemd/system/mcontrol-tun-*.service; do
  [ -f "$_f" ] || continue
  _bn=$(basename "$_f" .service)
  _id="${_bn#mcontrol-tun-}"
  case "$_id" in ''|*[!0-9]*) continue ;; esac
  [ "$_id" -ge 9000 ] 2>/dev/null && continue
  systemctl is-active --quiet "$_bn.service" 2>/dev/null || continue
  _pid=$(sed -n 's/^# *MControl-Panel-ID: *//p' "$_f" 2>/dev/null | head -n1 | tr -d '[:space:]')
  _pt=""; _fp=""
  for _cf in "/etc/mcontrol/tunnels/${_bn}.toml" "/etc/mcontrol/tunnels/${_bn}.bp.toml" "/etc/mcontrol/tunnels/${_bn}.yaml" "/etc/mcontrol/tunnels/${_bn}.yml" "/etc/mcontrol/tunnels/${_bn}.mpulse.json" "/etc/mcontrol/tunnels/${_bn}.ez.json" "/etc/mcontrol/tunnels/${_bn}.json" "/etc/mcontrol/tunnels/${_bn}.sh"; do
    if [ -f "$_cf" ]; then
      _pt=$(grep -Eo '(bind_addr|remote_addr|listen_addr|addr|listen|dstport|listen-port|vxlan_port)"?[[:space:]]*[:=]?[[:space:]]*"?[^"[:space:]]*:?[0-9]{2,5}' "$_cf" 2>/dev/null | grep -Eo '[0-9]{2,5}$' | head -n1)
      case "$_cf" in
        *.toml)
          if grep -q 'ports *= *\[' "$_cf" 2>/dev/null; then
            _fp=$(sed -n '/ports *= *\[/,/\]/p' "$_cf" 2>/dev/null | grep -Eo '"[^"]+"' | sed -E 's/"//g; s/=.*//; s/.*://' | grep -Eo '^[0-9]{1,5}$' | sort -nu | paste -sd- -)
          elif grep -qE '\[(server|client)\.services\.' "$_cf" 2>/dev/null; then
            _fp=$(grep -Eo '\[(server|client)\.services\.[^]]+\]' "$_cf" 2>/dev/null | grep -Eo '[0-9]{1,5}' | sort -nu | paste -sd- -)
          fi ;;
        *.yaml|*.yml)
          if grep -qE '^ports:' "$_cf" 2>/dev/null; then
            _fp=$(sed -n '/^ports:/,/^[^[:space:]-]/p' "$_cf" 2>/dev/null | grep -Eo '[0-9]{1,5}' | sort -nu | paste -sd- -)
          else
            _fp=$(grep -Eo '(fwd-(tcp|udp)-|listen:[[:space:]]*"?[^"#[:space:]]*:)[0-9]{1,5}' "$_cf" 2>/dev/null | grep -Eo '[0-9]{1,5}$' | sort -nu | paste -sd- -)
          fi ;;
        *.mpulse.json|*.json)
          if grep -qE '"(ports|udp_ports|tcp_ports|allow_ports)"[[:space:]]*:[[:space:]]*\[' "$_cf" 2>/dev/null; then
            _fp=$(sed -nE '/"(ports|udp_ports|tcp_ports|allow_ports)"[[:space:]]*:[[:space:]]*\[/,/\]/p' "$_cf" 2>/dev/null | grep -Eo '[0-9]{1,5}' | sort -nu | paste -sd- -)
          else
            _fp=$(sed -nE 's/.*"bind"[[:space:]]*:[[:space:]]*"[^"]*:([0-9]{1,5})".*/\1/p' "$_cf" 2>/dev/null | sort -nu | paste -sd- -)
          fi ;;
        *.sh)
          _fp=$(grep -E 'PREROUTING|DNAT' "$_cf" 2>/dev/null | grep -Eo -- '--dport[[:space:]]+[0-9]{1,5}' | grep -Eo '[0-9]{1,5}$' | sort -nu | paste -sd- -) ;;
      esac
      break
    fi
  done
  mc_tuns="${mc_tuns:+${mc_tuns},}${_id}:${_pid}:${_pt}:${_fp}"
done
printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' \
  "$arch" "$os_name" "$ip3" "$sp" "$jqo" "$bh" "$rh" "$pq" "$rl" "$km" "$ag" "$xr" \
  "$bh_v" "$xr_v" "$rh_v" "$pq_v" "$rl_v" "$ip3_v" "$sp_v" "$jq_v" "$ag_v" "$mc_tuns" \
  "$cu" "$uz" "$ap" "$cu_v" "$uz_v" "$ap_v" "$gs" "$gs_v" "$mp" "$mp_v" "$wt" "$wt_v" "$bp" "$bp_v" "$ez" "$ez_v"
`

type linkedTunInfo struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Engine string `json:"engine"`
	Status string `json:"status"`
}

func (h *Handler) linkedTunnelsForServer(serverID int64) []linkedTunInfo {
	all, err := h.store.ListTunnels()
	if err != nil {
		return nil
	}
	out := []linkedTunInfo{}
	for _, t := range all {
		if t.IranServerID == serverID || t.ForeignServerID == serverID {
			out = append(out, linkedTunInfo{
				ID:     t.ID,
				Name:   t.Name,
				Engine: t.Engine,
				Status: t.Status,
			})
		}
	}
	return out
}

func (h *Handler) handleServerSetupStatus(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	linkedTuns := h.linkedTunnelsForServer(id)
	res := h.runOnServer(srv, setupInspectScript, 15*time.Second)
	if res.Err != nil && res.Output == "" {
		liveFP, _ := sshclient.FetchHostKey(srv.Host, srv.Port, h.serverSocksProxy(srv), 7*time.Second)
		reason := "unreachable"
		rebuildDetected := false
		errTxt := res.Err.Error()
		if liveFP != "" && srv.HostKey != "" && liveFP != srv.HostKey {
			reason = "fingerprint_changed"
			rebuildDetected = true
		} else if strings.Contains(errTxt, "HOST KEY CHANGED") {
			reason = "fingerprint_changed"
			rebuildDetected = true
		} else if liveFP != "" && srv.AuthMode == "peer" {
			reason = "peer_lost"
			rebuildDetected = true
		} else if liveFP != "" {
			reason = "auth_failed"
			rebuildDetected = true
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                   false,
			"error":                errTxt,
			"rebuild_detected":     rebuildDetected,
			"rebuild_reason":       reason,
			"old_fingerprint":      srv.HostKey,
			"new_fingerprint":      liveFP,
			"auth_mode":            srv.AuthMode,
			"username":             srv.Username,
			"port":                 srv.Port,
			"linked_tunnels":       linkedTuns,
			"linked_tunnels_count": len(linkedTuns),
		})
		return
	}
	lines := strings.Split(strings.TrimSpace(res.Output), "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	p := strings.Split(last, "|")
	if len(p) < 11 {
		fail(w, http.StatusBadGateway, "unexpected inspect output: "+last)
		return
	}
	getP := func(idx int) string {
		if idx < len(p) {
			return strings.TrimSpace(p[idx])
		}
		return ""
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                   true,
		"linked_tunnels":       linkedTuns,
		"linked_tunnels_count": len(linkedTuns),
		"old_fingerprint":      srv.HostKey,
		"status": map[string]any{
			"arch":      getP(0),
			"os":        getP(1),
			"iperf3":    getP(2) == "1",
			"speedtest": getP(3) == "1",
			"jq":        getP(4) == "1",
			"backhaul":  getP(5) == "1",
			"rathole":   getP(6) == "1",
			"paqet":     getP(7) == "1",
			"realm":     getP(8) == "1",
			"gost":      getP(28) == "1",
			"mpulse":    getP(30) == "1",
			"wattun":    getP(32) == "1",
			"backpack":  getP(34) == "1",
			"eztunnel":  getP(36) == "1",
			"kernel":    getP(9) == "1",
			"agent":     getP(10) == "1",
			"xray":      getP(11) == "1",
			"curl":      getP(22) == "1",
			"unzip":     getP(23) == "1",
			"apt":       getP(24) == "1",
		},
		"versions": map[string]string{
			"backhaul":  getP(12),
			"xray":      getP(13),
			"rathole":   getP(14),
			"paqet":     getP(15),
			"realm":     getP(16),
			"gost":      getP(29),
			"mpulse":    getP(31),
			"wattun":    getP(33),
			"backpack":  getP(35),
			"eztunnel":  getP(37),
			"iperf3":    getP(17),
			"speedtest": getP(18),
			"jq":        getP(19),
			"agent":     getP(20),
			"curl":      getP(25),
			"unzip":     getP(26),
			"apt":       getP(27),
		},
	})
}

func (h *Handler) handleServerRebuildRecover(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Username       string `json:"username"`
		Port           int    `json:"port"`
		Password       string `json:"password"`
		RePair         bool   `json:"re_pair"`
		RestoreTunnels bool   `json:"restore_tunnels"`
		Source         string `json:"source"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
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
	if port <= 0 || port > 65535 {
		port = srv.Port
	}
	if port <= 0 {
		port = 22
	}
	pass := req.Password
	if strings.TrimSpace(pass) == "" {
		fail(w, http.StatusBadRequest, "new SSH password is required to recover a rebuilt server")
		return
	}

	// Step 1: Verify new SSH credentials & capture new host key fingerprint without trusting old key
	testTarget := sshclient.Target{
		Host:       srv.Host,
		Port:       port,
		User:       user,
		Secret:     pass,
		AuthType:   "password",
		KnownKey:   "",
		SocksProxy: h.serverSocksProxy(srv),
	}
	chk := sshclient.Run(testTarget, "echo MCONTROL_REBUILD_OK", 10*time.Second, 15*time.Second)
	if chk.Err != nil || !strings.Contains(chk.Output, "MCONTROL_REBUILD_OK") {
		errMsg := "SSH login failed with provided credentials"
		if chk.Err != nil {
			errMsg += ": " + chk.Err.Error()
		}
		fail(w, http.StatusBadGateway, errMsg)
		return
	}

	logs := []string{}
	logs = append(logs, fmt.Sprintf("SSH verified as %s@%s:%d", user, srv.Host, port))
	if chk.HostKey != "" {
		logs = append(logs, " Accepted new SSH fingerprint: "+chk.HostKey)
	}

	// Step 2: Reset old peer/pin, save new fingerprint & SSH credentials
	if srv.AgentPort > 0 {
		sshclient.SetAgentCertPin(srv.Host, srv.AgentPort, "")
		h.saveAgentCertPin(srv.Host, srv.AgentPort, "")
	}
	_ = h.store.UnpairServer(id)
	if chk.HostKey != "" {
		_ = h.store.SetHostKey(id, chk.HostKey)
	} else {
		_ = h.store.SetHostKey(id, "")
	}
	if err := h.store.UpdateServerCredentials(id, user, port, pass); err != nil {
		fail(w, http.StatusInternalServerError, "failed to save new SSH credentials: "+err.Error())
		return
	}
	logs = append(logs, " Cleared old Peer/Fingerprint & updated server credentials in DB")

	srv, err = h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Step 3: Optionally install & pair fresh Peer Agent v4.1
	paired := false
	agentPort := 0
	if req.RePair {
		pairOut, pErr := h.pairServerInternal(srv)
		if pErr != nil {
			logs = append(logs, " Peer Agent pairing failed (server remains connected via SSH): "+pErr.Error())
		} else {
			paired = true
			agentPort = pairOut.AgentPort
			logs = append(logs, " "+pairOut.Message)
			if refreshed, e2 := h.store.GetServerWithSecret(id); e2 == nil {
				srv = refreshed
			}
		}
	}

	// Step 4: Optionally install prerequisites bundle & redeploy all previous linked tunnels
	tunnelsRestored := 0
	tunnelsTotal := 0
	if req.RestoreTunnels {
		src := strings.TrimSpace(req.Source)
		if src != "mirror" && src != "master" && src != "github" {
			if srv.Role == "iran" || strings.EqualFold(srv.CountryCode, "IR") {
				src = "mirror"
			} else {
				src = "github"
			}
		}
		srvArch := h.detectServerArch(srv)
		archBundleFile := bundleFileForArch(srvArch)
		archBundleGH := bundleGHForArch(srvArch)
		st := h.store.GetSettings()
		irBase := strings.TrimRight(strings.TrimSpace(st.IranMirrorURL), "/")
		archBundleIR := ""
		if irBase != "" {
			archBundleIR = irBase + "/" + archBundleFile
		}
		dlURL := archBundleGH
		altURL := archBundleIR
		priInsec := "0"
		if src == "mirror" && archBundleIR != "" {
			dlURL = archBundleIR
			altURL = archBundleGH
		} else if src == "master" {
			if err := h.ensureCachedFile("bundle/"+archBundleFile, archBundleGH, archBundleIR); err == nil {
				dlURL = h.masterDistBaseURL(h.createDistToken()) + "/bundle/" + archBundleFile
				priInsec = "1"
				altURL = archBundleGH
			} else {
				dlURL = archBundleGH
				altURL = archBundleIR
			}
		}
		altBlock := ""
		if altURL != "" && altURL != dlURL {
			altBlock = fmt.Sprintf(`if [ "$DL_OK" != "1" ]; then
  if mc_fetch_file %s "$TMPD/bundle.tar.gz" 10 150 0 && tar -tzf "$TMPD/bundle.tar.gz" >/dev/null 2>&1; then
    DL_OK=1
  fi
fi`, sshclient.ShQuote(altURL))
		}
		bundleCmd := mcArchSelfHealSh + mcFetchFileSh + fmt.Sprintf(`set -e
TMPD=$(mktemp -d)
trap 'rm -rf "$TMPD"' EXIT
DL_OK=0
if mc_fetch_file %s "$TMPD/bundle.tar.gz" 10 150 %s && tar -tzf "$TMPD/bundle.tar.gz" >/dev/null 2>&1; then
  DL_OK=1
fi
%s
if [ "$DL_OK" != "1" ]; then
  echo "Bundle download failed: ${MC_LAST_DL_ERR:-download error}" >&2
  exit 42
fi
tar -xzf "$TMPD/bundle.tar.gz" -C "$TMPD"
for f in "$TMPD/bin/"*; do
  [ -f "$f" ] || continue
  bn=$(basename "$f")
  case "$bn" in
    paqet-static)
      continue
      ;;
    jq|iperf3|speedtest|curl|unzip|socat)
      if command -v "$bn" >/dev/null 2>&1; then
        echo "↷ Skipping $bn (already installed)"
        continue
      fi
      ;;
  esac
  mc_elf_arch_ok "$f" || { echo " Skipping $bn (wrong CPU arch for %s)"; continue; }
  install -m 755 "$f" "/usr/local/bin/$bn" 2>/dev/null || true
done
if [ -x /usr/local/bin/paqet ]; then
  _PQ_OUT=$(timeout 2 /usr/local/bin/paqet version 2>&1); _PQ_RC=$?
  if [ "$_PQ_RC" -eq 126 ] || [ "$_PQ_RC" -eq 127 ] || printf '%%s\n' "$_PQ_OUT" | grep -qiE 'GLIBC_|cannot open shared object|libpcap|Exec format error'; then
    if ! printf '%%s\n' "$_PQ_OUT" | grep -qi 'GLIBC_'; then
      if command -v apt-get >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive timeout 20 apt-get -o Acquire::ForceIPv4=true -qq update >/dev/null 2>&1 || true
        DEBIAN_FRONTEND=noninteractive timeout 30 apt-get -o Acquire::ForceIPv4=true -qq install -y libpcap0.8 >/dev/null 2>&1 \
          || DEBIAN_FRONTEND=noninteractive timeout 30 apt-get -o Acquire::ForceIPv4=true -qq install -y libpcap0.8t64 >/dev/null 2>&1 || true
      elif command -v dnf >/dev/null 2>&1; then
        timeout 25 dnf install -y -q libpcap >/dev/null 2>&1 || true
      elif command -v yum >/dev/null 2>&1; then
        timeout 25 yum install -y -q libpcap >/dev/null 2>&1 || true
      elif command -v apk >/dev/null 2>&1; then
        timeout 20 apk add --no-cache libpcap >/dev/null 2>&1 || true
      fi
      if ! ldconfig -p 2>/dev/null | grep -q 'libpcap\.so\.0\.8'; then
        for _ld in /usr/lib64 /usr/lib /lib64 /lib /usr/lib/x86_64-linux-gnu /usr/lib/aarch64-linux-gnu; do
          [ -e "$_ld/libpcap.so.1" ] && [ ! -e "$_ld/libpcap.so.0.8" ] && ln -sf libpcap.so.1 "$_ld/libpcap.so.0.8" 2>/dev/null || true
        done
      fi
      ldconfig >/dev/null 2>&1 || true
      _PQ_OUT=$(timeout 2 /usr/local/bin/paqet version 2>&1); _PQ_RC=$?
    fi
    if [ "$_PQ_RC" -eq 126 ] || [ "$_PQ_RC" -eq 127 ] || printf '%%s\n' "$_PQ_OUT" | grep -qiE 'GLIBC_|cannot open shared object|libpcap|Exec format error'; then
      if [ -s "$TMPD/bin/paqet-static" ] && mc_elf_arch_ok "$TMPD/bin/paqet-static"; then
        install -m 755 "$TMPD/bin/paqet-static" /usr/local/bin/paqet 2>/dev/null || true
        mkdir -p /usr/local/etc 2>/dev/null || true
        touch /usr/local/etc/mc-paqet-static 2>/dev/null || true
      fi
    else
      rm -f /usr/local/etc/mc-paqet-static 2>/dev/null || true
    fi
  else
    rm -f /usr/local/etc/mc-paqet-static 2>/dev/null || true
  fi
fi
if [ -x /usr/local/bin/bh ]; then ln -sf /usr/local/bin/bh /usr/local/bin/backhaul 2>/dev/null || true; fi
chmod +x /usr/local/bin/bh /usr/local/bin/backhaul /usr/local/bin/xray /usr/local/bin/rathole /usr/local/bin/paqet /usr/local/bin/mpulse /usr/local/bin/backpack /usr/local/bin/eztunnel /usr/local/bin/wattun /usr/local/bin/wattun-wprobe /usr/local/bin/gost /usr/local/bin/realm /usr/local/bin/iperf3 /usr/local/bin/speedtest /usr/local/bin/jq /usr/local/bin/socat 2>/dev/null || true
%s`, sshclient.ShQuote(dlURL), priInsec, altBlock, srvArch, kernelModulesCmd)
		bRes := h.runOnServer(srv, bundleCmd, 90*time.Second)
		if bRes.Err != nil {
			logs = append(logs, " Bundle install warning: "+bRes.Err.Error())
		} else {
			logs = append(logs, fmt.Sprintf("Installed tunnel engines & kernel prerequisites (%s)", src))
		}

		allTuns, _ := h.store.ListTunnels()
		for _, t := range allTuns {
			if t.IranServerID != id && t.ForeignServerID != id {
				continue
			}
			tunnelsTotal++
			tun, err := h.store.GetTunnel(t.ID)
			if err != nil {
				continue
			}
			irS, e1 := h.store.GetServerWithSecret(tun.IranServerID)
			frS, e2 := h.store.GetServerWithSecret(tun.ForeignServerID)
			if e1 != nil || e2 != nil {
				logs = append(logs, fmt.Sprintf("Tunnel %s skipped (peer server missing)", tun.Name))
				continue
			}
			ports := parseOpsPorts(tun.Ports)
			if len(ports) == 0 {
				ports = []int{443}
			}
			_, recIPMode := splitTransportIPMode(tun.Transport)
			if recIPMode == "v6" || recIPMode == "6to6" || recIPMode == "v64" || recIPMode == "v46" || tun.Engine == "ip6gre" {
				var wg6 sync.WaitGroup
				var v6I, v6F string
				wg6.Add(2)
				go func() { defer wg6.Done(); v6I = h.probeServerGlobalIPv6(irS) }()
				go func() { defer wg6.Done(); v6F = h.probeServerGlobalIPv6(frS) }()
				wg6.Wait()
				if v6I != "" {
					irS.IPv6 = v6I
				}
				if v6F != "" {
					frS.IPv6 = v6F
				}
			}
			irCmd, frCmd := buildTunnelDeployScripts(tun, irS, frS, ports, h.panelInstanceID())
			var r1, r2 sshclient.Result
			if tunnelNeedsForeignFirst(tun) {
				r2 = h.runOnServer(frS, frCmd, 50*time.Second)
				if r2.Err == nil {
					r1 = h.runOnServer(irS, irCmd, 50*time.Second)
				}
			} else if tunnelNeedsIranFirst(tun) {
				r1 = h.runOnServer(irS, irCmd, 50*time.Second)
				if r1.Err == nil {
					r2 = h.runOnServer(frS, frCmd, 50*time.Second)
				}
			} else {
				var wg sync.WaitGroup
				wg.Add(2)
				go func() { defer wg.Done(); r1 = h.runOnServer(irS, irCmd, 50*time.Second) }()
				go func() { defer wg.Done(); r2 = h.runOnServer(frS, frCmd, 50*time.Second) }()
				wg.Wait()
			}
			if r1.Err == nil && r2.Err == nil {
				_ = h.store.UpdateTunnelStatus(tun.ID, "active", "")
				h.clearTunnelRuntimeState(tun.ID, false)
				h.resetSmartFailoverStreak(tun.ID, irS.ID, frS.ID, tun.Name)
				tunnelsRestored++
				logs = append(logs, fmt.Sprintf("Restored & started tunnel %s (%s ⇄ %s)", tun.Name, irS.Name, frS.Name))
			} else {
				errNote := ""
				if r1.Err != nil {
					errNote += "Iran: " + r1.Err.Error() + " "
				}
				if r2.Err != nil {
					errNote += "Foreign: " + r2.Err.Error()
				}
				_ = h.store.UpdateTunnelStatus(tun.ID, "error", strings.TrimSpace(errNote))
				logs = append(logs, fmt.Sprintf("Tunnel %s partial error: %s", tun.Name, strings.TrimSpace(errNote)))
			}
		}
		if tunnelsTotal == 0 {
			logs = append(logs, "ℹ No previous tunnels were linked to this server.")
		}
	}

	go func() { _, _ = h.probeServer(id) }()
	h.logAudit(r.Header.Get("X-MC-User"), "POST", r.URL.Path, fmt.Sprintf("rebuild recover server %d (re_pair=%v, tunnels=%d/%d)", id, paired, tunnelsRestored, tunnelsTotal))

	summary := "Server recovered & new fingerprint trusted!"
	if paired {
		summary += fmt.Sprintf("Peer v4 active (:%d).", agentPort)
	}
	if req.RestoreTunnels && tunnelsTotal > 0 {
		summary += fmt.Sprintf("Tunnels restored: %d/%d.", tunnelsRestored, tunnelsTotal)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"new_fingerprint":  chk.HostKey,
		"paired":           paired,
		"agent_port":       agentPort,
		"tunnels_restored": tunnelsRestored,
		"tunnels_total":    tunnelsTotal,
		"logs":             logs,
		"message":          summary,
	})
}

const kernelModulesCmd = `
echo "=== Enabling Kernel Tunnel Modules & IP Forwarding ==="
for m in ip_gre ip6_gre vxlan tun; do
  modprobe "$m" 2>/dev/null || true
done
mkdir -p /etc/modules-load.d
printf "ip_gre\nip6_gre\nvxlan\ntun\n" > /etc/modules-load.d/mcontrol.conf
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
V6_UPLINK=$(ip -6 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
mkdir -p /etc/sysctl.d
{
  echo "net.ipv4.ip_forward=1"
  echo "net.ipv6.conf.all.accept_ra=2"
  echo "net.ipv6.conf.default.accept_ra=2"
  [ -n "$V6_UPLINK" ] && echo "net.ipv6.conf.${V6_UPLINK}.accept_ra=2"
  echo "net.ipv6.conf.all.forwarding=1"
} > /etc/sysctl.d/99-mcontrol-ipv6.conf 2>/dev/null || true
[ -n "$V6_UPLINK" ] && sysctl -w "net.ipv6.conf.${V6_UPLINK}.accept_ra=2" >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.all.accept_ra=2 net.ipv6.conf.default.accept_ra=2 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1 || true
echo "Kernel modules & IP forwarding ready."
`

func (h *Handler) handleServerSetupRun(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Action         string `json:"action"`
		Engine         string `json:"engine"`
		Source         string `json:"source"`
		RestartTunnels bool   `json:"restart_tunnels"`
		Engines        []string `json:"engines"`
		RemovePrereqs  bool     `json:"remove_prereqs"`
		RemoveBundles  bool     `json:"remove_bundles"`
		RemoveTunnels  bool     `json:"remove_tunnels"`
		RemovePanels   bool     `json:"remove_panels"`
		RemoveAgent    bool     `json:"remove_agent"`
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
		fail(w, http.StatusBadRequest, "SSH credential or Peer Agent v4.1 is required for Setup")
		return
	}

	srvArch := h.detectServerArch(srv)
	archBundleFile := bundleFileForArch(srvArch)
	st := h.store.GetSettings()
	irBase := strings.TrimRight(strings.TrimSpace(st.IranMirrorURL), "/")
	tsNow := strconv.FormatInt(time.Now().Unix(), 10)
	bundleGH := bundleGHForArch(srvArch)
	bundleIR := ""
	if irBase != "" {
		bundleIR = irBase + "/" + archBundleFile + "?t=" + tsNow
	}
	// Ensure manifest SHA-256 is warm so Master Cache staleness check is accurate
	_ = h.fetchManifestVersionsCached(false)

	src := strings.ToLower(strings.TrimSpace(req.Source))
	if src == "" || src == "auto" {
		if srv.Role == "iran" || strings.EqualFold(strings.TrimSpace(srv.CountryCode), "IR") {
			src = "mirror"
		} else {
			src = "github"
		}
	} else if src != "mirror" && src != "master" && src != "github" {
		src = "github"
	}
	if src == "mirror" && irBase == "" {
		src = "github"
	}
	req.Source = src

	cachedBundlePath := filepath.Join(h.cacheDir(), "bundle", archBundleFile)
	getReadyMasterURL := func() string {
		if fi, serr := os.Stat(cachedBundlePath); serr == nil && !fi.IsDir() && fi.Size() > 1024 {
			return h.masterDistBaseURL(h.createDistToken()) + "/bundle/" + archBundleFile
		}
		return ""
	}
	buildBundleScript := func(isFresh bool, restartTuns bool, primarySrc string, primaryURL string, inlineMasterURL string) string {
		priInsec := "0"
		srcLbl := "GitHub"
		if primarySrc == "mirror" {
			srcLbl = "Iran Mirror"
		} else if primarySrc == "master" {
			priInsec = "1"
			srcLbl = "Master Cache"
		}
		altBlock := ""
		if primarySrc == "mirror" && bundleGH != "" {
			altBlock = fmt.Sprintf(`
if [ "$DL_OK" != "1" ]; then
  echo " Primary (%s) failed (${MC_LAST_DL_ERR:-error}) — trying GitHub fallback..."
  rm -f "$TMPD/bundle.tar.gz"
  if mc_fetch_file %s "$TMPD/bundle.tar.gz" 10 150 0 && tar -tzf "$TMPD/bundle.tar.gz" >/dev/null 2>&1; then
    DL_OK=1
    USED_SRC="github"
  fi
fi`, srcLbl, sshclient.ShQuote(bundleGH))
		} else if primarySrc == "github" && bundleIR != "" {
			altBlock = fmt.Sprintf(`
if [ "$DL_OK" != "1" ]; then
  echo " Primary (%s) failed (${MC_LAST_DL_ERR:-error}) — trying Iran Mirror fallback..."
  rm -f "$TMPD/bundle.tar.gz"
  if mc_fetch_file %s "$TMPD/bundle.tar.gz" 10 150 0 && tar -tzf "$TMPD/bundle.tar.gz" >/dev/null 2>&1; then
    DL_OK=1
    USED_SRC="mirror"
  fi
fi`, srcLbl, sshclient.ShQuote(bundleIR))
		}
		fallbackBlock := ""
		if primarySrc != "master" && inlineMasterURL != "" {
			fallbackBlock = fmt.Sprintf(`
if [ "$DL_OK" != "1" ]; then
  echo " Remote sources failed (${MC_LAST_DL_ERR:-error}) — switching IMMEDIATELY to Master Server Cache..."
  rm -f "$TMPD/bundle.tar.gz"
  if mc_fetch_file %s "$TMPD/bundle.tar.gz" 10 150 1 && tar -tzf "$TMPD/bundle.tar.gz" >/dev/null 2>&1; then
    DL_OK=1
    USED_SRC="master"
  fi
fi`, sshclient.ShQuote(inlineMasterURL))
		}
		wipeBlock := ""
		if isFresh {
			wipeBlock = `
echo "=== Fresh Clean Install: Removing all old tunnel engine binaries (tunnels & existing prerequisites preserved) ==="
for b in bh backhaul rathole paqet realm gost mpulse backpack eztunnel wattun wattun-wprobe xray; do
  rm -f "/usr/local/bin/$b" 2>/dev/null || true
  if [ -f "$TMPD/bin/$b" ] && [ -f "/usr/bin/$b" ]; then
    rm -f "/usr/bin/$b" 2>/dev/null || true
  fi
done`
		}
		restartBlock := ""
		if restartTuns {
			restartBlock = `
echo "=== Restarting active MControl tunnels ==="
RESTARTED=0
for u in /etc/systemd/system/mcontrol-tun-*.service; do
  [ -f "$u" ] || continue
  bn=$(basename "$u")
  if systemctl is-active --quiet "$bn" 2>/dev/null; then
    systemctl restart "$bn" 2>/dev/null && RESTARTED=$((RESTARTED + 1)) || true
  fi
done
echo "Restarted active tunnels: $RESTARTED"`
		}
		return mcArchSelfHealSh + mcFetchFileSh + fmt.Sprintf(`TMPD=$(mktemp -d)
trap 'rm -rf "$TMPD"' EXIT
DL_OK=0
USED_SRC=%s
echo "=== Downloading MControl Static Bundle from %s ==="
if mc_fetch_file %s "$TMPD/bundle.tar.gz" 10 150 %s && tar -tzf "$TMPD/bundle.tar.gz" >/dev/null 2>&1; then
  DL_OK=1
fi
%s
%s
if [ "$DL_OK" != "1" ]; then
  echo "MC_BUNDLE_DL_FAIL: ${MC_LAST_DL_ERR:-download failed}" >&2
  exit 42
fi
tar -xzf "$TMPD/bundle.tar.gz" -C "$TMPD" || { echo "MC_BUNDLE_DL_FAIL: tar extract failed" >&2; exit 42; }
if [ ! -d "$TMPD/bin" ]; then
  echo "MC_BUNDLE_DL_FAIL: bin directory missing" >&2
  exit 42
fi
%s
echo "=== Installing binaries independently (per-binary fault tolerant) ==="
OK_CNT=0
FAIL_CNT=0
OK_LIST=""
FAIL_LIST=""
for f in "$TMPD/bin/"*; do
  [ -f "$f" ] || continue
  bn=$(basename "$f")
  case "$bn" in
    paqet-static)
      continue
      ;;
    jq|iperf3|speedtest|curl|unzip|socat)
      if command -v "$bn" >/dev/null 2>&1; then
        echo "↷ Skipping prerequisite $bn (already installed)"
        continue
      fi
      ;;
  esac
  if [ ! -s "$f" ]; then
    FAIL_CNT=$((FAIL_CNT + 1))
    FAIL_LIST="${FAIL_LIST:+$FAIL_LIST, }$bn(empty)"
    continue
  fi
  if ! mc_elf_arch_ok "$f"; then
    FAIL_CNT=$((FAIL_CNT + 1))
    FAIL_LIST="${FAIL_LIST:+$FAIL_LIST, }$bn(wrong-arch)"
    echo " Skipping $bn (binary format/CPU arch mismatch)"
    continue
  fi
  rm -f "/usr/local/bin/$bn" 2>/dev/null || true
  if install -m 755 "$f" "/usr/local/bin/$bn" 2>/dev/null; then
    OK_CNT=$((OK_CNT + 1))
    OK_LIST="${OK_LIST:+$OK_LIST, }$bn"
  else
    FAIL_CNT=$((FAIL_CNT + 1))
    FAIL_LIST="${FAIL_LIST:+$FAIL_LIST, }$bn(install-err)"
    echo " Failed to install $bn — continuing with remaining binaries..."
  fi
done
if [ -x /usr/local/bin/paqet ]; then
  _PQ_OUT=$(timeout 2 /usr/local/bin/paqet version 2>&1); _PQ_RC=$?
  if [ "$_PQ_RC" -eq 126 ] || [ "$_PQ_RC" -eq 127 ] || printf '%%s\n' "$_PQ_OUT" | grep -qiE 'GLIBC_|cannot open shared object|libpcap|Exec format error'; then
    if ! printf '%%s\n' "$_PQ_OUT" | grep -qi 'GLIBC_'; then
      if command -v apt-get >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive timeout 20 apt-get -o Acquire::ForceIPv4=true -qq update >/dev/null 2>&1 || true
        DEBIAN_FRONTEND=noninteractive timeout 30 apt-get -o Acquire::ForceIPv4=true -qq install -y libpcap0.8 >/dev/null 2>&1 \
          || DEBIAN_FRONTEND=noninteractive timeout 30 apt-get -o Acquire::ForceIPv4=true -qq install -y libpcap0.8t64 >/dev/null 2>&1 || true
      elif command -v dnf >/dev/null 2>&1; then
        timeout 25 dnf install -y -q libpcap >/dev/null 2>&1 || true
      elif command -v yum >/dev/null 2>&1; then
        timeout 25 yum install -y -q libpcap >/dev/null 2>&1 || true
      elif command -v apk >/dev/null 2>&1; then
        timeout 20 apk add --no-cache libpcap >/dev/null 2>&1 || true
      fi
      if ! ldconfig -p 2>/dev/null | grep -q 'libpcap\.so\.0\.8'; then
        for _ld in /usr/lib64 /usr/lib /lib64 /lib /usr/lib/x86_64-linux-gnu /usr/lib/aarch64-linux-gnu; do
          [ -e "$_ld/libpcap.so.1" ] && [ ! -e "$_ld/libpcap.so.0.8" ] && ln -sf libpcap.so.1 "$_ld/libpcap.so.0.8" 2>/dev/null || true
        done
      fi
      ldconfig >/dev/null 2>&1 || true
      _PQ_OUT=$(timeout 2 /usr/local/bin/paqet version 2>&1); _PQ_RC=$?
    fi
    if [ "$_PQ_RC" -eq 126 ] || [ "$_PQ_RC" -eq 127 ] || printf '%%s\n' "$_PQ_OUT" | grep -qiE 'GLIBC_|cannot open shared object|libpcap|Exec format error'; then
      if [ -s "$TMPD/bin/paqet-static" ] && mc_elf_arch_ok "$TMPD/bin/paqet-static"; then
        install -m 755 "$TMPD/bin/paqet-static" /usr/local/bin/paqet 2>/dev/null || true
        mkdir -p /usr/local/etc 2>/dev/null || true
        touch /usr/local/etc/mc-paqet-static 2>/dev/null || true
      fi
    else
      rm -f /usr/local/etc/mc-paqet-static 2>/dev/null || true
    fi
  else
    rm -f /usr/local/etc/mc-paqet-static 2>/dev/null || true
  fi
fi
if [ -x /usr/local/bin/bh ]; then
  ln -sf /usr/local/bin/bh /usr/local/bin/backhaul 2>/dev/null || true
fi
hash -r 2>/dev/null || true
sysctl -w net.ipv6.bindv6only=0 >/dev/null 2>&1 || true
%s
%s
echo "=== Install Summary (source=$USED_SRC): OK=$OK_CNT [$OK_LIST] | Failed=$FAIL_CNT [$FAIL_LIST] ==="
[ "$OK_CNT" -gt 0 ] || { echo "No binaries could be installed" >&2; exit 1; }
`, sshclient.ShQuote(primarySrc), srcLbl, sshclient.ShQuote(primaryURL), priInsec, altBlock, fallbackBlock, wipeBlock, kernelModulesCmd, restartBlock)
	}

	var cmd string
	canAutoMasterFallback := false
	wantMPulseVer := ""
	switch req.Action {
	case "kernel":
		cmd = kernelModulesCmd
	case "fresh", "all", "bundle":
		isFresh := req.Action == "fresh"
		restartTuns := req.RestartTunnels || isFresh
		dlURL := bundleGH
		if req.Source == "mirror" {
			dlURL = bundleIR
		} else if req.Source == "master" {
			if err := h.ensureCachedFileEx(req.Action == "fresh", "bundle/"+archBundleFile, bundleGH, bundleIR); err != nil {
				fail(w, http.StatusBadGateway, "failed to cache bundle on Master: "+err.Error())
				return
			}
			dlURL = h.masterDistBaseURL(h.createDistToken()) + "/bundle/" + archBundleFile
		}
		inlineMaster := ""
		if req.Source != "master" {
			inlineMaster = getReadyMasterURL()
			canAutoMasterFallback = true
		}
		cmd = buildBundleScript(isFresh, restartTuns, req.Source, dlURL, inlineMaster)
	case "engine":
		eng := strings.TrimSpace(req.Engine)
		if eng == "backhaul" {
			eng = "bh"
		}
		validEng := map[string]bool{
			"bh": true, "xray": true, "rathole": true, "paqet": true, "realm": true, "gost": true, "mpulse": true, "backpack": true, "eztunnel": true, "wattun": true,
			"iperf3": true, "speedtest": true, "jq": true, "socat": true,
			"curl": true, "unzip": true, "apt": true,
		}
		if !validEng[eng] {
			fail(w, http.StatusBadRequest, "unsupported component: "+eng)
			return
		}
		if eng == "apt" {
			cmd = `echo "=== APT & System Prerequisites Repair / Update ==="
export DEBIAN_FRONTEND=noninteractive
if command -v apt-get >/dev/null 2>&1; then
  dpkg --configure -a 2>&1 || true
  apt-get -f install -y -qq 2>&1 || true
  apt-get update -qq 2>&1
  apt-get install -y -qq ca-certificates curl unzip jq iproute2 iptables socat 2>&1 || true
  ldconfig -p 2>/dev/null | grep -q 'libssl\.so\.3' || apt-get install -y -qq libssl3 2>&1 || apt-get install -y -qq libssl3t64 2>&1 || true
  apt-get --version | head -n 1
  echo " APT & system prerequisites are ready."
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y -q ca-certificates curl unzip jq iproute iptables socat openssl-libs 2>&1 || true
  dnf --version | head -n 1
  echo " DNF & system prerequisites are ready."
elif command -v yum >/dev/null 2>&1; then
  yum install -y -q ca-certificates curl unzip jq iproute iptables socat openssl-libs 2>&1 || true
  yum --version | head -n 1
  echo " YUM & system prerequisites are ready."
else
  echo "No supported package manager (apt/dnf/yum) found" >&2
  exit 1
fi`
			break
		}
		fallbackCmd := ""
		if eng == "iperf3" || eng == "jq" || eng == "socat" || eng == "curl" || eng == "unzip" {
			fallbackCmd = fmt.Sprintf(` || (command -v apt-get >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq %s) || (command -v dnf >/dev/null 2>&1 && dnf install -y -q %s)`, eng, eng)
		} else if eng == "mpulse" {
			mpBase := defaultMPulseMirrorBase
			if irBase != "" {
				mpBase = irBase + "/mpulse"
			}
			ts := strconv.FormatInt(time.Now().Unix(), 10)
			mpIR := mpBase + "/mpulse-linux-" + srvArch + "?t=" + ts
			mpDef := defaultMPulseMirrorBase + "/mpulse-linux-" + srvArch + "?t=" + ts
			mpGH := "https://github.com/htzserv/MControl/releases/download/bundle-latest/mpulse-linux-" + srvArch
			var fbList []string
			if srv.Role == "iran" || strings.EqualFold(strings.TrimSpace(srv.CountryCode), "IR") {
				fbList = dedupeNonEmpty(mpIR, mpDef, mpGH)
			} else {
				fbList = dedupeNonEmpty(mpGH, mpIR, mpDef)
			}
			qList := make([]string, 0, len(fbList))
			for _, u := range fbList {
				qList = append(qList, sshclient.ShQuote(u))
			}
			fallbackCmd = fmt.Sprintf(` || (MP_T=$(mktemp); trap 'rm -f "$MP_T"' EXIT; MP_FB_OK=0; for _fu in %s; do if mc_fetch_file "$_fu" "$MP_T" 8 25 0 && mc_elf_arch_ok "$MP_T"; then install -m 755 "$MP_T" /usr/local/bin/mpulse.mcnew && mv -f /usr/local/bin/mpulse.mcnew /usr/local/bin/mpulse && MP_FB_OK=1 && break; fi; done; [ "$MP_FB_OK" = "1" ])`, strings.Join(qList, " "))
		} else if eng == "wattun" {
			wtGH := "https://github.com/JohnWatsoon/WatTunnel/releases/latest/download/wattun-linux-" + srvArch
			wtIR := ""
			if irBase != "" {
				wtIR = irBase + "/wattun-linux-" + srvArch
			}
			var wtList []string
			if srv.Role == "iran" || strings.EqualFold(strings.TrimSpace(srv.CountryCode), "IR") {
				wtList = dedupeNonEmpty(wtIR, wtGH)
			} else {
				wtList = dedupeNonEmpty(wtGH, wtIR)
			}
			qList := make([]string, 0, len(wtList))
			for _, u := range wtList {
				qList = append(qList, sshclient.ShQuote(u))
			}
			fallbackCmd = fmt.Sprintf(` || (WT_T=$(mktemp); trap 'rm -f "$WT_T"' EXIT; WT_FB_OK=0; for _fu in %s; do if mc_fetch_file "$_fu" "$WT_T" 8 25 0 && mc_elf_arch_ok "$WT_T"; then install -m 755 "$WT_T" /usr/local/bin/wattun.mcnew && mv -f /usr/local/bin/wattun.mcnew /usr/local/bin/wattun && WT_FB_OK=1 && break; fi; done; [ "$WT_FB_OK" = "1" ])`, strings.Join(qList, " "))
		} else if eng == "backpack" {
			bpBundleGH := "https://github.com/htzserv/MControl/releases/download/bundle-latest/backpack-linux-" + srvArch
			bpTarGH := "https://github.com/AminMGMT/BackPack/releases/latest/download/backpack_linux_" + srvArch + ".tar.gz"
			bpIR := ""
			if irBase != "" {
				bpIR = irBase + "/backpack-linux-" + srvArch
			}
			var rawList []string
			if srv.Role == "iran" || strings.EqualFold(strings.TrimSpace(srv.CountryCode), "IR") {
				rawList = dedupeNonEmpty(bpIR, bpBundleGH)
			} else {
				rawList = dedupeNonEmpty(bpBundleGH, bpIR)
			}
			qList := make([]string, 0, len(rawList))
			for _, u := range rawList {
				qList = append(qList, sshclient.ShQuote(u))
			}
			fallbackCmd = fmt.Sprintf(` || (BP_D=$(mktemp -d); trap 'rm -rf "$BP_D"' EXIT; BP_OK=0; for _fu in %s; do if mc_fetch_file "$_fu" "$BP_D/backpack" 8 25 0 && mc_elf_arch_ok "$BP_D/backpack"; then install -m 755 "$BP_D/backpack" /usr/local/bin/backpack.mcnew && mv -f /usr/local/bin/backpack.mcnew /usr/local/bin/backpack && BP_OK=1 && break; fi; done; if [ "$BP_OK" != "1" ] && mc_fetch_file %s "$BP_D/bp.tgz" 8 40 0 && tar -xzf "$BP_D/bp.tgz" -C "$BP_D" 2>/dev/null; then _bb=$(find "$BP_D" -maxdepth 3 -type f -name 'backpack' | head -n1); if [ -n "$_bb" ] && mc_elf_arch_ok "$_bb"; then install -m 755 "$_bb" /usr/local/bin/backpack.mcnew && mv -f /usr/local/bin/backpack.mcnew /usr/local/bin/backpack && BP_OK=1; fi; fi; [ "$BP_OK" = "1" ])`, strings.Join(qList, " "), sshclient.ShQuote(bpTarGH))
		} else if eng == "eztunnel" {
			ezArch := "x86_64"
			if srvArch == "arm64" {
				ezArch = "aarch64"
			}
			ezBundleGH := "https://github.com/htzserv/MControl/releases/download/bundle-latest/eztunnel-linux-" + srvArch
			ezTarGH := "https://github.com/B3hnamR/EZTunnel/releases/latest/download/eztunnel-linux-" + ezArch + ".tar.gz"
			ezIR := ""
			if irBase != "" {
				ezIR = irBase + "/eztunnel-linux-" + srvArch
			}
			var rawList []string
			if srv.Role == "iran" || strings.EqualFold(strings.TrimSpace(srv.CountryCode), "IR") {
				rawList = dedupeNonEmpty(ezIR, ezBundleGH)
			} else {
				rawList = dedupeNonEmpty(ezBundleGH, ezIR)
			}
			qList := make([]string, 0, len(rawList))
			for _, u := range rawList {
				qList = append(qList, sshclient.ShQuote(u))
			}
			fallbackCmd = fmt.Sprintf(` || (EZ_D=$(mktemp -d); trap 'rm -rf "$EZ_D"' EXIT; EZ_OK=0; for _fu in %s; do if mc_fetch_file "$_fu" "$EZ_D/eztunnel" 8 25 0 && mc_elf_arch_ok "$EZ_D/eztunnel"; then install -m 755 "$EZ_D/eztunnel" /usr/local/bin/eztunnel.mcnew && mv -f /usr/local/bin/eztunnel.mcnew /usr/local/bin/eztunnel && EZ_OK=1 && break; fi; done; if [ "$EZ_OK" != "1" ] && mc_fetch_file %s "$EZ_D/ez.tgz" 8 40 0 && tar -xzf "$EZ_D/ez.tgz" -C "$EZ_D" 2>/dev/null; then _eb=$(find "$EZ_D" -maxdepth 4 -type f -name 'eztunnel' | head -n1); if [ -n "$_eb" ] && mc_elf_arch_ok "$_eb"; then install -m 755 "$_eb" /usr/local/bin/eztunnel.mcnew && mv -f /usr/local/bin/eztunnel.mcnew /usr/local/bin/eztunnel && EZ_OK=1; fi; fi; [ "$EZ_OK" = "1" ])`, strings.Join(qList, " "), sshclient.ShQuote(ezTarGH))
		} else if eng == "paqet" {
			pqBundleGH := "https://github.com/htzserv/MControl/releases/download/bundle-latest/paqet-linux-" + srvArch
			pqIR := ""
			if irBase != "" {
				pqIR = irBase + "/paqet-linux-" + srvArch
			}
			var rawList []string
			if srv.Role == "iran" || strings.EqualFold(strings.TrimSpace(srv.CountryCode), "IR") {
				rawList = dedupeNonEmpty(pqIR, pqBundleGH)
			} else {
				rawList = dedupeNonEmpty(pqBundleGH, pqIR)
			}
			qList := make([]string, 0, len(rawList))
			for _, u := range rawList {
				qList = append(qList, sshclient.ShQuote(u))
			}
			pqApi := "https://api.github.com/repos/behzadea12/Paqet-Tunnel-Manager/releases/latest"
			fallbackCmd = fmt.Sprintf(` || (PQ_D=$(mktemp -d); trap 'rm -rf "$PQ_D"' EXIT; PQ_OK=0; for _fu in %s; do if mc_fetch_file "$_fu" "$PQ_D/paqet" 8 25 0 && mc_elf_arch_ok "$PQ_D/paqet"; then install -m 755 "$PQ_D/paqet" /usr/local/bin/paqet.mcnew && mv -f /usr/local/bin/paqet.mcnew /usr/local/bin/paqet && PQ_OK=1 && break; fi; done; if [ "$PQ_OK" != "1" ]; then _pqu=$(curl -fsSL --connect-timeout 8 --max-time 15 %s 2>/dev/null | grep -oE 'https://[^"]+paqet-linux-%s[^"]*\.tar\.gz' | head -n1 || true); if [ -n "$_pqu" ] && mc_fetch_file "$_pqu" "$PQ_D/pq.tgz" 8 45 0 && tar -xzf "$PQ_D/pq.tgz" -C "$PQ_D" 2>/dev/null; then _pb=$(find "$PQ_D" -maxdepth 3 -type f -name 'paqet*' ! -name '*.tar.gz' ! -name '*.tgz' ! -name 'SHA256SUMS*' | head -n1); if [ -n "$_pb" ] && mc_elf_arch_ok "$_pb"; then install -m 755 "$_pb" /usr/local/bin/paqet.mcnew && mv -f /usr/local/bin/paqet.mcnew /usr/local/bin/paqet && PQ_OK=1; fi; fi; fi; [ "$PQ_OK" = "1" ])`, strings.Join(qList, " "), sshclient.ShQuote(pqApi), srvArch)
		}
		if req.Source == "master" {
			if eng == "mpulse" {
				_, _ = h.ensureMPulseCachedOnMaster(srvArch)
			}
			relArch := "engines/" + eng + "-" + srvArch
			relLegacy := "engines/" + eng
			chosenRel := ""
			if fi, serr := os.Stat(filepath.Join(h.cacheDir(), filepath.FromSlash(relArch))); serr == nil && !fi.IsDir() && fi.Size() > 16 {
				chosenRel = relArch
			} else if srvArch == "amd64" {
				if fi, serr := os.Stat(filepath.Join(h.cacheDir(), filepath.FromSlash(relLegacy))); serr == nil && !fi.IsDir() && fi.Size() > 16 {
					chosenRel = relLegacy
				}
			}
			if chosenRel != "" {
				dlURL := h.masterDistBaseURL(h.createDistToken()) + "/" + chosenRel
				cmd = mcArchSelfHealSh + mcFetchFileSh + fmt.Sprintf(`TMPF=$(mktemp); trap 'rm -f "$TMPF"' EXIT; mc_fetch_file %[1]s "$TMPF" 8 45 1 && mc_elf_arch_ok "$TMPF" && install -m 755 "$TMPF" /usr/local/bin/%[2]s && echo "%[2]s installed from Master Cache."`, sshclient.ShQuote(dlURL), eng)
				if eng == "bh" {
					cmd += ` && ln -sf /usr/local/bin/bh /usr/local/bin/backhaul`
				}
			}
			if cmd == "" {
				if err := h.ensureCachedFile("bundle/"+archBundleFile, bundleGH, bundleIR); err != nil {
					fail(w, http.StatusBadGateway, "failed to cache bundle on Master: "+err.Error())
					return
				}
				dlURL := h.masterDistBaseURL(h.createDistToken()) + "/bundle/" + archBundleFile
				cmd = mcArchSelfHealSh + mcFetchFileSh + fmt.Sprintf(`TMPD=$(mktemp -d); trap 'rm -rf "$TMPD"' EXIT; mc_fetch_file %s "$TMPD/b.tar.gz" 8 60 1 && tar -xzf "$TMPD/b.tar.gz" -C "$TMPD" && ( [ -s "$TMPD/bin/%s" ] && mc_elf_arch_ok "$TMPD/bin/%s" && { rm -f /usr/local/bin/%s 2>/dev/null || true; install -m 755 "$TMPD/bin/%s" /usr/local/bin/%s; } )%s && { [ "%s" = "bh" ] && ln -sf /usr/local/bin/bh /usr/local/bin/backhaul || true; echo "%s updated cleanly (%s)."; }`, sshclient.ShQuote(dlURL), eng, eng, eng, eng, eng, fallbackCmd, eng, eng, srvArch)
			}
		} else if eng == "mpulse" {
			mpBase := defaultMPulseMirrorBase
			if irBase != "" {
				mpBase = irBase + "/mpulse"
			}
			liveMPVer, mpPreferMirror := h.probeMPulseSources(irBase)
			wantMPulseVer = liveMPVer
			ts := strconv.FormatInt(time.Now().Unix(), 10)
			mpLiveURL := mpBase + "/mpulse-linux-" + srvArch + "?t=" + ts
			mpDefURL := defaultMPulseMirrorBase + "/mpulse-linux-" + srvArch + "?t=" + ts
			mpGHURL := "https://github.com/htzserv/MControl/releases/download/bundle-latest/mpulse-linux-" + srvArch
			canAutoMasterFallback = true

			var mpURLs, bundleURLs []string
			if req.Source == "mirror" || mpPreferMirror {
				mpURLs = dedupeNonEmpty(mpLiveURL, mpDefURL, mpGHURL)
				bundleURLs = dedupeNonEmpty(bundleIR, bundleGH)
			} else {
				mpURLs = dedupeNonEmpty(mpGHURL, mpLiveURL, mpDefURL)
				bundleURLs = dedupeNonEmpty(bundleGH, bundleIR)
			}
			qMP := make([]string, 0, len(mpURLs))
			for _, u := range mpURLs {
				qMP = append(qMP, sshclient.ShQuote(u))
			}
			qBundles := make([]string, 0, len(bundleURLs))
			for _, u := range bundleURLs {
				qBundles = append(qBundles, sshclient.ShQuote(u))
			}
			cmd = mcArchSelfHealSh + mcFetchFileSh + fmt.Sprintf(`TMPD=$(mktemp -d); trap 'rm -rf "$TMPD"' EXIT
WANT_VER=%s
mc_ver_ge() {
  [ -z "$2" ] && return 0
  [ -z "$1" ] && return 1
  awk -v a="$1" -v b="$2" 'BEGIN{gsub(/^[vV]/,"",a); gsub(/^[vV]/,"",b); split(a,pa,"."); split(b,pb,"."); for(i=1;i<=4;i++){va=int(pa[i]); vb=int(pb[i]); if(va>vb) exit 0; if(va<vb) exit 1} exit 0}'
}
MP_OK=0
for _u in %s; do
  if mc_fetch_file "$_u" "$TMPD/mpulse" 8 25 0 && mc_elf_arch_ok "$TMPD/mpulse"; then
    chmod +x "$TMPD/mpulse" 2>/dev/null || true
    _gv=$(timeout 2 "$TMPD/mpulse" --version 2>&1 | head -n 1 | grep -oE 'v?[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1 || true)
    if mc_ver_ge "$_gv" "$WANT_VER"; then
      install -m 755 "$TMPD/mpulse" /usr/local/bin/mpulse.mcnew && mv -f /usr/local/bin/mpulse.mcnew /usr/local/bin/mpulse && MP_OK=1 && break
    else
      cp -f "$TMPD/mpulse" "$TMPD/mpulse.stale" 2>/dev/null || true
    fi
  fi
done
if [ "$MP_OK" != "1" ]; then
  for _bu in %s; do
    if mc_fetch_file "$_bu" "$TMPD/b.tar.gz" 8 60 0 && tar -xzf "$TMPD/b.tar.gz" -C "$TMPD" 2>/dev/null && [ -s "$TMPD/bin/mpulse" ] && mc_elf_arch_ok "$TMPD/bin/mpulse"; then
      chmod +x "$TMPD/bin/mpulse" 2>/dev/null || true
      _gv=$(timeout 2 "$TMPD/bin/mpulse" --version 2>&1 | head -n 1 | grep -oE 'v?[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1 || true)
      if mc_ver_ge "$_gv" "$WANT_VER"; then
        install -m 755 "$TMPD/bin/mpulse" /usr/local/bin/mpulse.mcnew && mv -f /usr/local/bin/mpulse.mcnew /usr/local/bin/mpulse && MP_OK=1 && break
      fi
    fi
  done
fi
if [ "$MP_OK" != "1" ]; then
  if [ -n "$WANT_VER" ] && [ -s "$TMPD/mpulse.stale" ]; then
    echo "Remote mirrors only served stale MPulse (< v${WANT_VER}); requesting Master Direct Push..." >&2
    exit 1
  fi
  echo "MPulse download failed on arch=$(uname -m): ${MC_LAST_DL_ERR:-tried GitHub + Iran Mirror + Bundle}" >&2
  exit 1
fi
/usr/local/bin/mpulse --version 2>&1 || true
echo "mpulse updated cleanly (%s)."`, sshclient.ShQuote(liveMPVer), strings.Join(qMP, " "), strings.Join(qBundles, " "), srvArch)
		} else {
			var bundleURLs []string
			if req.Source == "mirror" {
				bundleURLs = dedupeNonEmpty(bundleIR, bundleGH)
			} else {
				bundleURLs = dedupeNonEmpty(bundleGH, bundleIR)
			}
			qBundles := make([]string, 0, len(bundleURLs))
			for _, u := range bundleURLs {
				qBundles = append(qBundles, sshclient.ShQuote(u))
			}
			inlineMaster := getReadyMasterURL()
			canAutoMasterFallback = true
			masterFb := ""
			if inlineMaster != "" {
				masterFb = fmt.Sprintf(`if [ "$B_OK" != "1" ]; then echo " Falling back to Master Cache..."; mc_fetch_file %s "$TMPD/b.tar.gz" 8 60 1 && tar -tzf "$TMPD/b.tar.gz" >/dev/null 2>&1 && B_OK=1; fi`, sshclient.ShQuote(inlineMaster))
			}
			cmd = mcArchSelfHealSh + mcFetchFileSh + fmt.Sprintf(`TMPD=$(mktemp -d); trap 'rm -rf "$TMPD"' EXIT
B_OK=0
for _bu in %s; do
  if mc_fetch_file "$_bu" "$TMPD/b.tar.gz" 8 60 0 && tar -tzf "$TMPD/b.tar.gz" >/dev/null 2>&1; then
    B_OK=1
    break
  fi
done
%s
[ "$B_OK" = "1" ] && tar -xzf "$TMPD/b.tar.gz" -C "$TMPD" && ( [ -s "$TMPD/bin/%s" ] && mc_elf_arch_ok "$TMPD/bin/%s" && { rm -f /usr/local/bin/%s 2>/dev/null || true; install -m 755 "$TMPD/bin/%s" /usr/local/bin/%s; } )%s && { [ "%s" = "bh" ] && ln -sf /usr/local/bin/bh /usr/local/bin/backhaul || true; echo "%s updated cleanly (%s)."; }`, strings.Join(qBundles, " "), masterFb, eng, eng, eng, eng, eng, fallbackCmd, eng, eng, srvArch)
		}
		if eng == "paqet" && cmd != "" {
			pqStatGH := "https://github.com/htzserv/MControl/releases/download/bundle-latest/paqet-static-linux-" + srvArch
			pqStatIR := ""
			if irBase != "" {
				pqStatIR = irBase + "/paqet-static-linux-" + srvArch + "?t=" + strconv.FormatInt(time.Now().Unix(), 10)
			}
			var sList []string
			if req.Source == "mirror" || srv.Role == "iran" || strings.EqualFold(strings.TrimSpace(srv.CountryCode), "IR") {
				sList = dedupeNonEmpty(pqStatIR, pqStatGH)
			} else {
				sList = dedupeNonEmpty(pqStatGH, pqStatIR)
			}
			qStat := make([]string, 0, len(sList))
			for _, u := range sList {
				qStat = append(qStat, sshclient.ShQuote(u))
			}
			cmd += fmt.Sprintf(`
if [ -x /usr/local/bin/paqet ]; then
  _PQ_OUT=$(timeout 2 /usr/local/bin/paqet version 2>&1); _PQ_RC=$?
  _PQ_BAD=0
  if [ "$_PQ_RC" -eq 126 ] || [ "$_PQ_RC" -eq 127 ] || printf '%%s\n' "$_PQ_OUT" | grep -qiE 'GLIBC_|cannot open shared object|libpcap|Exec format error'; then _PQ_BAD=1; fi
  if [ "$_PQ_BAD" = "1" ] && ! printf '%%s\n' "$_PQ_OUT" | grep -qi 'GLIBC_'; then
    if command -v apt-get >/dev/null 2>&1; then
      DEBIAN_FRONTEND=noninteractive timeout 20 apt-get -o Acquire::ForceIPv4=true -qq update >/dev/null 2>&1 || true
      DEBIAN_FRONTEND=noninteractive timeout 30 apt-get -o Acquire::ForceIPv4=true -qq install -y libpcap0.8 >/dev/null 2>&1 \
        || DEBIAN_FRONTEND=noninteractive timeout 30 apt-get -o Acquire::ForceIPv4=true -qq install -y libpcap0.8t64 >/dev/null 2>&1 || true
    elif command -v dnf >/dev/null 2>&1; then
      timeout 25 dnf install -y -q libpcap >/dev/null 2>&1 || true
    elif command -v yum >/dev/null 2>&1; then
      timeout 25 yum install -y -q libpcap >/dev/null 2>&1 || true
    elif command -v apk >/dev/null 2>&1; then
      timeout 20 apk add --no-cache libpcap >/dev/null 2>&1 || true
    fi
    if ! ldconfig -p 2>/dev/null | grep -q 'libpcap\.so\.0\.8'; then
      for _ld in /usr/lib64 /usr/lib /lib64 /lib /usr/lib/x86_64-linux-gnu /usr/lib/aarch64-linux-gnu; do
        [ -e "$_ld/libpcap.so.1" ] && [ ! -e "$_ld/libpcap.so.0.8" ] && ln -sf libpcap.so.1 "$_ld/libpcap.so.0.8" 2>/dev/null || true
      done
    fi
    ldconfig >/dev/null 2>&1 || true
    _PQ_OUT=$(timeout 2 /usr/local/bin/paqet version 2>&1); _PQ_RC=$?
    _PQ_BAD=0
    if [ "$_PQ_RC" -eq 126 ] || [ "$_PQ_RC" -eq 127 ] || printf '%%s\n' "$_PQ_OUT" | grep -qiE 'GLIBC_|cannot open shared object|libpcap|Exec format error'; then _PQ_BAD=1; fi
  fi
  if [ "$_PQ_BAD" = "1" ]; then
    _PQ_ST_OK=0
    _PQF=$(mktemp -d)
    for _su in %s; do
      if mc_fetch_file "$_su" "$_PQF/paqet-static" 8 30 0 && mc_elf_arch_ok "$_PQF/paqet-static"; then
        install -m 755 "$_PQF/paqet-static" /usr/local/bin/paqet.mcnew 2>/dev/null && mv -f /usr/local/bin/paqet.mcnew /usr/local/bin/paqet 2>/dev/null && _PQ_ST_OK=1 && break
      fi
    done
    if [ "$_PQ_ST_OK" != "1" ]; then
      _PQFU=$(curl -fsSL --connect-timeout 10 --max-time 15 "https://api.github.com/repos/hanselime/paqet/releases/latest" 2>/dev/null | grep -oE 'https://[^"]+paqet-linux-%s[^"]*\.tar\.gz' | head -n1 || true)
      [ -z "$_PQFU" ] && _PQFU="https://github.com/hanselime/paqet/releases/download/v1.0.0-alpha.22/paqet-linux-%s-v1.0.0-alpha.22.tar.gz"
      if mc_fetch_file "$_PQFU" "$_PQF/pq.tgz" 10 45 0 && tar -xzf "$_PQF/pq.tgz" -C "$_PQF" 2>/dev/null; then
        _PQFB=$(find "$_PQF" -maxdepth 3 -type f -name 'paqet*' ! -name '*.tar.gz' ! -name '*.tgz' ! -name 'SHA256SUMS*' | head -n1)
        if [ -n "$_PQFB" ] && mc_elf_arch_ok "$_PQFB"; then
          install -m 755 "$_PQFB" /usr/local/bin/paqet.mcnew 2>/dev/null && mv -f /usr/local/bin/paqet.mcnew /usr/local/bin/paqet 2>/dev/null && _PQ_ST_OK=1
        fi
      fi
    fi
    rm -rf "$_PQF"
    if [ "$_PQ_ST_OK" = "1" ]; then
      mkdir -p /usr/local/etc 2>/dev/null || true
      touch /usr/local/etc/mc-paqet-static 2>/dev/null || true
    fi
  else
    rm -f /usr/local/etc/mc-paqet-static 2>/dev/null || true
  fi
fi`, strings.Join(qStat, " "), srvArch, srvArch)
		}
	case "uninstall_engine":
		eng := strings.TrimSpace(req.Engine)
		if eng == "backhaul" {
			eng = "bh"
		}
		validEng := map[string]bool{
			"bh": true, "xray": true, "rathole": true, "paqet": true, "realm": true, "gost": true, "mpulse": true, "backpack": true, "eztunnel": true, "wattun": true,
			"iperf3": true, "speedtest": true, "jq": true, "socat": true,
		}
		if !validEng[eng] {
			fail(w, http.StatusBadRequest, "unsupported component: "+eng)
			return
		}
		extraRm := ""
		if eng == "bh" {
			extraRm = `rm -f /usr/local/bin/backhaul /usr/bin/backhaul 2>/dev/null || true;`
		} else if eng == "paqet" {
			extraRm = `rm -f /usr/local/etc/mc-paqet-static 2>/dev/null || true;`
		}
		usrBinRm := ""
		if eng == "bh" || eng == "xray" || eng == "rathole" || eng == "paqet" || eng == "realm" || eng == "gost" || eng == "mpulse" || eng == "backpack" || eng == "eztunnel" || eng == "wattun" || eng == "speedtest" {
			usrBinRm = fmt.Sprintf(`rm -f /usr/bin/%s 2>/dev/null || true;`, eng)
		}
		cmd = fmt.Sprintf(`echo "=== Uninstalling %[1]s ==="
rm -f /usr/local/bin/%[1]s 2>/dev/null || true
%[2]s
%[3]s
hash -r 2>/dev/null || true
echo " %[1]s removed cleanly."`, eng, usrBinRm, extraRm)

	case "uninstall_cores":
		allowedCores := map[string]bool{
			"bh": true, "backhaul": true, "xray": true, "rathole": true, "paqet": true, "realm": true, "gost": true, "mpulse": true, "backpack": true, "eztunnel": true, "wattun": true,
		}
		var targets []string
		seenT := map[string]bool{}
		addT := func(b string) {
			if b != "" && !seenT[b] {
				seenT[b] = true
				targets = append(targets, b)
			}
		}
		if len(req.Engines) == 0 {
			for _, b := range []string{"bh", "backhaul", "xray", "rathole", "paqet", "realm", "gost", "mpulse", "backpack", "eztunnel", "wattun"} {
				addT(b)
			}
		} else {
			for _, rawE := range req.Engines {
				e := strings.ToLower(strings.TrimSpace(rawE))
				if !allowedCores[e] {
					continue
				}
				if e == "backhaul" || e == "bh" {
					addT("bh")
					addT("backhaul")
				} else {
					addT(e)
				}
			}
		}
		if req.RemovePrereqs {
			for _, b := range []string{"jq", "iperf3", "speedtest", "socat", "gost"} {
				addT(b)
			}
		}
		if len(targets) == 0 {
			fail(w, http.StatusBadRequest, "no valid cores selected for removal")
			return
		}
		var sb strings.Builder
		sb.WriteString(`echo "=== Removing selected core binaries (tunnels & configs preserved) ==="` + "\n")
		for _, b := range targets {
			fmt.Fprintf(&sb, "rm -f /usr/local/bin/%[1]s 2>/dev/null || true\n", b)
			if b == "bh" || b == "backhaul" || b == "xray" || b == "rathole" || b == "paqet" || b == "realm" || b == "gost" || b == "mpulse" || b == "backpack" || b == "eztunnel" || b == "wattun" || b == "speedtest" {
				fmt.Fprintf(&sb, "rm -f /usr/bin/%[1]s 2>/dev/null || true\n", b)
			}
		}
		sb.WriteString("hash -r 2>/dev/null || true\n")
		fmt.Fprintf(&sb, `echo " Removed selected cores (%s). All tunnels, systemd units & firewall rules were preserved."`+"\n", strings.Join(targets, ", "))
		cmd = sb.String()

	case "uninstall_bundles":
		cmd = `echo "=== Removing all static bundles, tunnel engines & prerequisites ==="
for b in bh backhaul xray rathole paqet realm iperf3 speedtest jq socat gost mpulse backpack eztunnel wattun wattun-wprobe; do
  rm -f "/usr/local/bin/$b" 2>/dev/null || true
done
for b in bh backhaul xray rathole paqet realm gost mpulse backpack eztunnel wattun wattun-wprobe speedtest; do
  rm -f "/usr/bin/$b" 2>/dev/null || true
done
rm -f /etc/modules-load.d/mcontrol.conf 2>/dev/null || true
hash -r 2>/dev/null || true
echo " All bundles & engines removed cleanly."`

	case "uninstall_tunnels":
		cmd = `echo "=== Stopping & removing all tunnels, virtual interfaces & firewall rules ==="
for svc in /etc/systemd/system/mcontrol-tun-*.service /etc/systemd/system/backhaul*.service /etc/systemd/system/rathole*.service /etc/systemd/system/paqet*.service /etc/systemd/system/realm*.service /etc/systemd/system/gost*.service /etc/systemd/system/mpulse*.service /etc/systemd/system/backpack*.service /etc/systemd/system/eztunnel*.service /etc/systemd/system/wattun*.service; do
  [ -e "$svc" ] || continue
  bn=$(basename "$svc")
  systemctl disable --now "$bn" >/dev/null 2>&1 || true
  rm -f "$svc" 2>/dev/null || true
done
rm -rf /etc/mcontrol/tunnels /tmp/mc-bench-* /run/mc_bench_sink.pid /run/mc_bench_fw.list /run/backpack/mcontrol-tun-*.sock /run/mcontrol-ez-*.sock 2>/dev/null || true
for ifc in $(ip -o link show 2>/dev/null | awk -F': ' '{sub(/@.*/,"",$2); name=$2; if(name ~ /^(gre0|gretap0|erspan0|ip6tnl0|ip6gre0|tunl0|sit0|lo)$/) next; if(name ~ /^(mctun[0-9]+|mcvip[0-9]+|sit_mctun[0-9]+|mcb[a-z0-9]+|sit_mcb[a-z0-9]+|wg_mc[0-9]+|mpl3_[0-9a-f]+|mpmsh_[0-9a-f]+|mps6_[0-9a-f]+|mpip_[0-9a-f]+|bp[0-9]+|bpawg[0-9]+|bpk[0-9]+|ez[0-9]+|gre[1-9][0-9]*|gre_[a-zA-Z0-9_-]+|ipip[1-9][0-9]*|ipip_[a-zA-Z0-9_-]+|sit_[a-zA-Z0-9_-]+|vxlan[0-9]*|vxlan_[a-zA-Z0-9_-]+)$/) print name}'); do
  ip link del "$ifc" >/dev/null 2>&1 || true
  ip tunnel del "$ifc" >/dev/null 2>&1 || true
  ip -6 tunnel del "$ifc" >/dev/null 2>&1 || true
done
ip xfrm policy flush 2>/dev/null || true
ip xfrm state flush 2>/dev/null || true
for tbl in nat raw mangle filter; do
  for ipt in iptables ip6tables; do
    command -v "$ipt" >/dev/null 2>&1 || continue
    if "$ipt"-save -t "$tbl" 2>/dev/null | grep -qE 'mc_tun_|mc_bench_|mpulse_|mc_pt_|mc_spd_'; then
      "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE 'mc_tun_|mc_bench_|mpulse_|mc_pt_|mc_spd_' | "$ipt"-restore -c -w 5 -T "$tbl" 2>/dev/null || true
    fi
  done
done
if command -v nft >/dev/null 2>&1; then
  nft delete table inet mcontrol_guard >/dev/null 2>&1 || true
  nft -a list ruleset 2>/dev/null | awk '
    /^table / { fam=$2; tbl=$3 }
    /^[[:space:]]+chain / { ch=$2 }
    /mc_bench_|mc_tun_|mpulse_|mc_pt_|mc_spd_/ && /# handle [0-9]+/ {
      for(i=1;i<=NF;i++) if($i=="handle") { print fam, tbl, ch, $(i+1); break }
    }
  ' | while read -r fam tbl ch hdl; do
    [ -n "$hdl" ] && nft delete rule "$fam" "$tbl" "$ch" handle "$hdl" 2>/dev/null || true
  done
fi
ip route flush cache 2>/dev/null || true
systemctl daemon-reload >/dev/null 2>&1 || true
echo " All tunnel interfaces & rules removed cleanly (agents, binaries, panels & sysctl preserved)."`

	case "uninstall_all":
		// Default to bundles + tunnels if nothing was specified
		if !req.RemoveBundles && !req.RemoveTunnels && !req.RemovePanels && !req.RemoveAgent {
			req.RemoveBundles = true
			req.RemoveTunnels = true
		}
		var sb strings.Builder
		sb.WriteString(`echo "=== Starting Server Clean Reset (Server Remains in MControl Panel) ==="` + "\n")
		if req.RemoveTunnels {
			sb.WriteString(`echo ">>> [1] Stopping & wiping all MControl / legacy tunnels & firewall rules..."
for svc in /etc/systemd/system/mcontrol-tun-*.service /etc/systemd/system/backhaul*.service /etc/systemd/system/rathole*.service /etc/systemd/system/paqet*.service /etc/systemd/system/realm*.service /etc/systemd/system/gost*.service /etc/systemd/system/mpulse*.service /etc/systemd/system/backpack*.service /etc/systemd/system/eztunnel*.service /etc/systemd/system/wattun*.service; do
  [ -e "$svc" ] || continue
  bn=$(basename "$svc")
  systemctl disable --now "$bn" >/dev/null 2>&1 || true
  rm -f "$svc" 2>/dev/null || true
done
rm -rf /etc/mcontrol/tunnels /tmp/mc-bench-* /run/mc_bench_sink.pid /run/mc_bench_fw.list /run/backpack/mcontrol-tun-*.sock /run/mcontrol-ez-*.sock 2>/dev/null || true
for ifc in $(ip -o link show 2>/dev/null | awk -F': ' '{sub(/@.*/,"",$2); if($2 ~ /^(mctun[0-9]+|mcvip[0-9]+|sit_mctun[0-9]+|mcb[a-z0-9]+|sit_mcb[a-z0-9]+|wg_mc[0-9]+|mpl3_[0-9a-f]+|mpmsh_[0-9a-f]+|mps6_[0-9a-f]+|mpip_[0-9a-f]+|bp[0-9]+|bpawg[0-9]+|bpk[0-9]+|ez[0-9]+)$/) print $2}'); do
  ip link del "$ifc" >/dev/null 2>&1 || true
  ip tunnel del "$ifc" >/dev/null 2>&1 || true
  ip -6 tunnel del "$ifc" >/dev/null 2>&1 || true
done
ip xfrm policy flush 2>/dev/null || true
ip xfrm state flush 2>/dev/null || true
for tbl in nat raw mangle filter; do
  for ipt in iptables ip6tables; do
    command -v "$ipt" >/dev/null 2>&1 || continue
    if "$ipt"-save -t "$tbl" 2>/dev/null | grep -qE 'mc_tun_|mc_bench_|mpulse_'; then
      "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE 'mc_tun_|mc_bench_|mpulse_' | "$ipt"-restore -c -w 5 -T "$tbl" 2>/dev/null || true
    fi
  done
done
if command -v nft >/dev/null 2>&1; then
  nft delete table inet mcontrol_guard >/dev/null 2>&1 || true
  nft -a list ruleset 2>/dev/null | awk '
    /^table / { fam=$2; tbl=$3 }
    /^[[:space:]]+chain / { ch=$2 }
    /mc_bench_|mc_tun_|mpulse_/ && /# handle [0-9]+/ {
      for(i=1;i<=NF;i++) if($i=="handle") { print fam, tbl, ch, $(i+1); break }
    }
  ' | while read -r fam tbl ch hdl; do
    [ -n "$hdl" ] && nft delete rule "$fam" "$tbl" "$ch" handle "$hdl" 2>/dev/null || true
  done
fi
pkill -9 -x bh >/dev/null 2>&1 || true
pkill -9 -x backhaul >/dev/null 2>&1 || true
pkill -9 -x rathole >/dev/null 2>&1 || true
pkill -9 -x paqet >/dev/null 2>&1 || true
pkill -9 -x realm >/dev/null 2>&1 || true
pkill -9 -x gost >/dev/null 2>&1 || true
pkill -9 -x mpulse >/dev/null 2>&1 || true
pkill -9 -x backpack >/dev/null 2>&1 || true
pkill -9 -x eztunnel >/dev/null 2>&1 || true
pkill -9 -x wattun >/dev/null 2>&1 || true
echo " Tunnels, processes, occupied ports & firewall rules wiped."
`)
		}
		if req.RemovePanels {
			sb.WriteString(`echo ">>> [2] Uninstalling installed panels (3x-ui / x-ui, Marzban, S-UI)..."
# 3x-ui / x-ui
if [ -f /etc/systemd/system/x-ui.service ] || [ -d /usr/local/x-ui ] || [ -d /etc/x-ui ]; then
  systemctl disable --now x-ui.service >/dev/null 2>&1 || true
  rm -rf /etc/systemd/system/x-ui.service /usr/local/x-ui /etc/x-ui /usr/bin/x-ui /usr/local/bin/x-ui 2>/dev/null || true
  echo "  • Removed 3x-ui / x-ui"
fi
# S-UI
if [ -f /etc/systemd/system/s-ui.service ] || [ -d /usr/local/s-ui ]; then
  systemctl disable --now s-ui.service >/dev/null 2>&1 || true
  rm -rf /etc/systemd/system/s-ui.service /usr/local/s-ui /usr/bin/s-ui /usr/local/bin/s-ui 2>/dev/null || true
  echo "  • Removed S-UI"
fi
# Marzban
if [ -d /opt/marzban ] || command -v marzban >/dev/null 2>&1; then
  if [ -f /opt/marzban/docker-compose.yml ] && command -v docker >/dev/null 2>&1; then
    (cd /opt/marzban && docker compose down --remove-orphans >/dev/null 2>&1) || true
  fi
  rm -rf /opt/marzban /var/lib/marzban /usr/local/bin/marzban 2>/dev/null || true
  echo "  • Removed Marzban"
fi
echo " Panels cleanup complete."
`)
		}
		if req.RemoveBundles {
			sb.WriteString(`echo ">>> [3] Removing all static bundles, tunnel engines & prerequisites..."
for b in bh backhaul xray rathole paqet realm iperf3 speedtest jq socat gost mpulse backpack eztunnel wattun wattun-wprobe; do
  rm -f "/usr/local/bin/$b" 2>/dev/null || true
done
for b in bh backhaul xray rathole paqet realm gost mpulse backpack eztunnel wattun wattun-wprobe speedtest; do
  rm -f "/usr/bin/$b" 2>/dev/null || true
done
rm -f /etc/modules-load.d/mcontrol.conf 2>/dev/null || true
hash -r 2>/dev/null || true
echo " Bundles & engines removed."
`)
		}
		sb.WriteString("ip route flush cache 2>/dev/null || true\nsystemctl daemon-reload >/dev/null 2>&1 || true\n")
		if req.RemoveAgent {
			sb.WriteString(`echo ">>> [4] Scheduling MControl Peer Agent removal (background)..."
AG_RM='sleep 1; for svc in /etc/systemd/system/mcontrol-agent*.service; do [ -e "$svc" ] || continue; systemctl disable --now "$(basename "$svc")" >/dev/null 2>&1 || true; rm -f "$svc"; done; rm -rf /etc/mcontrol-agent /usr/local/bin/mcontrol-agent /usr/local/bin/mcontrol-agent.py; systemctl daemon-reload >/dev/null 2>&1 || true'
if command -v systemd-run >/dev/null 2>&1; then
  systemd-run --no-block --unit="mc-agent-rm-$$" /bin/bash -c "$AG_RM" >/dev/null 2>&1 || (nohup bash -c "$AG_RM" >/dev/null 2>&1 &)
else
  nohup bash -c "$AG_RM" >/dev/null 2>&1 &
fi
echo " Peer Agent uninstall queued (server switched to SSH mode)."
`)
		}
		sb.WriteString(`echo "=== Clean Uninstall Complete! Server is ready for fresh setup from 0. ==="` + "\n")
		cmd = sb.String()

	default:
		fail(w, http.StatusBadRequest, "unsupported setup action")
		return
	}

	log.Printf("setup action=%s engine=%s source=%s on server %d by %s", req.Action, req.Engine, req.Source, id, r.Header.Get("X-MC-User"))
	res := h.runOnServer(srv, cmd, 120*time.Second)
	mpStaleOnRemote := false
	if res.Err == nil && wantMPulseVer != "" && req.Action == "engine" && strings.EqualFold(strings.TrimSpace(req.Engine), "mpulse") {
		if gotV := extractMPulseSemver(res.Output); gotV != "" && version.Compare(gotV, wantMPulseVer) < 0 {
			mpStaleOnRemote = true
			log.Printf("setup mpulse on server %d installed stale v%s (< live v%s) — triggering Master Direct Push", id, gotV, wantMPulseVer)
		}
	}
	if (res.Err != nil || mpStaleOnRemote) && canAutoMasterFallback && req.Source != "master" {
		log.Printf("setup primary source=%s failed on server %d (%v) — falling back immediately to Master Cache / Direct Push", req.Source, id, res.Err)
		if req.Action == "engine" && strings.EqualFold(strings.TrimSpace(req.Engine), "mpulse") {
			if localMP, merr := h.ensureMPulseCachedOnMaster(srvArch); merr == nil {
				if perr := h.pushSingleBinaryDirect(srv, localMP, "/usr/local/bin/mpulse"); perr == nil {
					vr := h.runOnServer(srv, "/usr/local/bin/mpulse --version 2>&1 || true", 8*time.Second)
					res = sshclient.Result{Output: res.Output + "\n--- Direct Push from Master (SSH/Peer) ---\n" + vr.Output + "\nmpulse installed cleanly (" + srvArch + ")."}
					req.Source = "master-push"
				} else {
					res = sshclient.Result{Output: res.Output + "\n--- Direct Push Failed: " + perr.Error(), Err: perr}
				}
			}
		} else if req.Action == "engine" && strings.EqualFold(strings.TrimSpace(req.Engine), "backpack") {
			if localBP, berr := h.ensureBackPackCachedOnMaster(srvArch); berr == nil {
				if perr := h.pushSingleBinaryDirect(srv, localBP, "/usr/local/bin/backpack"); perr == nil {
					vr := h.runOnServer(srv, "/usr/local/bin/backpack -v 2>&1 || true", 8*time.Second)
					res = sshclient.Result{Output: res.Output + "\n--- Direct Push from Master (SSH/Peer) ---\n" + vr.Output + "\nbackpack installed cleanly (" + srvArch + ")."}
					req.Source = "master-push"
				} else {
					res = sshclient.Result{Output: res.Output + "\n--- Direct Push Failed: " + perr.Error(), Err: perr}
				}
			}
		} else if req.Action == "engine" && strings.EqualFold(strings.TrimSpace(req.Engine), "eztunnel") {
			if localEZ, eerr := h.ensureEZTunnelCachedOnMaster(srvArch); eerr == nil {
				if perr := h.pushSingleBinaryDirect(srv, localEZ, "/usr/local/bin/eztunnel"); perr == nil {
					vr := h.runOnServer(srv, "/usr/local/bin/eztunnel --version 2>&1 || true", 8*time.Second)
					res = sshclient.Result{Output: res.Output + "\n--- Direct Push from Master (SSH/Peer) ---\n" + vr.Output + "\neztunnel installed cleanly (" + srvArch + ")."}
					req.Source = "master-push"
				} else {
					res = sshclient.Result{Output: res.Output + "\n--- Direct Push Failed: " + perr.Error(), Err: perr}
				}
			}
		} else if cerr := h.ensureCachedFileEx(req.Action == "fresh", "bundle/"+archBundleFile, bundleGH, bundleIR); cerr == nil {
			masterURL := h.masterDistBaseURL(h.createDistToken()) + "/bundle/" + archBundleFile
			var fbCmd string
			if req.Action == "fresh" || req.Action == "all" || req.Action == "bundle" {
				fbCmd = buildBundleScript(req.Action == "fresh", req.RestartTunnels || req.Action == "fresh", "master", masterURL, "")
			} else if req.Action == "engine" {
				eng := strings.TrimSpace(req.Engine)
				if eng == "backhaul" {
					eng = "bh"
				}
				fbCmd = mcArchSelfHealSh + mcFetchFileSh + fmt.Sprintf(`TMPD=$(mktemp -d); trap 'rm -rf "$TMPD"' EXIT; mc_fetch_file %s "$TMPD/b.tar.gz" 8 60 1 && tar -xzf "$TMPD/b.tar.gz" -C "$TMPD" && [ -s "$TMPD/bin/%s" ] && mc_elf_arch_ok "$TMPD/bin/%s" && { rm -f /usr/local/bin/%s 2>/dev/null || true; install -m 755 "$TMPD/bin/%s" /usr/local/bin/%s; [ "%s" = "bh" ] && ln -sf /usr/local/bin/bh /usr/local/bin/backhaul || true; echo "%s installed from Master Cache."; }`, sshclient.ShQuote(masterURL), eng, eng, eng, eng, eng, eng, eng)
			}
			if fbCmd != "" {
				fbRes := h.runOnServer(srv, fbCmd, 120*time.Second)
				fbRes.Output = res.Output + "\n--- Auto Fallback -> Master Server Cache ---\n" + fbRes.Output
				res = fbRes
				req.Source = "master (auto-fallback)"
			}
		}
	}
	errStr := ""
	if res.Err != nil {
		errStr = res.Err.Error()
	}
	if res.Err == nil {
		if req.Action == "uninstall_tunnels" || (req.Action == "uninstall_all" && req.RemoveTunnels) {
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
		}
		if req.Action == "uninstall_all" && req.RemoveAgent {
			if srv.AgentPort > 0 {
				sshclient.SetAgentCertPin(srv.Host, srv.AgentPort, "")
				h.saveAgentCertPin(srv.Host, srv.AgentPort, "")
			}
			_ = h.store.UnpairServer(id)
		} else if strings.HasPrefix(req.Action, "uninstall") || req.Action == "fresh" || req.Action == "all" || req.Action == "bundle" || req.Action == "engine" {
			h.invalidateServerBinCache(id); go func(sid int64) { _, _ = h.probeServer(sid) }(id)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": res.Err == nil, "output": res.Output, "error": errStr, "source_used": req.Source})
}

func (h *Handler) handleCacheList(w http.ResponseWriter, r *http.Request) {
	base := h.cacheDir()
	type item struct {
		Path string `json:"path"`
		Size int64  `json:"size"`
		Mod  int64  `json:"mod"`
	}
	var items []item
	_ = filepath.Walk(base, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || strings.HasSuffix(p, ".tmp") {
			return nil
		}
		rel, err := filepath.Rel(base, p)
		if err == nil {
			items = append(items, item{Path: filepath.ToSlash(rel), Size: info.Size(), Mod: info.ModTime().Unix()})
		}
		return nil
	})
	if items == nil {
		items = []item{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "items": items})
}

func (h *Handler) handleCacheUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 200<<20)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		fail(w, http.StatusBadRequest, "failed to parse upload")
		return
	}
	target := strings.TrimSpace(r.FormValue("target"))
	allowed := map[string]string{
		"bundle":       "bundle/" + bundleFileName,
		"bundle_arm64": "bundle/" + bundleFileForArch("arm64"),
		"bh":      "engines/bh",
		"rathole": "engines/rathole",
		"paqet":    "engines/paqet",
		"mpulse":   "engines/mpulse",
		"backpack": "engines/backpack",
		"eztunnel": "engines/eztunnel",
		"wattun":   "engines/wattun",
		"curl":     "engines/curl",
		"unzip":    "engines/unzip",
	}
	rel, ok := allowed[target]
	if !ok {
		fail(w, http.StatusBadRequest, "invalid cache target (bundle, bh, rathole, paqet, mpulse)")
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		fail(w, http.StatusBadRequest, "file is required")
		return
	}
	defer file.Close()
	dest := filepath.Join(h.cacheDir(), filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dest), 0750); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	n, err := io.Copy(out, file)
	out.Close()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": rel, "size": n})
}

func (h *Handler) handleCacheDelete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	rel := strings.TrimPrefix(filepath.Clean("/"+req.Path), "/")
	if rel == "" || strings.Contains(rel, "..") {
		fail(w, http.StatusBadRequest, "invalid path")
		return
	}
	base := h.cacheDir()
	full := filepath.Join(base, filepath.FromSlash(rel))
	if !strings.HasPrefix(full, base+string(os.PathSeparator)) {
		fail(w, http.StatusBadRequest, "invalid path")
		return
	}
	_ = os.Remove(full)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}


const defaultManifestGH = "https://github.com/htzserv/MControl/releases/download/bundle-latest/bundle-manifest.json"
const defaultIranMirrorBase = "https://c107328.parspack.net/c107328/MControl"
const defaultMPulseVerGH = "https://github.com/htzserv/MControl/releases/download/bundle-latest/mpulse-version.txt"
const defaultMPulseMirrorBase = "https://c107328.parspack.net/c107328/MControl/mpulse"

// extractMPulseSemver extracts the first valid numeric semver (e.g. "2.0.0") from command output.
func extractMPulseSemver(s string) string {
	for _, ln := range strings.Split(s, "\n") {
		for _, tok := range strings.Fields(ln) {
			c := strings.Trim(tok, "(),[]\"'")
			c = strings.TrimPrefix(strings.TrimPrefix(c, "v"), "V")
			if len(c) < 3 || len(c) > 24 || c[0] < '0' || c[0] > '9' || !strings.Contains(c, ".") {
				continue
			}
			ok := true
			dots := 0
			for i := 0; i < len(c); i++ {
				ch := c[i]
				if ch == '.' {
					dots++
				} else if ch < '0' || ch > '9' {
					if ch == '-' || ch == '+' {
						c = c[:i]
						break
					}
					ok = false
					break
				}
			}
			if ok && dots >= 1 && len(c) >= 3 && c[len(c)-1] != '.' {
				return c
			}
		}
	}
	return ""
}

// probeLocalMPulseVer executes a cached MPulse binary on Master (only when arch matches runtime.GOARCH)
// to verify its real compiled version.
func probeLocalMPulseVer(path, arch string) string {
	if normalizeLinuxArch(arch) != normalizeLinuxArch(runtime.GOARCH) {
		return ""
	}
	_ = os.Chmod(path, 0755)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "--version").CombinedOutput()
	if err != nil && len(out) == 0 {
		return ""
	}
	return extractMPulseSemver(string(out))
}

// probeMPulseSources queries GitHub bundle-latest and ParsPack/Iran mirror in parallel,
// returning the highest valid semver AND whether the Iran/ParsPack mirror is strictly newer than GitHub.
func (h *Handler) probeMPulseSources(irBase string) (bestVer string, preferMirror bool) {
	irVerURL := ""
	if b := strings.TrimRight(strings.TrimSpace(irBase), "/"); b != "" {
		irVerURL = b + "/mpulse/VERSION"
	}
	urls := dedupeNonEmpty(defaultMPulseVerGH, irVerURL, defaultMPulseMirrorBase+"/VERSION")
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	var mu sync.Mutex
	ghVer := ""
	ppVer := ""
	var wg sync.WaitGroup
	for _, u := range urls {
		wg.Add(1)
		go func(rawURL string) {
			defer wg.Done()
			reqURL := rawURL
			isMir := isMirrorURL(rawURL, irBase)
			if isMir {
				reqURL = rawURL + "?t=" + ts
			}
			req, err := http.NewRequest("GET", reqURL, nil)
			if err != nil {
				return
			}
			req.Header.Set("Cache-Control", "no-cache, no-store, max-age=0")
			req.Header.Set("Pragma", "no-cache")
			client := h.httpClientForURL(6*time.Second, rawURL, irBase)
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			b, rerr := io.ReadAll(io.LimitReader(resp.Body, 128))
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK && rerr == nil {
				v := extractMPulseSemver(string(b))
				if v != "" {
					mu.Lock()
					if isMir {
						if ppVer == "" || version.Compare(v, ppVer) > 0 {
							ppVer = v
						}
					} else {
						if ghVer == "" || version.Compare(v, ghVer) > 0 {
							ghVer = v
						}
					}
					mu.Unlock()
				}
			}
		}(u)
	}
	wg.Wait()
	bestVer = ghVer
	if ppVer != "" && (ghVer == "" || version.Compare(ppVer, ghVer) > 0) {
		bestVer = ppVer
		preferMirror = true
	}
	return bestVer, preferMirror
}

// fetchLiveMPulseVersion reads the live MPulse version from BOTH GitHub bundle-latest
// (via Outbound proxy if enabled) and ParsPack S3 mirror (always direct) in parallel.
func (h *Handler) fetchLiveMPulseVersion(irBase string) string {
	v, _ := h.probeMPulseSources(irBase)
	return v
}

// handleBundleManifest returns the auto-synced upstream versions (Backhaul, Xray, Rathole, Paqet, Realm, jq)
// published in bundle-manifest.json on GitHub / Iran Mirror (queried in parallel, taking the freshest values).
func (h *Handler) handleBundleManifest(w http.ResponseWriter, r *http.Request) {
	st := h.store.GetSettings()
	irBase := strings.TrimRight(strings.TrimSpace(st.IranMirrorURL), "/")
	irManifest := ""
	if irBase != "" {
		irManifest = irBase + "/bundle-manifest.json"
	}
	urls := dedupeNonEmpty(defaultManifestGH, irManifest, defaultIranMirrorBase+"/bundle-manifest.json")
	ts := strconv.FormatInt(time.Now().Unix(), 10)

	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		manifest map[string]any
		bestUpd  string
		src      string
		mergedV  = map[string]string{}
	)
	for _, u := range urls {
		wg.Add(1)
		go func(rawURL string) {
			defer wg.Done()
			reqURL := rawURL
			if isMirrorURL(rawURL, irBase) {
				reqURL = rawURL + "?t=" + ts
			}
			reqM, rerr := http.NewRequest("GET", reqURL, nil)
			if rerr != nil {
				return
			}
			reqM.Header.Set("Cache-Control", "no-cache, no-store, max-age=0")
			reqM.Header.Set("Pragma", "no-cache")
			client := h.httpClientForURL(10*time.Second, rawURL, irBase)
			resp, err := client.Do(reqM)
			if err != nil {
				return
			}
			var m map[string]any
			decErr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&m)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || decErr != nil || m == nil {
				return
			}
			vm, _ := m["versions"].(map[string]any)
			if len(vm) == 0 {
				return
			}
			updAt, _ := m["updated_at"].(string)
			mu.Lock()
			if manifest == nil || updAt > bestUpd {
				manifest = m
				bestUpd = updAt
				src = rawURL
			}
			for k, rawV := range vm {
				vs := strings.TrimSpace(fmt.Sprint(rawV))
				if vs == "" || vs == "<nil>" {
					continue
				}
				lk := strings.ToLower(strings.TrimSpace(k))
				if cur, ok := mergedV[lk]; !ok || cur == "" || compareBinVersions(vs, cur) > 0 {
					mergedV[lk] = vs
				}
			}
			mu.Unlock()
		}(u)
	}
	wg.Wait()

	liveMPVer := h.fetchLiveMPulseVersion(irBase)
	if liveMPVer != "" && (mergedV["mpulse"] == "" || compareBinVersions(liveMPVer, mergedV["mpulse"]) > 0) {
		mergedV["mpulse"] = liveMPVer
	}
	if manifest == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "synced": len(mergedV) > 0, "versions": mergedV})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"synced":     true,
		"source":     src,
		"updated_at": manifest["updated_at"],
		"versions":   mergedV,
	})
}

// handleSyncMasterBundle forces a fresh download of the latest auto-synced static bundle onto Master cache.
func (h *Handler) handleSyncMasterBundle(w http.ResponseWriter, r *http.Request) {
	st := h.store.GetSettings()
	irBase := strings.TrimRight(st.IranMirrorURL, "/")
	bundleIR := ""
	if irBase != "" {
		bundleIR = irBase + "/" + bundleFileName
	}
	dest := filepath.Join(h.cacheDir(), "bundle", bundleFileName)
	_ = os.Remove(dest)
	if err := h.ensureCachedFile("bundle/"+bundleFileName, defaultBundleGH, bundleIR); err != nil {
		fail(w, http.StatusBadGateway, "failed to sync latest amd64 bundle: "+err.Error())
		return
	}
	armFile := bundleFileForArch("arm64")
	armIR := ""
	if irBase != "" {
		armIR = irBase + "/" + armFile
	}
	_ = os.Remove(filepath.Join(h.cacheDir(), "bundle", armFile))
	armOK := h.ensureCachedFile("bundle/"+armFile, bundleGHForArch("arm64"), armIR) == nil
	fi, _ := os.Stat(dest)
	var sz int64
	if fi != nil {
		sz = fi.Size()
	}
	msg := "Master bundle cache synced (amd64 + arm64)!"
	if !armOK {
		msg = "Master bundle cache synced (amd64; arm64 bundle not yet published)."
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"size":     sz,
		"arm64_ok": armOK,
		"message":  msg,
	})
}

// ── Cached Fleet Binary Versions Inspector (GET /api/servers/binaries-status) ─

type ServerBinInfo struct {
	Checked          bool              `json:"checked"`
	NeedsUpdate      bool              `json:"needs_update"`
	Outdated         []string          `json:"outdated"`
	Missing          []string          `json:"missing"`
	Installed        map[string]bool   `json:"installed"`
	Versions         map[string]string `json:"versions"`
	UnadoptedTunnels int               `json:"unadopted_tunnels"`
	DetectedTunIDs   []string          `json:"detected_tun_ids,omitempty"`
	CheckedAt        int64             `json:"checked_at"`
}

var (
	manifestCacheMu      sync.Mutex
	manifestCacheVer     map[string]string
	manifestBundleSHA256 map[string]string
	manifestCacheAt      time.Time
)

func fileSHA256Hex(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	hw := sha256.New()
	if _, err := io.Copy(hw, f); err != nil {
		return ""
	}
	return hex.EncodeToString(hw.Sum(nil))
}

func (h *Handler) isCachedBundleCurrent(arch, path string) bool {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() || fi.Size() <= 1024 {
		return false
	}
	a := normalizeLinuxArch(arch)
	manifestCacheMu.Lock()
	exp := ""
	if manifestBundleSHA256 != nil {
		exp = strings.ToLower(strings.TrimSpace(manifestBundleSHA256[a]))
	}
	manifestCacheMu.Unlock()
	if len(exp) == 64 {
		return strings.EqualFold(fileSHA256Hex(path), exp)
	}
	return time.Since(fi.ModTime()) < 30*time.Minute
}

func (h *Handler) invalidateServerBinCache(id int64) {
	h.binCacheMu.Lock()
	if h.binStatusCache != nil {
		delete(h.binStatusCache, id)
	}
	h.binCacheMu.Unlock()
}

func normBinVer(v string) string {
	s := strings.ToLower(strings.TrimSpace(v))
	s = strings.TrimPrefix(s, "jq-")
	s = strings.TrimPrefix(s, "v")
	return strings.TrimSpace(s)
}

func splitBinVerPreRel(v string) (base, pre string) {
	s := normBinVer(v)
	// Strip SemVer build metadata (+main-xxxxxxx) so e.g. Rathole 0.5.0 matches v0.5.0+main-a292f7e.
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		return strings.TrimSpace(s[:idx]), strings.TrimSpace(s[idx+1:])
	}
	return s, ""
}

func comparePreRel(a, b string) int {
	if a == b {
		return 0
	}
	if a == "" {
		return 1 // final release > pre-release
	}
	if b == "" {
		return -1 // pre-release < final release
	}
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		if i >= len(pa) {
			return -1
		}
		if i >= len(pb) {
			return 1
		}
		ai, aErr := strconv.Atoi(pa[i])
		bi, bErr := strconv.Atoi(pb[i])
		if aErr == nil && bErr == nil {
			if ai < bi {
				return -1
			}
			if ai > bi {
				return 1
			}
			continue
		}
		if pa[i] < pb[i] {
			return -1
		}
		if pa[i] > pb[i] {
			return 1
		}
	}
	return 0
}

func compareBinVersions(cur, lat string) int {
	cBase, cPre := splitBinVerPreRel(cur)
	lBase, lPre := splitBinVerPreRel(lat)
	if cBase == "" || lBase == "" {
		return 0
	}
	if cmp := version.Compare(cBase, lBase); cmp != 0 {
		return cmp
	}
	return comparePreRel(cPre, lPre)
}

func binVersionsDiffer(cur, lat string) bool {
	c := normBinVer(cur)
	l := normBinVer(lat)
	if c == "" || l == "" {
		return false
	}
	return compareBinVersions(c, l) < 0
}

func (h *Handler) fetchManifestVersionsCached(force bool) map[string]string {
	manifestCacheMu.Lock()
	if !force && len(manifestCacheVer) >= 5 && time.Since(manifestCacheAt) < 2*time.Minute {
		cp := make(map[string]string, len(manifestCacheVer))
		for k, v := range manifestCacheVer {
			cp[k] = v
		}
		manifestCacheMu.Unlock()
		return cp
	}
	manifestCacheMu.Unlock()

	st := h.store.GetSettings()
	irBase := strings.TrimRight(strings.TrimSpace(st.IranMirrorURL), "/")
	irManifest := ""
	if irBase != "" {
		irManifest = irBase + "/bundle-manifest.json"
	}
	urls := dedupeNonEmpty(defaultManifestGH, irManifest, defaultIranMirrorBase+"/bundle-manifest.json")
	ts := strconv.FormatInt(time.Now().Unix(), 10)

	var (
		mu              sync.Mutex
		wg              sync.WaitGroup
		out             = map[string]string{}
		shaMap          = map[string]string{}
		bestUpd         string
		manifestDecoded bool
	)
	for _, u := range urls {
		wg.Add(1)
		go func(rawURL string) {
			defer wg.Done()
			reqURL := rawURL
			if isMirrorURL(rawURL, irBase) {
				reqURL = rawURL + "?t=" + ts
			}
			reqM, rerr := http.NewRequest("GET", reqURL, nil)
			if rerr != nil {
				return
			}
			reqM.Header.Set("Cache-Control", "no-cache, no-store, max-age=0")
			reqM.Header.Set("Pragma", "no-cache")
			client := h.httpClientForURL(10*time.Second, rawURL, irBase)
			resp, err := client.Do(reqM)
			if err != nil {
				return
			}
			var m struct {
				UpdatedAt         string            `json:"updated_at"`
				Versions          map[string]string `json:"versions"`
				BundleSHA256      string            `json:"bundle_sha256"`
				BundleArm64SHA256 string            `json:"bundle_arm64_sha256"`
			}
			decErr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&m)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || decErr != nil || len(m.Versions) == 0 {
				return
			}
			mu.Lock()
			manifestDecoded = true
			isNewer := m.UpdatedAt != "" && (bestUpd == "" || m.UpdatedAt > bestUpd)
			isSameOrOlder := !isNewer
			for k, v := range m.Versions {
				lk := strings.ToLower(strings.TrimSpace(k))
				vs := strings.TrimSpace(v)
				if lk == "" || vs == "" {
					continue
				}
				cur, ok := out[lk]
				if !ok || cur == "" || isNewer || (m.UpdatedAt == bestUpd && compareBinVersions(vs, cur) > 0) {
					out[lk] = vs
				}
			}
			_ = isSameOrOlder
			if m.UpdatedAt >= bestUpd {
				bestUpd = m.UpdatedAt
				if s := strings.ToLower(strings.TrimSpace(m.BundleSHA256)); len(s) == 64 {
					shaMap["amd64"] = s
				}
				if s := strings.ToLower(strings.TrimSpace(m.BundleArm64SHA256)); len(s) == 64 {
					shaMap["arm64"] = s
				}
			}
			mu.Unlock()
		}(u)
	}
	wg.Wait()

	liveMP := h.fetchLiveMPulseVersion(irBase)

	manifestCacheMu.Lock()
	if manifestDecoded {
		if liveMP != "" && (out["mpulse"] == "" || compareBinVersions(liveMP, out["mpulse"]) > 0) {
			out["mpulse"] = liveMP
		}
		manifestCacheVer = make(map[string]string, len(out))
		for k, v := range out {
			manifestCacheVer[k] = v
		}
		if len(shaMap) > 0 {
			manifestBundleSHA256 = shaMap
		}
		manifestCacheAt = time.Now()
	} else {
		// Never clobber a previously cached full manifest with an mpulse-only fallback!
		for k, v := range manifestCacheVer {
			if _, ok := out[k]; !ok {
				out[k] = v
			}
		}
		if liveMP != "" && (out["mpulse"] == "" || compareBinVersions(liveMP, out["mpulse"]) > 0) {
			out["mpulse"] = liveMP
		}
	}
	manifestCacheMu.Unlock()
	return out
}

func evaluateBinInfo(installed map[string]bool, versions, latest map[string]string) (bool, []string, []string) {
	// Only check core tunnel engines for missing/outdated updates — prerequisites are never auto-flagged yellow.
	verCheckedKeys := []string{"mpulse", "backpack", "eztunnel", "wattun", "backhaul", "xray", "rathole", "paqet"}
	outdated := []string{}
	missing := []string{}
	for _, k := range verCheckedKeys {
		if !installed[k] {
			missing = append(missing, k)
			continue
		}
		// Servers using the static Paqet fallback (GLIBC < 2.34 / missing libpcap) should not be stuck in an endless update loop.
		if k == "paqet" && strings.Contains(strings.ToLower(versions[k]), "(static)") {
			continue
		}
		if lat := latest[k]; lat != "" && binVersionsDiffer(versions[k], lat) {
			outdated = append(outdated, k)
		}
	}
	needs := len(outdated) > 0 || len(missing) > 0
	return needs, outdated, missing
}

func (h *Handler) inspectOneServerBins(srv *db.Server, latest map[string]string) ServerBinInfo {
	res := h.runOnServer(srv, setupInspectScript, 20*time.Second)
	if res.Err != nil && strings.TrimSpace(res.Output) == "" {
		return ServerBinInfo{Checked: false, Outdated: []string{}, Missing: []string{}, Installed: map[string]bool{}, Versions: map[string]string{}}
	}
	lines := strings.Split(strings.TrimSpace(res.Output), "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	p := strings.Split(last, "|")
	if len(p) < 12 {
		return ServerBinInfo{Checked: false, Outdated: []string{}, Missing: []string{}, Installed: map[string]bool{}, Versions: map[string]string{}}
	}
	getP := func(idx int) string {
		if idx < len(p) {
			return strings.TrimSpace(p[idx])
		}
		return ""
	}
	installed := map[string]bool{
		"iperf3":    getP(2) == "1",
		"speedtest": getP(3) == "1",
		"jq":        getP(4) == "1",
		"backhaul":  getP(5) == "1",
		"rathole":   getP(6) == "1",
		"paqet":     getP(7) == "1",
		"realm":     getP(8) == "1",
		"gost":      getP(28) == "1",
		"mpulse":    getP(30) == "1",
		"wattun":    getP(32) == "1",
		"backpack":  getP(34) == "1",
		"eztunnel":  getP(36) == "1",
		"kernel":    getP(9) == "1",
		"agent":     getP(10) == "1",
		"xray":      getP(11) == "1",
		"curl":      getP(22) == "1",
		"unzip":     getP(23) == "1",
		"apt":       getP(24) == "1",
	}
	versions := map[string]string{
		"backhaul":  getP(12),
		"xray":      getP(13),
		"rathole":   getP(14),
		"paqet":     getP(15),
		"realm":     getP(16),
		"gost":      getP(29),
		"mpulse":    getP(31),
		"wattun":    getP(33),
		"backpack":  getP(35),
		"eztunnel":  getP(37),
		"iperf3":    getP(17),
		"speedtest": getP(18),
		"jq":        getP(19),
		"agent":     getP(20),
		"curl":      getP(25),
		"unzip":     getP(26),
		"apt":       getP(27),
	}
	needs, outdated, missing := evaluateBinInfo(installed, versions, latest)
	var detIDs []string
	if rawTuns := getP(21); rawTuns != "" {
		for _, tok := range strings.Split(rawTuns, ",") {
			tok = strings.TrimSpace(tok)
			if tok != "" {
				detIDs = append(detIDs, tok)
			}
		}
	}
	dbTuns, _ := h.store.ListTunnels()
	unadopted := countUnadoptedTuns(srv.ID, h.panelInstanceID(), detIDs, dbTuns)
	return ServerBinInfo{
		Checked:          true,
		NeedsUpdate:      needs,
		Outdated:         outdated,
		Missing:          missing,
		Installed:        installed,
		Versions:         versions,
		UnadoptedTunnels: unadopted,
		DetectedTunIDs:   detIDs,
		CheckedAt:        time.Now().Unix(),
	}
}

func countUnadoptedTuns(srvID int64, myPanelID string, detEntries []string, dbTuns []db.Tunnel) int {
	if len(detEntries) == 0 {
		return 0
	}
	knownSrvID := map[string]bool{}
	knownSrvPorts := map[string]bool{}
	var knownSrvFwdCSV []string
	for _, dt := range dbTuns {
		if dt.Status == "deleted" {
			continue
		}
		if dt.IranServerID == srvID || dt.ForeignServerID == srvID {
			knownSrvID[strconv.FormatInt(dt.ID, 10)] = true
			if dt.TunnelPort > 0 {
				knownSrvPorts[strconv.Itoa(dt.TunnelPort)] = true
			}
			if strings.TrimSpace(dt.Ports) != "" {
				knownSrvFwdCSV = append(knownSrvFwdCSV, dt.Ports)
			}
		}
	}
	cnt := 0
	for _, entry := range detEntries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		parts := strings.Split(entry, ":")
		idStr := strings.TrimSpace(parts[0])
		pid := ""
		portStr := ""
		fwdDash := ""
		if len(parts) >= 2 {
			pid = strings.TrimSpace(parts[1])
		}
		if len(parts) >= 3 {
			portStr = strings.TrimSpace(parts[2])
		}
		if len(parts) >= 4 {
			fwdDash = strings.TrimSpace(parts[3])
		}
		if idStr == "" {
			continue
		}
		if idNum, err := strconv.ParseInt(idStr, 10, 64); err == nil && idNum >= 9000 {
			continue
		}
		// 1) Created & stamped by THIS panel instance -> definitely ours
		if myPanelID != "" && pid == myPanelID {
			continue
		}
		// 2) ID matches a non-deleted tunnel on this server in THIS panel's DB -> already ours
		if knownSrvID[idStr] {
			continue
		}
		// 3) Control port matches a non-deleted tunnel on this server in THIS panel's DB -> already ours
		if portStr != "" && knownSrvPorts[portStr] {
			continue
		}
		// 4) Forwarded ports already match an existing non-deleted tunnel on this server -> already ours
		if fwdDash != "" && len(knownSrvFwdCSV) > 0 {
			fwdCSV := strings.ReplaceAll(fwdDash, "-", ",")
			matchedFwd := false
			for _, exCSV := range knownSrvFwdCSV {
				if portsOverlapOrEqual(fwdCSV, exCSV) {
					matchedFwd = true
					break
				}
			}
			if matchedFwd {
				continue
			}
		}
		cnt++
	}
	return cnt
}

func (h *Handler) handleServersBinariesStatus(w http.ResponseWriter, r *http.Request) {
	force := r.URL.Query().Get("refresh") == "1"
	onlyID, _ := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("id")), 10, 64)

	latest := h.fetchManifestVersionsCached(force)
	srvs, err := h.store.ListServers()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	dbTuns, _ := h.store.ListTunnels()

	out := map[string]ServerBinInfo{}
	var toInspect []int64
	now := time.Now().Unix()

	h.binCacheMu.Lock()
	for _, s := range srvs {
		if onlyID > 0 && s.ID != onlyID {
			continue
		}
		if !force {
			if cached, ok := h.binStatusCache[s.ID]; ok && cached.Checked && (now-cached.CheckedAt) < 120 {
				// Re-evaluate against latest manifest & live DB tunnels
				needs, outdated, missing := evaluateBinInfo(cached.Installed, cached.Versions, latest)
				cached.NeedsUpdate = needs
				cached.Outdated = outdated
				cached.Missing = missing
				cached.UnadoptedTunnels = countUnadoptedTuns(s.ID, h.panelInstanceID(), cached.DetectedTunIDs, dbTuns)
				out[strconv.FormatInt(s.ID, 10)] = cached
				continue
			}
		}
		if onlyID > 0 || s.Status == "online" || s.Status == "" {
			toInspect = append(toInspect, s.ID)
		}
	}
	h.binCacheMu.Unlock()

	if len(toInspect) > 0 {
		var mu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, 12)
		for _, sid := range toInspect {
			id := sid
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				fullSrv, gerr := h.store.GetServerWithSecret(id)
				if gerr != nil || fullSrv == nil {
					return
				}
				if fullSrv.AuthMode != "peer" && strings.TrimSpace(fullSrv.Password) == "" {
					return
				}
				info := h.inspectOneServerBins(fullSrv, latest)
				if info.Checked {
					h.binCacheMu.Lock()
					h.binStatusCache[id] = info
					h.binCacheMu.Unlock()
				}
				mu.Lock()
				out[strconv.FormatInt(id, 10)] = info
				mu.Unlock()
			}()
		}
		wg.Wait()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"latest":  latest,
		"servers": out,
	})
}

// ── Real-Time One-by-One Per-Engine Setup / Update Job Engine ────────────────

type LiveEngineState struct {
	Key     string `json:"key"`
	Label   string `json:"label"`
	State   string `json:"state"` // pending | installing | done | failed
	Version string `json:"version,omitempty"`
	Error   string `json:"error,omitempty"`
}

type ServerLiveSetupJob struct {
	ServerID       int64                       `json:"server_id"`
	Action         string                      `json:"action"` // bundle | fresh | engine
	Running        bool                        `json:"running"`
	Paused         bool                        `json:"paused,omitempty"`
	Canceled       bool                        `json:"canceled,omitempty"`
	Done           bool                        `json:"done"`
	OK             bool                        `json:"ok"`
	Percent        int                         `json:"percent"`
	Stage          string                      `json:"stage"`
	StageFa        string                      `json:"stage_fa"`
	SourceUsed     string                      `json:"source_used"`
	CurrentEngine  string                      `json:"current_engine"`
	EnginesOrder   []string                    `json:"engines_order"`
	Engines        map[string]*LiveEngineState `json:"engines"`
	OKCount        int                         `json:"ok_count"`
	FailCount      int                         `json:"fail_count"`
	Error          string                      `json:"error,omitempty"`
	StartedAt      int64                       `json:"started_at"`
	UpdatedAt      int64                       `json:"updated_at"`
	FinalBinStatus *ServerBinInfo              `json:"bin_status,omitempty"`
}

func (h *Handler) pruneLiveSetupJobsLocked(now int64) {
	for k, j := range h.liveSetupJobs {
		if j != nil && j.Done && now-j.UpdatedAt > 900 {
			delete(h.liveSetupJobs, k)
		}
	}
}

type liveEngineSpec struct {
	Key   string
	Bin   string
	Label string
}

var stage1EngineSpecs = []liveEngineSpec{
	{Key: "mpulse", Bin: "mpulse", Label: "MPulse"},
	{Key: "backpack", Bin: "backpack", Label: "BackPack"},
	{Key: "eztunnel", Bin: "eztunnel", Label: "EZTunnel"},
	{Key: "wattun", Bin: "wattun", Label: "WatTunnel"},
	{Key: "backhaul", Bin: "bh", Label: "Backhaul"},
	{Key: "rathole", Bin: "rathole", Label: "Rathole"},
	{Key: "paqet", Bin: "paqet", Label: "Paqet"},
	{Key: "xray", Bin: "xray", Label: "Xray Core"},
}

var stage2PrereqSpecs = []liveEngineSpec{
	{Key: "curl", Bin: "curl", Label: "curl"},
	{Key: "unzip", Bin: "unzip", Label: "unzip"},
	{Key: "jq", Bin: "jq", Label: "jq"},
	{Key: "iperf3", Bin: "iperf3", Label: "iperf3"},
	{Key: "speedtest", Bin: "speedtest", Label: "Speedtest"},
	{Key: "apt", Bin: "apt", Label: "APT"},
}

var allLiveEngineSpecs = append(append([]liveEngineSpec(nil), stage1EngineSpecs...), stage2PrereqSpecs...)

func isStage1TunnelEngine(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "mpulse", "backpack", "eztunnel", "wattun", "backhaul", "bh", "rathole", "paqet", "xray":
		return true
	}
	return false
}

func cloneLiveSetupJob(src *ServerLiveSetupJob) *ServerLiveSetupJob {
	if src == nil {
		return nil
	}
	cp := *src
	cp.EnginesOrder = append([]string(nil), src.EnginesOrder...)
	cp.Engines = make(map[string]*LiveEngineState, len(src.Engines))
	for k, v := range src.Engines {
		if v != nil {
			vc := *v
			cp.Engines[k] = &vc
		}
	}
	if src.FinalBinStatus != nil {
		bc := *src.FinalBinStatus
		cp.FinalBinStatus = &bc
	}
	return &cp
}

func (h *Handler) handleServerSetupLiveStatus(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	h.liveSetupMu.Lock()
	job := cloneLiveSetupJob(h.liveSetupJobs[id])
	h.liveSetupMu.Unlock()
	if job == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "running": false, "job": nil})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "running": job.Running, "paused": job.Paused, "canceled": job.Canceled, "job": job})
}

// handleServerSetupLiveControl pauses, resumes, or cancels a running live setup job on a server.
func (h *Handler) handleServerSetupLiveControl(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Action string `json:"action"` // pause | resume | cancel
	}
	if !readJSON(w, r, &req) {
		return
	}
	act := strings.ToLower(strings.TrimSpace(req.Action))
	if act != "pause" && act != "resume" && act != "cancel" {
		fail(w, http.StatusBadRequest, "action must be pause, resume, or cancel")
		return
	}
	h.liveSetupMu.Lock()
	job := h.liveSetupJobs[id]
	if job == nil {
		h.liveSetupMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "running": false, "job": nil})
		return
	}
	switch act {
	case "pause":
		if job.Running && !job.Done {
			job.Paused = true
			job.Stage = "Paused — click Resume to continue"
			job.StageFa = "متوقف موقت — برای ادامه روی ادامه بزنید"
			job.UpdatedAt = time.Now().Unix()
		}
	case "resume":
		if job.Running && !job.Done {
			job.Paused = false
			job.Stage = "Resuming installation..."
			job.StageFa = "در حال ادامه نصب..."
			job.UpdatedAt = time.Now().Unix()
		}
	case "cancel":
		job.Canceled = true
		job.Paused = false
		job.Running = false
		job.Done = true
		job.OK = false
		job.Error = "Canceled by user"
		job.Stage = "Canceled by user"
		job.StageFa = "توسط کاربر لغو شد"
		job.UpdatedAt = time.Now().Unix()
	}
	snap := cloneLiveSetupJob(job)
	h.liveSetupMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "running": snap.Running, "paused": snap.Paused, "canceled": snap.Canceled, "job": snap})
}

func (h *Handler) handleServerSetupLiveStart(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Action         string   `json:"action"` // bundle | fresh | engine | update
		Engine         string   `json:"engine"`
		Engines        []string `json:"engines"`
		Source         string   `json:"source"`
		RestartTunnels bool     `json:"restart_tunnels"`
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
		fail(w, http.StatusBadRequest, "SSH credential or Peer Agent v4.1 is required for Setup")
		return
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" || action == "all" {
		action = "bundle"
	}
	if action != "bundle" && action != "fresh" && action != "engine" && action != "update" && action != "engines_only" && action != "prereqs_only" {
		fail(w, http.StatusBadRequest, "live setup action must be bundle, fresh, update, engines_only, prereqs_only, or engine")
		return
	}

	var specs []liveEngineSpec
	if action == "engine" {
		ek := strings.ToLower(strings.TrimSpace(req.Engine))
		if ek == "bh" {
			ek = "backhaul"
		}
		for _, sp := range allLiveEngineSpecs {
			if sp.Key == ek {
				specs = append(specs, sp)
				break
			}
		}
		if len(specs) == 0 {
			fail(w, http.StatusBadRequest, "unsupported engine: "+req.Engine)
			return
		}
	} else if action == "update" {
		want := map[string]bool{}
		for _, rawE := range req.Engines {
			ek := strings.ToLower(strings.TrimSpace(rawE))
			if ek == "bh" {
				ek = "backhaul"
			}
			if ek != "" {
				want[ek] = true
			}
		}
		if len(want) == 0 {
			// Always check fresh manifest versions so newly published engines are never missed by stale cache
			latest := h.fetchManifestVersionsCached(true)
			h.binCacheMu.Lock()
			bi, okB := h.binStatusCache[id]
			h.binCacheMu.Unlock()
			if okB && bi.Checked && (time.Now().Unix()-bi.CheckedAt) < 90 {
				needs, outdated, missing := evaluateBinInfo(bi.Installed, bi.Versions, latest)
				bi.NeedsUpdate = needs
				bi.Outdated = outdated
				bi.Missing = missing
				h.binCacheMu.Lock()
				h.binStatusCache[id] = bi
				h.binCacheMu.Unlock()
			} else {
				bi = h.inspectOneServerBins(srv, latest)
				if bi.Checked {
					h.binCacheMu.Lock()
					h.binStatusCache[id] = bi
					h.binCacheMu.Unlock()
				}
			}
			for _, k := range bi.Outdated {
				want[strings.ToLower(strings.TrimSpace(k))] = true
			}
			for _, k := range bi.Missing {
				want[strings.ToLower(strings.TrimSpace(k))] = true
			}
			for _, sp := range stage2PrereqSpecs {
				if !bi.Installed[sp.Key] {
					want[sp.Key] = true
				}
			}
		}
		for _, sp := range allLiveEngineSpecs {
			if want[sp.Key] {
				specs = append(specs, sp)
			}
		}
		if len(specs) == 0 {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":         true,
				"up_to_date": true,
				"message":    "All engines are already up to date",
			})
			return
		}
	} else if action == "engines_only" {
		specs = append(specs, stage1EngineSpecs...)
	} else if action == "prereqs_only" {
		specs = append(specs, stage2PrereqSpecs...)
	} else {
		specs = append(specs, allLiveEngineSpecs...)
	}

	h.liveSetupMu.Lock()
	if existing := h.liveSetupJobs[id]; existing != nil && existing.Running {
		cp := cloneLiveSetupJob(existing)
		h.liveSetupMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "already_running": true, "job": cp})
		return
	}
	now := time.Now().Unix()
	h.pruneLiveSetupJobsLocked(now)
	order := make([]string, 0, len(specs))
	engMap := make(map[string]*LiveEngineState, len(specs))
	for _, sp := range specs {
		order = append(order, sp.Key)
		engMap[sp.Key] = &LiveEngineState{Key: sp.Key, Label: sp.Label, State: "pending"}
	}
	job := &ServerLiveSetupJob{
		ServerID:     id,
		Action:       action,
		Running:      true,
		Percent:      5,
		Stage:        "Preparing bundle download...",
		StageFa:      "آماده‌سازی دانلود باندل...",
		EnginesOrder: order,
		Engines:      engMap,
		StartedAt:    now,
		UpdatedAt:    now,
	}
	h.liveSetupJobs[id] = job
	snap := cloneLiveSetupJob(job)
	h.liveSetupMu.Unlock()

	restartTuns := req.RestartTunnels || action == "fresh"
	go h.executeServerLiveSetupJob(srv, job, specs, action, strings.ToLower(strings.TrimSpace(req.Source)), restartTuns)

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": snap})
}

func (h *Handler) executeServerLiveSetupJob(srv *db.Server, job *ServerLiveSetupJob, specs []liveEngineSpec, action, reqSource string, restartTuns bool) {
	updateJob := func(fn func(j *ServerLiveSetupJob)) {
		h.liveSetupMu.Lock()
		if !job.Canceled {
			fn(job)
			job.UpdatedAt = time.Now().Unix()
		}
		h.liveSetupMu.Unlock()
	}
	// checkPausedOrCanceled blocks while Paused and returns true if Canceled or panel stopped.
	checkPausedOrCanceled := func() bool {
		pauseStart := time.Time{}
		for {
			if h.isStopped() {
				return true
			}
			h.liveSetupMu.Lock()
			canceled := job.Canceled
			paused := job.Paused
			h.liveSetupMu.Unlock()
			if canceled {
				return true
			}
			if !paused {
				return false
			}
			if pauseStart.IsZero() {
				pauseStart = time.Now()
			} else if time.Since(pauseStart) > 30*time.Minute {
				return true
			}
			select {
			case <-h.stopCh:
				return true
			case <-time.After(350 * time.Millisecond):
			}
		}
	}

	srvArch := h.detectServerArch(srv)
	archBundleFile := bundleFileForArch(srvArch)
	st := h.store.GetSettings()
	irBase := strings.TrimRight(strings.TrimSpace(st.IranMirrorURL), "/")
	tsNow := strconv.FormatInt(time.Now().Unix(), 10)
	bundleGH := bundleGHForArch(srvArch)
	bundleIR := ""
	if irBase != "" {
		bundleIR = irBase + "/" + archBundleFile + "?t=" + tsNow
	}
	// Ensure manifest SHA-256 is warm so Master Cache staleness check is accurate
	_ = h.fetchManifestVersionsCached(false)

	src := reqSource
	if src == "" || src == "auto" {
		if srv.Role == "iran" || strings.EqualFold(strings.TrimSpace(srv.CountryCode), "IR") {
			src = "mirror"
		} else {
			src = "github"
		}
	} else if src != "mirror" && src != "master" && src != "github" {
		src = "github"
	}
	if src == "mirror" && irBase == "" {
		src = "github"
	}

	stageDir := fmt.Sprintf("/tmp/mc-live-setup-%d-%d", srv.ID, time.Now().UnixNano())
	defer func() {
		_ = h.runOnServer(srv, fmt.Sprintf("rm -rf %s 2>/dev/null || true", stageDir), 10*time.Second)
	}()

	cachedBundlePath := filepath.Join(h.cacheDir(), "bundle", archBundleFile)

	// Step 1: Download & extract bundle to stageDir on remote server with fast Master Cache fallback
	dlURL := bundleGH
	srcEn, srcFa := "GitHub", "گیت‌هاب"
	priInsec := "0"
	if src == "mirror" {
		dlURL = bundleIR
		srcEn, srcFa = "Iran Mirror", "میرور ایران"
	} else if src == "master" {
		srcEn, srcFa = "Master Cache", "کش سرور مستر"
		priInsec = "1"
		updateJob(func(j *ServerLiveSetupJob) {
			j.Percent = 8
			j.Stage = "Caching bundle on Master Server..."
			j.StageFa = "در حال کش کردن باندل روی سرور مستر..."
		})
		if err := h.ensureCachedFileEx(action == "fresh" || !h.isCachedBundleCurrent(srvArch, cachedBundlePath), "bundle/"+archBundleFile, bundleGH, bundleIR); err != nil {
			updateJob(func(j *ServerLiveSetupJob) {
				j.Running = false
				j.Done = true
				j.OK = false
				j.Error = "failed to cache " + srvArch + " bundle on Master: " + err.Error()
				j.Stage = "Master cache download failed"
				j.StageFa = "خطا در دانلود باندل روی سرور مستر"
			})
			return
		}
		dlURL = h.masterDistBaseURL(h.createDistToken()) + "/bundle/" + archBundleFile
	}

	inlineMaster := ""
	if src != "master" && h.isCachedBundleCurrent(srvArch, cachedBundlePath) {
		inlineMaster = h.masterDistBaseURL(h.createDistToken()) + "/bundle/" + archBundleFile
	}

	updateJob(func(j *ServerLiveSetupJob) {
		j.Percent = 10
		j.SourceUsed = src
		j.Stage = "Downloading static bundle from " + srcEn + "..."
		j.StageFa = "در حال دانلود باندل از " + srcFa + "..."
	})

	inlineFb := ""
	if inlineMaster != "" {
		inlineFb = fmt.Sprintf(`
if [ "$DL_OK" != "1" ]; then
  rm -f "%s/bundle.tar.gz"
  if mc_fetch_file %s "%s/bundle.tar.gz" 10 150 1 && tar -tzf "%s/bundle.tar.gz" >/dev/null 2>&1; then
    DL_OK=1
    USED_SRC="master"
  fi
fi`, stageDir, sshclient.ShQuote(inlineMaster), stageDir, stageDir)
	}

	// Tier 2 alternate remote URL (Mirror <-> GitHub) in case primary fails
	altFb := ""
	if src == "mirror" && bundleGH != "" {
		altFb = fmt.Sprintf(`
if [ "$DL_OK" != "1" ]; then
  rm -f "%s/bundle.tar.gz"
  if mc_fetch_file %s "%s/bundle.tar.gz" 10 150 0 && tar -tzf "%s/bundle.tar.gz" >/dev/null 2>&1; then
    DL_OK=1
    USED_SRC="github"
  fi
fi`, stageDir, sshclient.ShQuote(bundleGH), stageDir, stageDir)
	} else if src == "github" && bundleIR != "" {
		altFb = fmt.Sprintf(`
if [ "$DL_OK" != "1" ]; then
  rm -f "%s/bundle.tar.gz"
  if mc_fetch_file %s "%s/bundle.tar.gz" 10 150 0 && tar -tzf "%s/bundle.tar.gz" >/dev/null 2>&1; then
    DL_OK=1
    USED_SRC="mirror"
  fi
fi`, stageDir, sshclient.ShQuote(bundleIR), stageDir, stageDir)
	}

	dlCmd := mcArchSelfHealSh + mcFetchFileSh + fmt.Sprintf(`rm -rf %[1]s && mkdir -p %[1]s
DL_OK=0
USED_SRC=%[2]s
if mc_fetch_file %[4]s "%[1]s/bundle.tar.gz" 10 150 %[3]s && tar -tzf "%[1]s/bundle.tar.gz" >/dev/null 2>&1; then
  DL_OK=1
fi
%[6]s
%[5]s
if [ "$DL_OK" != "1" ]; then
  echo "MC_DL_FAIL: ${MC_LAST_DL_ERR:-download failed}" >&2
  exit 42
fi
tar -xzf "%[1]s/bundle.tar.gz" -C "%[1]s" || exit 42
[ -d "%[1]s/bin" ] || exit 42
echo "USED_SRC=$USED_SRC"
`, stageDir, sshclient.ShQuote(src), priInsec, sshclient.ShQuote(dlURL), inlineFb, altFb)

	dlRes := h.runOnServer(srv, dlCmd, 240*time.Second)
	usedSrc := src
	if strings.Contains(dlRes.Output, "USED_SRC=master") {
		usedSrc = "master"
	} else if strings.Contains(dlRes.Output, "USED_SRC=github") {
		usedSrc = "github"
	} else if strings.Contains(dlRes.Output, "USED_SRC=mirror") {
		usedSrc = "mirror"
	}

	// Tier 3 & Tier 4: Master Cache HTTP pull -> Direct SSH/Peer base64 bundle push (works even behind strict NAT/firewalls!)
	if dlRes.Err != nil {
		updateJob(func(j *ServerLiveSetupJob) {
			j.Percent = 14
			j.Stage = "Primary failed — switching to Master Server Cache..."
			j.StageFa = "دانلود مستقیم ناموفق — دریافت سریع از کش سرور مستر..."
		})
		if cerr := h.ensureCachedFileEx(action == "fresh" || !h.isCachedBundleCurrent(srvArch, cachedBundlePath), "bundle/"+archBundleFile, bundleGH, bundleIR); cerr == nil {
			masterURL := h.masterDistBaseURL(h.createDistToken()) + "/bundle/" + archBundleFile
			fbCmd := mcArchSelfHealSh + mcFetchFileSh + fmt.Sprintf(`rm -rf %[1]s && mkdir -p %[1]s
mc_fetch_file %[2]s "%[1]s/bundle.tar.gz" 10 150 1 && tar -tzf "%[1]s/bundle.tar.gz" >/dev/null 2>&1 && tar -xzf "%[1]s/bundle.tar.gz" -C "%[1]s" && [ -d "%[1]s/bin" ] && echo "USED_SRC=master"
`, stageDir, sshclient.ShQuote(masterURL))
			dlRes = h.runOnServer(srv, fbCmd, 180*time.Second)
			usedSrc = "master"
			if dlRes.Err != nil {
				updateJob(func(j *ServerLiveSetupJob) {
					j.Percent = 16
					j.Stage = "Master HTTP blocked — pushing cores directly over Peer/SSH..."
					j.StageFa = "انتقال مستقیم هسته‌ها از طریق کانال SSH/Peer..."
				})
				if perr := h.pushCachedBundleDirect(srv, cachedBundlePath, stageDir); perr == nil {
					dlRes = sshclient.Result{Output: "USED_SRC=master-push"}
					usedSrc = "master-push"
				} else {
					dlRes = sshclient.Result{Err: perr}
				}
			}
		}
	}

	if dlRes.Err != nil {
		errTxt := dlRes.Err.Error()
		updateJob(func(j *ServerLiveSetupJob) {
			j.Running = false
			j.Done = true
			j.OK = false
			j.Error = "Bundle download failed: " + errTxt
			j.Stage = "Bundle download failed"
			j.StageFa = "دانلود باندل ناموفق بود"
		})
		return
	}

	updateJob(func(j *ServerLiveSetupJob) {
		j.Percent = 18
		j.SourceUsed = usedSrc
	})

	if checkPausedOrCanceled() {
		return
	}

	// Step 2 (Fresh Install / Clean Install): Wipe previous managed engine binaries cleanly while keeping all tunnels
	if action == "fresh" {
		updateJob(func(j *ServerLiveSetupJob) {
			j.Percent = 21
			j.Stage = "Clean Install: removing all previous engine binaries (tunnels kept)..."
			j.StageFa = "کلین اینستال: حذف کامل موتورهای قبلی (تانل‌ها حفظ می‌شوند)..."
		})
		wipeCmd := fmt.Sprintf(`for b in bh backhaul rathole paqet mpulse backpack eztunnel xray wattun wattun-wprobe; do
  rm -f "/usr/local/bin/$b" 2>/dev/null || true
  if [ -f "%s/bin/$b" ] && [ -f "/usr/bin/$b" ]; then
    rm -f "/usr/bin/$b" 2>/dev/null || true
  fi
done
hash -r 2>/dev/null || true`, stageDir)
		_ = h.runOnServer(srv, wipeCmd, 20*time.Second)
	}

	// Step 3: Two-Stage Installation — Stage 1: Tunnel Engines (priority), Stage 2: Prerequisites & Tools
	hasStage1, hasStage2 := false, false
	for _, sp := range specs {
		if isStage1TunnelEngine(sp.Key) {
			hasStage1 = true
		} else {
			hasStage2 = true
		}
	}
	twoStage := hasStage1 && hasStage2
	kernelDoneEarly := false

	total := len(specs)
	okCnt, failCnt := 0, 0
	updatedEngines := map[string]bool{}
	for i, sp := range specs {
		if checkPausedOrCanceled() {
			return
		}
		// Transition from Stage 1 (Tunnel Engines) to Stage 2 (Prerequisites): enable kernel modules immediately so tunnels are ready!
		if twoStage && !kernelDoneEarly && !isStage1TunnelEngine(sp.Key) {
			kernelDoneEarly = true
			if action != "engine" && action != "update" && action != "prereqs_only" {
				updateJob(func(j *ServerLiveSetupJob) {
					j.Stage = "Stage 1/2 complete — configuring kernel modules..."
					j.StageFa = "مرحله ۱/۲ (موتورها) تمام شد — تنظیم ماژول‌های کرنل..."
				})
				_ = h.runOnServer(srv, kernelModulesCmd+"\nsysctl -w net.ipv6.bindv6only=0 >/dev/null 2>&1 || true", 20*time.Second)
			}
		}
		startPct := 24 + int(float64(i)/float64(total)*62)
		endPct := 24 + int(float64(i+1)/float64(total)*62)
		stPrefixEn, stPrefixFa := "", ""
		if twoStage {
			if isStage1TunnelEngine(sp.Key) {
				stPrefixEn = "Stage 1/2 (Engines): "
				stPrefixFa = "مرحله ۱/۲ (موتورها): "
			} else {
				stPrefixEn = "Stage 2/2 (Prerequisites): "
				stPrefixFa = "مرحله ۲/۲ (پیش‌نیازها): "
			}
		}
		updateJob(func(j *ServerLiveSetupJob) {
			j.Percent = startPct
			j.CurrentEngine = sp.Key
			j.Stage = fmt.Sprintf("%sInstalling %s (%d/%d)...", stPrefixEn, sp.Label, i+1, total)
			j.StageFa = fmt.Sprintf("%sدر حال نصب %s (%d از %d)...", stPrefixFa, sp.Label, i+1, total)
			if es := j.Engines[sp.Key]; es != nil {
				es.State = "installing"
			}
		})

		masterSingleURL := ""
		if fi, serr := os.Stat(filepath.Join(h.cacheDir(), "engines", sp.Bin+"-"+srvArch)); serr == nil && !fi.IsDir() && fi.Size() > 16 {
			masterSingleURL = h.masterDistBaseURL(h.createDistToken()) + "/engines/" + sp.Bin + "-" + srvArch
		} else if srvArch == "amd64" {
			if fi, serr := os.Stat(filepath.Join(h.cacheDir(), "engines", sp.Bin)); serr == nil && !fi.IsDir() && fi.Size() > 16 {
				masterSingleURL = h.masterDistBaseURL(h.createDistToken()) + "/engines/" + sp.Bin
			}
		}

		fallbackSingle := ""
		liveMPVerForStep := ""
		if sp.Bin == "mpulse" {
			var mpPreferMirror bool
			liveMPVerForStep, mpPreferMirror = h.probeMPulseSources(irBase)
			ghStandalone := "https://github.com/htzserv/MControl/releases/download/bundle-latest/mpulse-linux-" + srvArch
			mpBase := defaultMPulseMirrorBase
			if irBase != "" {
				mpBase = irBase + "/mpulse"
			}
			ts := strconv.FormatInt(time.Now().Unix(), 10)
			mpMirrorURLs := dedupeNonEmpty(
				mpBase+"/mpulse-linux-"+srvArch+"?t="+ts,
				defaultMPulseMirrorBase+"/mpulse-linux-"+srvArch+"?t="+ts,
			)
			qMirror := make([]string, 0, len(mpMirrorURLs))
			for _, u := range mpMirrorURLs {
				qMirror = append(qMirror, sshclient.ShQuote(u))
			}
			mirrorListStr := strings.Join(qMirror, " ")
			masterFbSnip := ""
			if masterSingleURL != "" {
				masterFbSnip = fmt.Sprintf(`
if [ ! -s "$SRC" ] || ! mc_elf_arch_ok "$SRC"; then
  if mc_fetch_file %s "${SRC}.live" 8 25 1 && mc_elf_arch_ok "${SRC}.live"; then
    mv -f "${SRC}.live" "$SRC"
  else
    rm -f "${SRC}.live" 2>/dev/null || true
  fi
fi`, sshclient.ShQuote(masterSingleURL))
			}

			if src == "github" && !mpPreferMirror {
				// Foreign server when GitHub bundle-latest is up to date: fetch from GitHub standalone FIRST.
				fallbackSingle = fmt.Sprintf(`
MP_LIVE_TMP="${SRC}.live"
if mc_fetch_file %s "$MP_LIVE_TMP" 8 25 0 && mc_elf_arch_ok "$MP_LIVE_TMP"; then
  mv -f "$MP_LIVE_TMP" "$SRC"
else
  rm -f "$MP_LIVE_TMP" 2>/dev/null || true
fi%s
if [ ! -s "$SRC" ] || ! mc_elf_arch_ok "$SRC"; then
  for _mpu in %s; do
    if mc_fetch_file "$_mpu" "$MP_LIVE_TMP" 6 18 0 && mc_elf_arch_ok "$MP_LIVE_TMP"; then
      mv -f "$MP_LIVE_TMP" "$SRC"
      break
    fi
    rm -f "$MP_LIVE_TMP" 2>/dev/null || true
  done
fi`, sshclient.ShQuote(ghStandalone), masterFbSnip, mirrorListStr)
			} else if src == "mirror" || (src == "github" && mpPreferMirror) {
				// Iran server: prefer live ParsPack binary (deduplicated, 6s stall-protected), then bundle/GitHub/Master.
				fallbackSingle = fmt.Sprintf(`
MP_LIVE_TMP="${SRC}.live"
for _mpu in %s; do
  if mc_fetch_file "$_mpu" "$MP_LIVE_TMP" 6 20 0 && mc_elf_arch_ok "$MP_LIVE_TMP"; then
    mv -f "$MP_LIVE_TMP" "$SRC"
    break
  fi
  rm -f "$MP_LIVE_TMP" 2>/dev/null || true
done
if [ ! -s "$SRC" ] || ! mc_elf_arch_ok "$SRC"; then
  if mc_fetch_file %s "$MP_LIVE_TMP" 8 25 0 && mc_elf_arch_ok "$MP_LIVE_TMP"; then
    mv -f "$MP_LIVE_TMP" "$SRC"
  else
    rm -f "$MP_LIVE_TMP" 2>/dev/null || true
  fi
fi%s`, mirrorListStr, sshclient.ShQuote(ghStandalone), masterFbSnip)
			} else {
				// Master mode: keep $SRC from Master bundle; only fall back if missing/invalid.
				fallbackSingle = masterFbSnip + fmt.Sprintf(`
if [ ! -s "$SRC" ] || ! mc_elf_arch_ok "$SRC"; then
  for _mpu in %s %s; do
    if mc_fetch_file "$_mpu" "${SRC}.live" 6 20 0 && mc_elf_arch_ok "${SRC}.live"; then
      mv -f "${SRC}.live" "$SRC"
      break
    fi
    rm -f "${SRC}.live" 2>/dev/null || true
  done
fi`, sshclient.ShQuote(ghStandalone), mirrorListStr)
			}
		} else {
			if masterSingleURL != "" {
				fallbackSingle = fmt.Sprintf(`if [ ! -s "$SRC" ]; then mc_fetch_file %s "$SRC" 8 25 1 || rm -f "$SRC"; fi`, sshclient.ShQuote(masterSingleURL))
			}
			if sp.Bin == "wattun" || sp.Bin == "backpack" || sp.Bin == "eztunnel" || sp.Bin == "paqet" || sp.Bin == "bh" || sp.Bin == "xray" || sp.Bin == "curl" || sp.Bin == "unzip" || sp.Bin == "rathole" {
				ghStandalone := "https://github.com/htzserv/MControl/releases/download/bundle-latest/" + sp.Bin + "-linux-" + srvArch
				irStandalone := ""
				if irBase != "" {
					irStandalone = irBase + "/" + sp.Bin + "-linux-" + srvArch + "?t=" + strconv.FormatInt(time.Now().Unix(), 10)
				}
				var standaloneURLs []string
				if src == "mirror" {
					standaloneURLs = dedupeNonEmpty(irStandalone, ghStandalone)
				} else {
					standaloneURLs = dedupeNonEmpty(ghStandalone, irStandalone)
				}
				for _, su := range standaloneURLs {
					fallbackSingle += fmt.Sprintf(`
if [ ! -s "$SRC" ]; then
  mc_fetch_file %s "$SRC" 8 25 0 || rm -f "$SRC"
fi`, sshclient.ShQuote(su))
				}
				if sp.Bin == "backpack" {
					bpTar := "https://github.com/AminMGMT/BackPack/releases/latest/download/backpack_linux_" + srvArch + ".tar.gz"
					fallbackSingle += fmt.Sprintf(`
if [ ! -s "$SRC" ] || ! mc_elf_arch_ok "$SRC"; then
  _BPD=$(mktemp -d)
  if mc_fetch_file %s "$_BPD/bp.tgz" 8 40 0 && tar -xzf "$_BPD/bp.tgz" -C "$_BPD" 2>/dev/null; then
    _BB=$(find "$_BPD" -maxdepth 3 -type f -name 'backpack' | head -n1)
    [ -n "$_BB" ] && mc_elf_arch_ok "$_BB" && cp -f "$_BB" "$SRC"
  fi
  rm -rf "$_BPD"
fi`, sshclient.ShQuote(bpTar))
				} else if sp.Bin == "eztunnel" {
					ezArch := "x86_64"
					if srvArch == "arm64" {
						ezArch = "aarch64"
					}
					ezTar := "https://github.com/B3hnamR/EZTunnel/releases/latest/download/eztunnel-linux-" + ezArch + ".tar.gz"
					fallbackSingle += fmt.Sprintf(`
if [ ! -s "$SRC" ] || ! mc_elf_arch_ok "$SRC"; then
  _EZD=$(mktemp -d)
  if mc_fetch_file %s "$_EZD/ez.tgz" 10 60 0 && tar -xzf "$_EZD/ez.tgz" -C "$_EZD" 2>/dev/null; then
    _EB=$(find "$_EZD" -maxdepth 4 -type f -name 'eztunnel' | head -n1)
    [ -n "$_EB" ] && mc_elf_arch_ok "$_EB" && cp -f "$_EB" "$SRC"
  fi
  rm -rf "$_EZD"
fi`, sshclient.ShQuote(ezTar))
				} else if sp.Bin == "paqet" {
					pqApi := "https://api.github.com/repos/behzadea12/Paqet-Tunnel-Manager/releases/latest"
					fallbackSingle += fmt.Sprintf(`
if [ ! -s "$SRC" ] || ! mc_elf_arch_ok "$SRC"; then
  _PQD=$(mktemp -d)
  _PQU=$(curl -fsSL --connect-timeout 10 --max-time 15 %s 2>/dev/null | grep -oE 'https://[^"]+paqet-linux-%s[^"]*\.tar\.gz' | head -n1 || true)
  if [ -n "$_PQU" ] && mc_fetch_file "$_PQU" "$_PQD/pq.tgz" 10 60 0 && tar -xzf "$_PQD/pq.tgz" -C "$_PQD" 2>/dev/null; then
    _PB=$(find "$_PQD" -maxdepth 3 -type f -name 'paqet*' ! -name '*.tar.gz' ! -name '*.tgz' ! -name 'SHA256SUMS*' | head -n1)
    [ -n "$_PB" ] && mc_elf_arch_ok "$_PB" && cp -f "$_PB" "$SRC"
  fi
  rm -rf "$_PQD"
fi`, sshclient.ShQuote(pqApi), srvArch)
				}
			}
		}
		// Special path for APT system package manager & core OS prerequisites
		if sp.Key == "apt" {
			aptCmd := `export DEBIAN_FRONTEND=noninteractive
APT_OPTS="-o Acquire::ForceIPv4=true -o Acquire::http::Timeout=8 -o Acquire::https::Timeout=8 -o Acquire::Retries=1 -o Dpkg::Options::=--force-confold"
if command -v apt-get >/dev/null 2>&1; then
  MISSING=""
  for pkg in ca-certificates curl unzip jq iproute2 iptables socat; do
    dpkg -s "$pkg" >/dev/null 2>&1 || MISSING="$MISSING $pkg"
  done
  NEED_SSL=0
  ldconfig -p 2>/dev/null | grep -q 'libssl\.so\.3' || NEED_SSL=1
  if [ -n "$MISSING" ] || [ "$NEED_SSL" = "1" ]; then
    timeout 12 dpkg --configure -a >/dev/null 2>&1 || true
    timeout 18 apt-get $APT_OPTS update -qq >/dev/null 2>&1 || true
    if [ -n "$MISSING" ]; then
      timeout 25 apt-get $APT_OPTS install -y -qq $MISSING >/dev/null 2>&1 || true
    fi
    if [ "$NEED_SSL" = "1" ]; then
      timeout 20 apt-get $APT_OPTS install -y -qq libssl3 >/dev/null 2>&1 || timeout 20 apt-get $APT_OPTS install -y -qq libssl3t64 >/dev/null 2>&1 || true
    fi
  fi
  VER=$(apt-get --version 2>&1 | head -n 1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1)
  echo "MC_ENG_OK|${VER:-OK}"
elif command -v dnf >/dev/null 2>&1; then
  VER=$(dnf --version 2>&1 | head -n 1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1)
  echo "MC_ENG_OK|dnf ${VER:-OK}"
elif command -v yum >/dev/null 2>&1; then
  VER=$(yum --version 2>&1 | head -n 1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1)
  echo "MC_ENG_OK|yum ${VER:-OK}"
else
  echo "MC_ENG_FAIL|no apt/dnf/yum found"
fi`
			if action != "engine" {
				aptCmd = `if command -v apt-get >/dev/null 2>&1; then
  VER=$(apt-get --version 2>&1 | head -n 1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1)
  echo "MC_ENG_OK|${VER:-OK}"
  exit 0
elif command -v dnf >/dev/null 2>&1; then
  VER=$(dnf --version 2>&1 | head -n 1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1)
  echo "MC_ENG_OK|dnf ${VER:-OK}"
  exit 0
elif command -v yum >/dev/null 2>&1; then
  VER=$(yum --version 2>&1 | head -n 1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1)
  echo "MC_ENG_OK|yum ${VER:-OK}"
  exit 0
fi
` + aptCmd
			}
			oneRes := h.runOnServer(srv, aptCmd, 60*time.Second)
			engOK, engVer, engErr := false, "", ""
			for _, ln := range strings.Split(oneRes.Output, "\n") {
				ln = strings.TrimSpace(ln)
				if strings.HasPrefix(ln, "MC_ENG_OK|") {
					engOK = true
					engVer = strings.TrimSpace(strings.TrimPrefix(ln, "MC_ENG_OK|"))
					break
				}
				if strings.HasPrefix(ln, "MC_ENG_FAIL|") {
					engErr = strings.TrimSpace(strings.TrimPrefix(ln, "MC_ENG_FAIL|"))
				}
			}
			if !engOK && engErr == "" {
				if oneRes.Err != nil {
					engErr = oneRes.Err.Error()
				} else {
					engErr = "apt check failed"
				}
			}
			if engOK {
				okCnt++
				updatedEngines[sp.Key] = true
			} else {
				failCnt++
			}
			updateJob(func(j *ServerLiveSetupJob) {
				j.Percent = endPct
				j.OKCount = okCnt
				j.FailCount = failCnt
				if es := j.Engines[sp.Key]; es != nil {
					if engOK {
						es.State = "done"
						es.Version = engVer
						es.Error = ""
					} else {
						es.State = "failed"
						es.Error = engErr
					}
				}
			})
			continue
		}

		aptFallback := ""
		if sp.Bin == "jq" || sp.Bin == "iperf3" || sp.Bin == "curl" || sp.Bin == "unzip" {
			aptFallback = fmt.Sprintf(`
if [ "$INSTALLED" != "1" ]; then
  if [ "%[1]s" = "curl" ] || [ "%[1]s" = "unzip" ]; then
    command -v %[1]s >/dev/null 2>&1 && INSTALLED=1 || true
  fi
fi
if [ "$INSTALLED" != "1" ]; then
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq %[1]s >/dev/null 2>&1 && INSTALLED=1 || true
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q %[1]s >/dev/null 2>&1 && INSTALLED=1 || true
  fi
fi`, sp.Bin)
		}

		symLink := ""
		if sp.Bin == "bh" {
			symLink = `ln -sf /usr/local/bin/bh /usr/local/bin/backhaul 2>/dev/null || true`
		}

		verExtract := `raw=$(timeout 2 "$TARGET" --version 2>&1 || timeout 2 "$TARGET" -v 2>&1 || true)`
		switch sp.Key {
		case "backhaul":
			verExtract = `raw=$(timeout 2 "$TARGET" -v 2>&1 || timeout 2 "$TARGET" --version 2>&1 || true)`
		case "xray":
			verExtract = `raw=$(timeout 2 "$TARGET" version 2>&1 | head -n 2 || true)`
		case "paqet":
			verExtract = `raw=$(timeout 2 "$TARGET" version 2>&1 | grep -i '^Version:' | head -n 1 || timeout 2 "$TARGET" version 2>&1 | head -n 2 || true)`
		case "rathole":
			verExtract = `raw=$(timeout 2 "$TARGET" --version 2>&1 || timeout 2 "$TARGET" -V 2>&1 || true)
rv=$(printf '%s\n' "$raw" | grep -iE 'Build[[:space:]]+Version|Package[[:space:]]+Version|Semver' | head -n 1 || true)
[ -z "$rv" ] && rv=$(printf '%s\n' "$raw" | grep -iE '^rathole[[:space:]]+v?[0-9]+\.[0-9]+' | head -n 1 || true)
[ -z "$rv" ] && rv=$(printf '%s\n' "$raw" | grep -ivE 'timestamp|commit|rustc|cargo|target|profile|features|date' | grep -E 'v?[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1 || true)
raw="$rv"`
		case "speedtest":
			verExtract = `raw=$(timeout 2 "$TARGET" --accept-license --accept-gdpr --version 2>&1 || timeout 2 "$TARGET" --version 2>&1 || true)`
		case "unzip":
			verExtract = `raw=$(timeout 2 "$TARGET" -v 2>&1 | head -n 2 || true)`
		case "gost":
			verExtract = `raw=$(timeout 2 "$TARGET" -V 2>&1 | head -n 1 || true)`
		case "wattun":
			verExtract = `raw=$(timeout 2 "$TARGET" -version 2>&1 || true)`
		case "backpack":
			verExtract = `raw=$(timeout 2 "$TARGET" -v 2>&1 | head -n 1 || true)`
		case "eztunnel":
			verExtract = `raw=$(timeout 2 "$TARGET" --version 2>&1 | head -n 1 || true)`
		case "mpulse":
			verExtract = `raw=$(timeout 2 "$TARGET" --version 2>&1 | head -n 1 || true)`
		case "curl":
			verExtract = `raw=$(timeout 2 "$TARGET" --version 2>&1 | head -n 1 || true)`
		}

		skipPrereqBlock := ""
		if !isStage1TunnelEngine(sp.Key) && action != "engine" {
			skipPrereqBlock = fmt.Sprintf(`EX_TGT=$(command -v %[1]s 2>/dev/null || ([ -x "/usr/local/bin/%[1]s" ] && echo "/usr/local/bin/%[1]s") || ([ -x "/usr/bin/%[1]s" ] && echo "/usr/bin/%[1]s") || true)
if [ -n "$EX_TGT" ]; then
  EX_RC=0; EX_OUT=""
  case "%[1]s" in
    speedtest)   EX_OUT=$(timeout 2 "$EX_TGT" --accept-license --accept-gdpr --version 2>&1); EX_RC=$? ;;
    unzip)       EX_OUT=$(timeout 2 "$EX_TGT" -v 2>&1); EX_RC=$? ;;
    curl)        EX_OUT=$(timeout 2 "$EX_TGT" --version 2>&1); EX_RC=$? ;;
    *)           EX_OUT=$(timeout 2 "$EX_TGT" --version 2>&1); EX_RC=$? ;;
  esac
  if [ "$EX_RC" -ne 126 ] && [ "$EX_RC" -ne 127 ]; then
    TARGET="$EX_TGT"
    %[2]s
    VER=$(printf '%%s\n' "$raw" | head -n 6 | sed -E 's/\x1B\[[0-9;]*[mK]//g' | grep -oE 'v?[0-9]+\.[0-9]+(\.[0-9]+)?([-._][A-Za-z0-9]+)*' | head -n 1)
    echo "MC_ENG_OK|${VER:-OK}"
    exit 0
  fi
fi
`, sp.Bin, verExtract)
		}

		pqStaticURLsArg := ""
		if sp.Bin == "paqet" {
			pqStatGH := "https://github.com/htzserv/MControl/releases/download/bundle-latest/paqet-static-linux-" + srvArch
			pqStatIR := ""
			if irBase != "" {
				pqStatIR = irBase + "/paqet-static-linux-" + srvArch + "?t=" + strconv.FormatInt(time.Now().Unix(), 10)
			}
			var sList []string
			if src == "mirror" {
				sList = dedupeNonEmpty(pqStatIR, pqStatGH)
			} else {
				sList = dedupeNonEmpty(pqStatGH, pqStatIR)
			}
			qStat := make([]string, 0, len(sList))
			for _, u := range sList {
				qStat = append(qStat, sshclient.ShQuote(u))
			}
			pqStaticURLsArg = strings.Join(qStat, " ")
		}

		oneCmd := mcArchSelfHealSh + mcFetchFileSh + fmt.Sprintf(`%[7]sSRC="%[1]s/bin/%[2]s"
%[3]s
INSTALLED=0
ERR_MSG=""
if [ -s "$SRC" ]; then
  VALID=1
  if ! mc_elf_arch_ok "$SRC"; then
    VALID=0
    ERR_MSG="binary CPU architecture mismatch (need %[8]s)"
  fi
  if [ "$VALID" = "1" ]; then
    [ "%[2]s" != "curl" ] && [ "%[2]s" != "unzip" ] && [ -f "/usr/bin/%[2]s" ] && rm -f "/usr/bin/%[2]s" 2>/dev/null || true
    if install -m 755 "$SRC" "/usr/local/bin/%[2]s.mcnew" 2>/dev/null && mv -f "/usr/local/bin/%[2]s.mcnew" "/usr/local/bin/%[2]s" 2>/dev/null; then
      %[4]s
      INSTALLED=1
    else
      rm -f "/usr/local/bin/%[2]s.mcnew" 2>/dev/null || true
      ERR_MSG="install permission/io error"
    fi
  fi
else
  ERR_MSG="missing from bundle${MC_LAST_DL_ERR:+ ($MC_LAST_DL_ERR)}"
fi
%[5]s
hash -r 2>/dev/null || true
TARGET=$(command -v %[2]s 2>/dev/null || ([ -x "/usr/local/bin/%[2]s" ] && echo "/usr/local/bin/%[2]s") || true)
if [ "$INSTALLED" = "1" ] && [ -n "$TARGET" ]; then
  EXEC_RC=0; EXEC_OUT=""
  case "%[2]s" in
    bh|backhaul) EXEC_OUT=$(timeout 2 "$TARGET" -v 2>&1); EXEC_RC=$? ;;
    xray)        EXEC_OUT=$(timeout 2 "$TARGET" version 2>&1); EXEC_RC=$? ;;
    paqet)
      EXEC_OUT=$(timeout 2 "$TARGET" version 2>&1); EXEC_RC=$?
      PQ_BAD=0
      if [ "$EXEC_RC" -eq 126 ] || [ "$EXEC_RC" -eq 127 ] || printf '%%s\n' "$EXEC_OUT" | grep -qiE 'GLIBC_|cannot open shared object|libpcap|Exec format error'; then
        PQ_BAD=1
      fi
      if [ "$PQ_BAD" = "1" ] && ! printf '%%s\n' "$EXEC_OUT" | grep -qi 'GLIBC_'; then
        if command -v apt-get >/dev/null 2>&1; then
          DEBIAN_FRONTEND=noninteractive timeout 20 apt-get -o Acquire::ForceIPv4=true -qq update >/dev/null 2>&1 || true
          DEBIAN_FRONTEND=noninteractive timeout 30 apt-get -o Acquire::ForceIPv4=true -qq install -y libpcap0.8 >/dev/null 2>&1 \
            || DEBIAN_FRONTEND=noninteractive timeout 30 apt-get -o Acquire::ForceIPv4=true -qq install -y libpcap0.8t64 >/dev/null 2>&1 || true
        elif command -v dnf >/dev/null 2>&1; then
          timeout 25 dnf install -y -q libpcap >/dev/null 2>&1 || true
        elif command -v yum >/dev/null 2>&1; then
          timeout 25 yum install -y -q libpcap >/dev/null 2>&1 || true
        elif command -v apk >/dev/null 2>&1; then
          timeout 20 apk add --no-cache libpcap >/dev/null 2>&1 || true
        fi
        if ! ldconfig -p 2>/dev/null | grep -q 'libpcap\.so\.0\.8'; then
          for _ld in /usr/lib64 /usr/lib /lib64 /lib /usr/lib/x86_64-linux-gnu /usr/lib/aarch64-linux-gnu; do
            [ -e "$_ld/libpcap.so.1" ] && [ ! -e "$_ld/libpcap.so.0.8" ] && ln -sf libpcap.so.1 "$_ld/libpcap.so.0.8" 2>/dev/null || true
          done
        fi
        ldconfig >/dev/null 2>&1 || true
        EXEC_OUT=$(timeout 2 "$TARGET" version 2>&1); EXEC_RC=$?
        PQ_BAD=0
        if [ "$EXEC_RC" -eq 126 ] || [ "$EXEC_RC" -eq 127 ] || printf '%%s\n' "$EXEC_OUT" | grep -qiE 'GLIBC_|cannot open shared object|libpcap|Exec format error'; then
          PQ_BAD=1
        fi
      fi
      if [ "$PQ_BAD" = "1" ]; then
        _PQ_ST_OK=0
        if [ -s "%[1]s/bin/paqet-static" ] && mc_elf_arch_ok "%[1]s/bin/paqet-static"; then
          install -m 755 "%[1]s/bin/paqet-static" /usr/local/bin/paqet.mcnew 2>/dev/null && mv -f /usr/local/bin/paqet.mcnew /usr/local/bin/paqet 2>/dev/null && _PQ_ST_OK=1
        fi
        if [ "$_PQ_ST_OK" != "1" ]; then
          _PQF=$(mktemp -d)
          for _su in %[9]s; do
            if mc_fetch_file "$_su" "$_PQF/paqet-static" 8 30 0 && mc_elf_arch_ok "$_PQF/paqet-static"; then
              install -m 755 "$_PQF/paqet-static" /usr/local/bin/paqet.mcnew 2>/dev/null && mv -f /usr/local/bin/paqet.mcnew /usr/local/bin/paqet 2>/dev/null && _PQ_ST_OK=1 && break
            fi
          done
          if [ "$_PQ_ST_OK" != "1" ]; then
            _PQFU=$(curl -fsSL --connect-timeout 10 --max-time 15 "https://api.github.com/repos/hanselime/paqet/releases/latest" 2>/dev/null | grep -oE 'https://[^"]+paqet-linux-%[8]s[^"]*\.tar\.gz' | head -n1 || true)
            [ -z "$_PQFU" ] && _PQFU="https://github.com/hanselime/paqet/releases/download/v1.0.0-alpha.22/paqet-linux-%[8]s-v1.0.0-alpha.22.tar.gz"
            if mc_fetch_file "$_PQFU" "$_PQF/pq.tgz" 10 45 0 && tar -xzf "$_PQF/pq.tgz" -C "$_PQF" 2>/dev/null; then
              _PQFB=$(find "$_PQF" -maxdepth 3 -type f -name 'paqet*' ! -name '*.tar.gz' ! -name '*.tgz' ! -name 'SHA256SUMS*' | head -n1)
              if [ -n "$_PQFB" ] && mc_elf_arch_ok "$_PQFB"; then
                install -m 755 "$_PQFB" /usr/local/bin/paqet.mcnew 2>/dev/null && mv -f /usr/local/bin/paqet.mcnew /usr/local/bin/paqet 2>/dev/null && _PQ_ST_OK=1
              fi
            fi
          fi
          rm -rf "$_PQF"
        fi
        if [ "$_PQ_ST_OK" = "1" ]; then
          TARGET="/usr/local/bin/paqet"
          EXEC_OUT=$(timeout 2 "$TARGET" version 2>&1); EXEC_RC=$?
          PQ_BAD=0
          if [ "$EXEC_RC" -eq 126 ] || [ "$EXEC_RC" -eq 127 ] || printf '%%s\n' "$EXEC_OUT" | grep -qiE 'GLIBC_|cannot open shared object|libpcap|Exec format error'; then
            PQ_BAD=1
          else
            mkdir -p /usr/local/etc 2>/dev/null || true
            touch /usr/local/etc/mc-paqet-static 2>/dev/null || true
          fi
        fi
      else
        rm -f /usr/local/etc/mc-paqet-static 2>/dev/null || true
      fi
      [ "$PQ_BAD" = "1" ] && EXEC_RC=127
      ;;
    speedtest)   EXEC_OUT=$(timeout 2 "$TARGET" --accept-license --accept-gdpr --version 2>&1); EXEC_RC=$? ;;
    unzip)       EXEC_OUT=$(timeout 2 "$TARGET" -v 2>&1); EXEC_RC=$? ;;
    gost)        EXEC_OUT=$(timeout 2 "$TARGET" -V 2>&1); EXEC_RC=$? ;;
    mpulse)      EXEC_OUT=$(timeout 2 "$TARGET" --version 2>&1); EXEC_RC=$? ;;
    backpack)    EXEC_OUT=$(timeout 2 "$TARGET" -v 2>&1); EXEC_RC=$? ;;
    eztunnel)    EXEC_OUT=$(timeout 2 "$TARGET" --version 2>&1); EXEC_RC=$? ;;
    wattun)      EXEC_OUT=$(timeout 2 "$TARGET" -version 2>&1); EXEC_RC=$? ;;
    curl)        EXEC_OUT=$(timeout 2 "$TARGET" --version 2>&1); EXEC_RC=$? ;;
    *)           EXEC_OUT=$(timeout 2 "$TARGET" --version 2>&1); EXEC_RC=$? ;;
  esac
  if [ "$EXEC_RC" -eq 126 ] || [ "$EXEC_RC" -eq 127 ] || printf '%%s\n' "$EXEC_OUT" | grep -qiE 'GLIBC_|cannot open shared object|Exec format error'; then
    EXEC_HINT=$(printf '%%s\n' "$EXEC_OUT" | tr '\r\n' ' ' | sed -E 's/[[:space:]]+/ /g' | cut -c1-140)
    rm -f "/usr/local/bin/%[2]s" 2>/dev/null || true
    echo "MC_ENG_FAIL|incompatible binary (exit $EXEC_RC): ${EXEC_HINT:-missing GLIBC or wrong arch}"
  else
    %[6]s
    VER=$(printf '%%s\n' "$raw" | head -n 6 | sed -E 's/\x1B\[[0-9;]*[mK]//g' | grep -oE 'v?[0-9]+\.[0-9]+(\.[0-9]+)?([-._][A-Za-z0-9]+)*' | head -n 1)
    [ "%[2]s" = "paqet" ] && [ -f /usr/local/etc/mc-paqet-static ] && [ -n "$VER" ] && VER="${VER} (static)"
    echo "MC_ENG_OK|$VER"
  fi
else
  echo "MC_ENG_FAIL|${ERR_MSG:-install failed}"
fi
`, stageDir, sp.Bin, fallbackSingle, symLink, aptFallback, verExtract, skipPrereqBlock, srvArch, pqStaticURLsArg)

		oneTmo := 35 * time.Second
		if sp.Bin == "mpulse" || sp.Bin == "paqet" {
			oneTmo = 90 * time.Second
		}
		oneRes := h.runOnServer(srv, oneCmd, oneTmo)
		engOK := false
		engVer := ""
		engErr := ""
		for _, ln := range strings.Split(oneRes.Output, "\n") {
			ln = strings.TrimSpace(ln)
			if strings.HasPrefix(ln, "MC_ENG_OK|") {
				engOK = true
				engVer = strings.TrimSpace(strings.TrimPrefix(ln, "MC_ENG_OK|"))
				break
			}
			if strings.HasPrefix(ln, "MC_ENG_FAIL|") {
				engErr = strings.TrimSpace(strings.TrimPrefix(ln, "MC_ENG_FAIL|"))
			}
		}
		// Guaranteed fallback for BackPack: push binary directly from Master over SSH/Peer if remote fetch failed!
		if !engOK && sp.Bin == "backpack" && !checkPausedOrCanceled() {
			updateJob(func(j *ServerLiveSetupJob) {
				j.Stage = "Pushing BackPack directly from Master over SSH/Peer..."
				j.StageFa = "انتقال مستقیم BackPack از سرور مستر..."
			})
			if localBP, berr := h.ensureBackPackCachedOnMaster(srvArch); berr == nil {
				if perr := h.pushSingleBinaryDirect(srv, localBP, "/usr/local/bin/backpack"); perr == nil {
					vr := h.runOnServer(srv, `timeout 2 /usr/local/bin/backpack -v 2>&1 | head -n 1 | grep -oE 'v?[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1`, 8*time.Second)
					engOK = true
					engVer = strings.TrimSpace(vr.Output)
					if engVer == "" {
						engVer = "OK"
					}
					engErr = ""
				} else {
					engErr = "direct push failed: " + perr.Error()
				}
			}
		}
		// Guaranteed fallback for EZTunnel: push binary directly from Master over SSH/Peer if remote fetch failed!
		if !engOK && sp.Bin == "eztunnel" && !checkPausedOrCanceled() {
			updateJob(func(j *ServerLiveSetupJob) {
				j.Stage = "Pushing EZTunnel directly from Master over SSH/Peer..."
				j.StageFa = "انتقال مستقیم EZTunnel از سرور مستر..."
			})
			if localEZ, eerr := h.ensureEZTunnelCachedOnMaster(srvArch); eerr == nil {
				if perr := h.pushSingleBinaryDirect(srv, localEZ, "/usr/local/bin/eztunnel"); perr == nil {
					vr := h.runOnServer(srv, `timeout 2 /usr/local/bin/eztunnel --version 2>&1 | head -n 1 | grep -oE 'v?[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1`, 8*time.Second)
					engOK = true
					engVer = strings.TrimSpace(vr.Output)
					if engVer == "" {
						engVer = "OK"
					}
					engErr = ""
				} else {
					engErr = "direct push failed: " + perr.Error()
				}
			}
		}
		// Guaranteed fallback for WatTunnel: if mirror/GitHub/bundle failed on target server, push binary directly from Master over SSH/Peer!
		if !engOK && sp.Bin == "wattun" && !checkPausedOrCanceled() {
			updateJob(func(j *ServerLiveSetupJob) {
				j.Stage = "Pushing WatTunnel directly from Master over SSH/Peer..."
				j.StageFa = "انتقال مستقیم WatTunnel از سرور مستر..."
			})
			if localWT, werr := h.ensureWatTunnelCachedOnMaster(srvArch); werr == nil {
				if perr := h.pushSingleBinaryDirect(srv, localWT, "/usr/local/bin/wattun"); perr == nil {
					vr := h.runOnServer(srv, `timeout 2 /usr/local/bin/wattun -version 2>&1 | head -n 1 | grep -oE 'v?[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1`, 8*time.Second)
					engOK = true
					engVer = strings.TrimSpace(vr.Output)
					if engVer == "" {
						engVer = "OK"
					}
					engErr = ""
				} else {
					engErr = "direct push failed: " + perr.Error()
				}
			}
		}
		// Guaranteed fallback for MPulse: if mirror/GitHub/bundle failed OR installed a stale version (< live),
		// push the verified newest binary directly from Master over SSH/Peer!
		mpStepStale := engOK && sp.Bin == "mpulse" && liveMPVerForStep != "" && (engVer == "" || version.Compare(engVer, liveMPVerForStep) < 0)
		if (!engOK || mpStepStale) && sp.Bin == "mpulse" && !checkPausedOrCanceled() {
			updateJob(func(j *ServerLiveSetupJob) {
				j.Stage = "Pushing MPulse directly from Master over SSH/Peer..."
				j.StageFa = "انتقال مستقیم MPulse از سرور مستر..."
			})
			if localMP, merr := h.ensureMPulseCachedOnMaster(srvArch); merr == nil {
				if perr := h.pushSingleBinaryDirect(srv, localMP, "/usr/local/bin/mpulse"); perr == nil {
					vr := h.runOnServer(srv, `timeout 2 /usr/local/bin/mpulse --version 2>&1 | head -n 1 | grep -oE 'v?[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1`, 8*time.Second)
					engOK = true
					engVer = strings.TrimSpace(vr.Output)
					if engVer == "" {
						engVer = "OK"
					}
					engErr = ""
				} else {
					engErr = "direct push failed: " + perr.Error()
				}
			}
		}
		if !engOK && engErr == "" {
			if oneRes.Err != nil {
				engErr = oneRes.Err.Error()
			} else {
				engErr = "install failed"
			}
		}

		if engOK {
			okCnt++
			updatedEngines[sp.Key] = true
		} else {
			failCnt++
		}
		updateJob(func(j *ServerLiveSetupJob) {
			j.Percent = endPct
			j.OKCount = okCnt
			j.FailCount = failCnt
			if es := j.Engines[sp.Key]; es != nil {
				if engOK {
					es.State = "done"
					es.Version = engVer
					es.Error = ""
				} else {
					es.State = "failed"
					es.Error = engErr
				}
			}
		})
	}

	// Step 4: Kernel modules & sysctl (skip if already applied right after Stage 1 engines)
	if !kernelDoneEarly && action != "engine" && action != "update" && action != "prereqs_only" {
		updateJob(func(j *ServerLiveSetupJob) {
			j.Percent = 89
			j.CurrentEngine = ""
			j.Stage = "Configuring kernel modules..."
			j.StageFa = "تنظیم ماژول‌های کرنل..."
		})
		_ = h.runOnServer(srv, kernelModulesCmd+"\nsysctl -w net.ipv6.bindv6only=0 >/dev/null 2>&1 || true", 20*time.Second)
	}

	if checkPausedOrCanceled() {
		return
	}

	// Step 5: Restart active tunnels if needed (surgical for differential "update" — never interrupt unrelated tunnels!)
	if restartTuns {
		if action == "update" {
			var unitsToRestart []string
			if allTuns, terr := h.store.ListTunnels(); terr == nil {
				for _, tu := range allTuns {
					if tu.Status != "active" {
						continue
					}
					if tu.IranServerID != srv.ID && tu.ForeignServerID != srv.ID {
						continue
					}
					engLow := strings.ToLower(strings.TrimSpace(tu.Engine))
					fwdLow := strings.ToLower(strings.TrimSpace(tu.Forwarder))
					if updatedEngines[engLow] || (fwdLow == "realm" && updatedEngines["realm"]) {
						unitsToRestart = append(unitsToRestart, fmt.Sprintf("mcontrol-tun-%d.service", tu.ID))
					}
				}
			}
			if len(unitsToRestart) > 0 {
				updateJob(func(j *ServerLiveSetupJob) {
					j.Percent = 93
					j.Stage = fmt.Sprintf("Restarting %d affected tunnel(s)...", len(unitsToRestart))
					j.StageFa = fmt.Sprintf("در حال ری‌استارت %d تانل مرتبط با هسته آپدیت‌شده...", len(unitsToRestart))
				})
				var sb strings.Builder
				for _, u := range unitsToRestart {
					fmt.Fprintf(&sb, "if systemctl is-active --quiet %s 2>/dev/null; then systemctl restart %s 2>/dev/null || true; fi\n", u, u)
				}
				_ = h.runOnServer(srv, sb.String(), 25*time.Second)
			}
		} else {
			updateJob(func(j *ServerLiveSetupJob) {
				j.Percent = 93
				j.Stage = "Restarting active tunnels..."
				j.StageFa = "در حال ری‌استارت تانل‌های فعال..."
			})
			rstCmd := `for u in /etc/systemd/system/mcontrol-tun-*.service; do
  [ -f "$u" ] || continue
  bn=$(basename "$u")
  if systemctl is-active --quiet "$bn" 2>/dev/null; then
    systemctl restart "$bn" 2>/dev/null || true
  fi
done`
			_ = h.runOnServer(srv, rstCmd, 25*time.Second)
		}
	}

	// Step 5b (Fresh Install): Auto-install & pair MControl Peer Agent if not paired yet
	if action == "fresh" && srv.AuthMode != "peer" && strings.TrimSpace(srv.Password) != "" {
		updateJob(func(j *ServerLiveSetupJob) {
			j.Percent = 95
			j.Stage = "Installing & pairing MControl Peer Agent..."
			j.StageFa = "نصب و اتصال MControl Peer Agent..."
		})
		if _, perr := h.pairServerInternal(srv); perr == nil {
			if freshSrv, ferr := h.store.GetServerWithSecret(srv.ID); ferr == nil && freshSrv != nil {
				srv = freshSrv
			}
		} else {
			log.Printf("fresh install auto-pair skipped/failed on server %d: %v", srv.ID, perr)
		}
	}

	// Step 6: Verify final binary versions & probe server synchronously before marking Done
	updateJob(func(j *ServerLiveSetupJob) {
		j.Percent = 97
		j.Stage = "Verifying installed versions..."
		j.StageFa = "بررسی و تایید نسخه‌های نصب‌شده..."
	})
	h.invalidateServerBinCache(srv.ID)
	_, _ = h.probeServer(srv.ID)
	latest := h.fetchManifestVersionsCached(false)
	finalInfo := h.inspectOneServerBins(srv, latest)
	if finalInfo.Checked {
		h.binCacheMu.Lock()
		h.binStatusCache[srv.ID] = finalInfo
		h.binCacheMu.Unlock()
	}

	finalOK := okCnt > 0
	updateJob(func(j *ServerLiveSetupJob) {
		j.Running = false
		j.Done = true
		j.OK = finalOK
		j.Percent = 100
		j.CurrentEngine = ""
		if finalInfo.Checked {
			fc := finalInfo
			j.FinalBinStatus = &fc
		}
		if failCnt == 0 {
			j.Stage = fmt.Sprintf("Completed (%d/%d installed)", okCnt, total)
			j.StageFa = fmt.Sprintf("تکمیل شد (%d از %d نصب شد)", okCnt, total)
		} else {
			j.Stage = fmt.Sprintf("Finished: %d OK, %d failed", okCnt, failCnt)
			j.StageFa = fmt.Sprintf("پایان یافت: %d موفق، %d ناموفق", okCnt, failCnt)
		}
	})
}

// pushCachedBundleDirect transfers the Master's cached engine bundle directly over the already-established
// SSH or Peer Agent channel in safe 36KB chunks, bypassing any firewall or NAT blocking outbound HTTP.
func (h *Handler) pushCachedBundleDirect(srv *db.Server, localBundlePath, stageDir string) error {
	data, err := os.ReadFile(localBundlePath)
	if err != nil {
		return fmt.Errorf("read cached bundle: %w", err)
	}
	if len(data) < 1024 {
		return fmt.Errorf("cached bundle is empty or corrupt")
	}
	dest := stageDir + "/bundle.tar.gz"
	if r0 := h.runOnServer(srv, fmt.Sprintf("rm -rf %s && mkdir -p %s && : > %s", stageDir, stageDir, sshclient.ShQuote(dest)), 15*time.Second); r0.Err != nil {
		return fmt.Errorf("prepare remote dir: %w", r0.Err)
	}
	const chunkRaw = 36 * 1024
	for off := 0; off < len(data); off += chunkRaw {
		end := off + chunkRaw
		if end > len(data) {
			end = len(data)
		}
		b64 := base64.StdEncoding.EncodeToString(data[off:end])
		cmd := fmt.Sprintf("base64 -d << 'MC_BUNDLE_EOF' >> %s\n%s\nMC_BUNDLE_EOF", sshclient.ShQuote(dest), b64)
		if res := h.runOnServer(srv, cmd, 30*time.Second); res.Err != nil {
			return fmt.Errorf("direct bundle push chunk failed: %w", res.Err)
		}
	}
	extCmd := fmt.Sprintf(`tar -tzf %[1]s >/dev/null 2>&1 && tar -xzf %[1]s -C %[2]s && [ -d "%[2]s/bin" ]`, sshclient.ShQuote(dest), stageDir)
	if res := h.runOnServer(srv, extCmd, 45*time.Second); res.Err != nil {
		return fmt.Errorf("extract pushed bundle: %w", res.Err)
	}
	return nil
}

// extractTarGzBinaryToFile extracts the first regular file whose basename equals binName
// from a .tar.gz archive on disk and writes it atomically to destPath.
func extractTarGzBinaryToFile(tarPath, binName, destPath string) error {
	f, err := os.Open(tarPath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if filepath.Base(hdr.Name) != binName {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(destPath), 0750); err != nil {
			return err
		}
		tmp := destPath + ".tmp"
		out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(out, tr)
		closeErr := out.Close()
		if copyErr != nil {
			_ = os.Remove(tmp)
			return copyErr
		}
		if closeErr != nil {
			_ = os.Remove(tmp)
			return closeErr
		}
		return os.Rename(tmp, destPath)
	}
	return fmt.Errorf("binary %q not found inside archive", binName)
}

// ensureBackPackCachedOnMaster caches the latest official BackPack binary (amd64/arm64) on Master.
func (h *Handler) ensureBackPackCachedOnMaster(arch string) (string, error) {
	a := normalizeLinuxArch(arch)
	rel := "engines/backpack-" + a
	full := filepath.Join(h.cacheDir(), filepath.FromSlash(rel))
	if isELFForArch(full, a) {
		if fi, err := os.Stat(full); err == nil && time.Since(fi.ModTime()) < 20*time.Minute {
			return full, nil
		}
	}
	st := h.store.GetSettings()
	irBase := strings.TrimRight(strings.TrimSpace(st.IranMirrorURL), "/")
	bpMirror := ""
	if irBase != "" {
		bpMirror = irBase + "/backpack-linux-" + a
	}
	bpBundleGH := "https://github.com/htzserv/MControl/releases/download/bundle-latest/backpack-linux-" + a
	validate := func(p string) bool { return isELFForArch(p, a) }
	if err := h.ensureCachedFileValidated(true, rel, validate, bpBundleGH, bpMirror); err == nil {
		return full, nil
	}
	tarRel := "engines/backpack-" + a + ".tar.gz"
	tarPath := filepath.Join(h.cacheDir(), filepath.FromSlash(tarRel))
	bpTarGH := "https://github.com/AminMGMT/BackPack/releases/latest/download/backpack_linux_" + a + ".tar.gz"
	if err := h.ensureCachedFileEx(true, tarRel, bpTarGH); err == nil {
		if exErr := extractTarGzBinaryToFile(tarPath, "backpack", full); exErr == nil && isELFForArch(full, a) {
			_ = os.Remove(tarPath)
			return full, nil
		}
		_ = os.Remove(tarPath)
	}
	if isELFForArch(full, a) {
		return full, nil
	}
	return "", fmt.Errorf("failed to download BackPack binary for %s", a)
}

// ensureEZTunnelCachedOnMaster caches the latest official EZTunnel binary (amd64/arm64) on Master.
func (h *Handler) ensureEZTunnelCachedOnMaster(arch string) (string, error) {
	a := normalizeLinuxArch(arch)
	rel := "engines/eztunnel-" + a
	full := filepath.Join(h.cacheDir(), filepath.FromSlash(rel))
	if isELFForArch(full, a) {
		if fi, err := os.Stat(full); err == nil && time.Since(fi.ModTime()) < 20*time.Minute {
			return full, nil
		}
	}
	st := h.store.GetSettings()
	irBase := strings.TrimRight(strings.TrimSpace(st.IranMirrorURL), "/")
	ezMirror := ""
	if irBase != "" {
		ezMirror = irBase + "/eztunnel-linux-" + a
	}
	ezBundleGH := "https://github.com/htzserv/MControl/releases/download/bundle-latest/eztunnel-linux-" + a
	validate := func(p string) bool { return isELFForArch(p, a) }
	if err := h.ensureCachedFileValidated(true, rel, validate, ezBundleGH, ezMirror); err == nil {
		return full, nil
	}
	ezArch := "x86_64"
	if a == "arm64" {
		ezArch = "aarch64"
	}
	tarRel := "engines/eztunnel-" + a + ".tar.gz"
	tarPath := filepath.Join(h.cacheDir(), filepath.FromSlash(tarRel))
	ezTarGH := "https://github.com/B3hnamR/EZTunnel/releases/latest/download/eztunnel-linux-" + ezArch + ".tar.gz"
	if err := h.ensureCachedFileEx(true, tarRel, ezTarGH); err == nil {
		if exErr := extractTarGzBinaryToFile(tarPath, "eztunnel", full); exErr == nil && isELFForArch(full, a) {
			_ = os.Remove(tarPath)
			return full, nil
		}
		_ = os.Remove(tarPath)
	}
	if isELFForArch(full, a) {
		return full, nil
	}
	return "", fmt.Errorf("failed to download EZTunnel binary for %s", a)
}

// ensureWatTunnelCachedOnMaster caches the latest official WatTunnel binary (amd64/arm64) on Master.
func (h *Handler) ensureWatTunnelCachedOnMaster(arch string) (string, error) {
	a := normalizeLinuxArch(arch)
	rel := "engines/wattun-" + a
	full := filepath.Join(h.cacheDir(), filepath.FromSlash(rel))
	st := h.store.GetSettings()
	irBase := strings.TrimRight(strings.TrimSpace(st.IranMirrorURL), "/")
	wtMirror := ""
	if irBase != "" {
		wtMirror = irBase + "/wattun-linux-" + a
	}
	wtGH := "https://github.com/JohnWatsoon/WatTunnel/releases/latest/download/wattun-linux-" + a
	wtBundleGH := "https://github.com/htzserv/MControl/releases/download/bundle-latest/wattun-linux-" + a
	force := true
	if isELFForArch(full, a) {
		if fi, err := os.Stat(full); err == nil && time.Since(fi.ModTime()) < 20*time.Minute {
			force = false
		}
	}
	validate := func(p string) bool { return isELFForArch(p, a) }
	if err := h.ensureCachedFileValidated(force, rel, validate, wtGH, wtBundleGH, wtMirror); err != nil {
		if isELFForArch(full, a) {
			return full, nil
		}
		return "", err
	}
	return full, nil
}

// ensureMPulseCachedOnMaster caches the newest MPulse binary for arch (amd64/arm64) on Master,
// automatically preferring ParsPack/Iran mirror whenever it is ahead of GitHub bundle-latest
// and validating the binary's compiled version against the live latest semver.
func (h *Handler) ensureMPulseCachedOnMaster(arch string) (string, error) {
	a := normalizeLinuxArch(arch)
	rel := "engines/mpulse-" + a
	full := filepath.Join(h.cacheDir(), filepath.FromSlash(rel))
	st := h.store.GetSettings()
	irBase := strings.TrimRight(strings.TrimSpace(st.IranMirrorURL), "/")
	liveVer, preferMirror := h.probeMPulseSources(irBase)
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	mpMirror := defaultMPulseMirrorBase + "/mpulse-linux-" + a + "?t=" + ts
	mpCustom := ""
	if irBase != "" {
		mpCustom = irBase + "/mpulse/mpulse-linux-" + a + "?t=" + ts
	}
	mpGH := "https://github.com/htzserv/MControl/releases/download/bundle-latest/mpulse-linux-" + a

	var orderedURLs []string
	if preferMirror {
		orderedURLs = dedupeNonEmpty(mpCustom, mpMirror, mpGH)
	} else {
		orderedURLs = dedupeNonEmpty(mpGH, mpCustom, mpMirror)
	}

	force := true
	if isELFForArch(full, a) {
		if fi, err := os.Stat(full); err == nil && time.Since(fi.ModTime()) < 20*time.Minute {
			if liveVer == "" {
				force = false
			} else if lv := probeLocalMPulseVer(full, a); lv != "" && version.Compare(lv, liveVer) >= 0 {
				force = false
			}
		}
	}
	validateStrict := func(p string) bool {
		if !isELFForArch(p, a) {
			return false
		}
		if liveVer != "" {
			if lv := probeLocalMPulseVer(p, a); lv != "" && version.Compare(lv, liveVer) < 0 {
				return false
			}
		}
		return true
	}
	if err := h.ensureCachedFileValidated(force, rel, validateStrict, orderedURLs...); err != nil {
		// Fallback to any valid ELF if strict version check failed (e.g. metadata ahead of binary)
		validateELF := func(p string) bool { return isELFForArch(p, a) }
		if err2 := h.ensureCachedFileValidated(true, rel, validateELF, orderedURLs...); err2 != nil {
			if isELFForArch(full, a) {
				return full, nil
			}
			return "", err2
		}
	}
	return full, nil
}

// pushSingleBinaryDirect transfers a single ELF binary from Master directly to remotePath over SSH/Peer Agent
// in 42KB base64 chunks with ELF arch verification and atomic mv install.
func (h *Handler) pushSingleBinaryDirect(srv *db.Server, localPath, remotePath string) error {
	data, err := os.ReadFile(localPath)
	if err != nil {
		return fmt.Errorf("read local binary: %w", err)
	}
	if len(data) < 65536 || data[0] != 0x7f || data[1] != 'E' || data[2] != 'L' || data[3] != 'F' {
		return fmt.Errorf("local cached binary is not a valid ELF executable")
	}
	tmpDest := remotePath + ".mcpush"
	if r0 := h.runOnServer(srv, fmt.Sprintf("mkdir -p /usr/local/bin && rm -f %s && : > %s", sshclient.ShQuote(tmpDest), sshclient.ShQuote(tmpDest)), 12*time.Second); r0.Err != nil {
		return fmt.Errorf("prepare remote binary: %w", r0.Err)
	}
	const chunkRaw = 42 * 1024
	for off := 0; off < len(data); off += chunkRaw {
		end := off + chunkRaw
		if end > len(data) {
			end = len(data)
		}
		b64 := base64.StdEncoding.EncodeToString(data[off:end])
		cmd := fmt.Sprintf("base64 -d << 'MC_BIN_EOF' >> %s\n%s\nMC_BIN_EOF", sshclient.ShQuote(tmpDest), b64)
		if res := h.runOnServer(srv, cmd, 25*time.Second); res.Err != nil {
			_ = h.runOnServer(srv, "rm -f "+sshclient.ShQuote(tmpDest), 6*time.Second)
			return fmt.Errorf("direct binary push failed: %w", res.Err)
		}
	}
	finCmd := mcArchSelfHealSh + fmt.Sprintf(`if mc_elf_arch_ok %[1]s; then
  chmod 755 %[1]s && mv -f %[1]s %[2]s && hash -r 2>/dev/null || true
else
  rm -f %[1]s
  echo "binary CPU arch mismatch" >&2
  exit 1
fi`, sshclient.ShQuote(tmpDest), sshclient.ShQuote(remotePath))
	if res := h.runOnServer(srv, finCmd, 15*time.Second); res.Err != nil {
		return fmt.Errorf("install pushed binary: %w (%s)", res.Err, strings.TrimSpace(res.Output))
	}
	return nil
}

// ensureServerCoresInstalled synchronously installs & verifies all MControl tunnel engines and kernel tweaks
// on a server using the full 4-tier delivery pipeline (Mirror <-> GitHub -> Master HTTP -> Direct SSH/Peer Push).
func (h *Handler) ensureServerCoresInstalled(srv *db.Server, onStage func(stage, stageFa string)) (int, int, string, error) {
	if srv == nil {
		return 0, 0, "", fmt.Errorf("server is nil")
	}
	specs := append([]liveEngineSpec(nil), allLiveEngineSpecs...)
	order := make([]string, 0, len(specs))
	engMap := make(map[string]*LiveEngineState, len(specs))
	for _, sp := range specs {
		order = append(order, sp.Key)
		engMap[sp.Key] = &LiveEngineState{Key: sp.Key, Label: sp.Label, State: "pending"}
	}
	now := time.Now().Unix()
	tmpJob := &ServerLiveSetupJob{
		ServerID:     srv.ID,
		Action:       "bundle",
		Running:      true,
		Percent:      5,
		Stage:        "Installing tunnel cores...",
		StageFa:      "در حال نصب هسته‌های تانل...",
		EnginesOrder: order,
		Engines:      engMap,
		StartedAt:    now,
		UpdatedAt:    now,
	}

	stopPoll := make(chan struct{})
	if onStage != nil {
		go func() {
			tk := time.NewTicker(600 * time.Millisecond)
			defer tk.Stop()
			last := ""
			for {
				select {
				case <-stopPoll:
					return
				case <-tk.C:
					h.liveSetupMu.Lock()
					st, stFa := tmpJob.Stage, tmpJob.StageFa
					h.liveSetupMu.Unlock()
					if st != "" && st != last {
						last = st
						onStage(st, stFa)
					}
				}
			}
		}()
	}

	h.executeServerLiveSetupJob(srv, tmpJob, specs, "bundle", "auto", false)
	close(stopPoll)

	h.liveSetupMu.Lock()
	okCnt, failCnt, usedSrc, errTxt := tmpJob.OKCount, tmpJob.FailCount, tmpJob.SourceUsed, tmpJob.Error
	h.liveSetupMu.Unlock()
	if errTxt != "" && okCnt == 0 {
		return okCnt, failCnt, usedSrc, fmt.Errorf("%s", errTxt)
	}
	return okCnt, failCnt, usedSrc, nil
}

// ensureSpecificEnginesInstalled installs ONLY the active tunnel engine(s) needed by a server right now (Stage 1 fast path),
// avoiding slow full-bundle APT/prereqs installs during Edit/Replace Server.
func (h *Handler) ensureSpecificEnginesInstalled(srv *db.Server, engineKeys []string, needKernel bool, onStage func(stage, stageFa string)) (int, int, string, error) {
	last := ""
	okCnt, failCnt, usedSrc, _, err := h.ensureSpecificEnginesWithProgress(srv, engineKeys, needKernel, func(snap *ServerLiveSetupJob) {
		if onStage != nil && snap != nil && snap.Stage != "" && snap.Stage != last {
			last = snap.Stage
			onStage(snap.Stage, snap.StageFa)
		}
	})
	return okCnt, failCnt, usedSrc, err
}

// ensureSpecificEnginesWithProgress installs/updates ONLY the specified engine keys and streams
// live per-engine progress snapshots via onProgress (called periodically and once at finish).
func (h *Handler) ensureSpecificEnginesWithProgress(srv *db.Server, engineKeys []string, needKernel bool, onProgress func(snap *ServerLiveSetupJob)) (int, int, string, map[string]*LiveEngineState, error) {
	if srv == nil {
		return 0, 0, "", nil, fmt.Errorf("server is nil")
	}
	want := map[string]bool{}
	for _, k := range engineKeys {
		ek := strings.ToLower(strings.TrimSpace(k))
		if ek == "bh" {
			ek = "backhaul"
		}
		if ek != "" {
			want[ek] = true
		}
	}
	var specs []liveEngineSpec
	for _, sp := range stage1EngineSpecs {
		if want[sp.Key] {
			specs = append(specs, sp)
		}
	}

	if len(specs) == 0 {
		if needKernel {
			if onProgress != nil {
				onProgress(&ServerLiveSetupJob{
					ServerID: srv.ID,
					Running:  true,
					Percent:  50,
					Stage:    "Loading kernel tunnel modules...",
					StageFa:  "فعال‌سازی ماژول‌های کرنل تانل...",
				})
			}
			_ = h.runOnServer(srv, kernelModulesCmd+"\nsysctl -w net.ipv6.bindv6only=0 >/dev/null 2>&1 || true", 20*time.Second)
		}
		return 1, 0, "kernel", map[string]*LiveEngineState{}, nil
	}

	order := make([]string, 0, len(specs))
	engMap := make(map[string]*LiveEngineState, len(specs))
	for _, sp := range specs {
		order = append(order, sp.Key)
		engMap[sp.Key] = &LiveEngineState{Key: sp.Key, Label: sp.Label, State: "pending"}
	}
	now := time.Now().Unix()
	tmpJob := &ServerLiveSetupJob{
		ServerID:     srv.ID,
		Action:       "update",
		Running:      true,
		Percent:      5,
		Stage:        "Installing required tunnel engine(s)...",
		StageFa:      "در حال نصب/آپدیت موتورهای مورد نیاز...",
		EnginesOrder: order,
		Engines:      engMap,
		StartedAt:    now,
		UpdatedAt:    now,
	}

	stopPoll := make(chan struct{})
	pollDone := make(chan struct{})
	if onProgress != nil {
		go func() {
			defer close(pollDone)
			tk := time.NewTicker(350 * time.Millisecond)
			defer tk.Stop()
			for {
				select {
				case <-stopPoll:
					return
				case <-tk.C:
					h.liveSetupMu.Lock()
					snap := cloneLiveSetupJob(tmpJob)
					h.liveSetupMu.Unlock()
					if snap != nil {
						onProgress(snap)
					}
				}
			}
		}()
	} else {
		close(pollDone)
	}

	// Execute only the required engine specs (no APT, no unused engines, no prereqs!)
	h.executeServerLiveSetupJob(srv, tmpJob, specs, "update", "auto", false)
	close(stopPoll)
	<-pollDone

	if needKernel {
		_ = h.runOnServer(srv, kernelModulesCmd+"\nsysctl -w net.ipv6.bindv6only=0 >/dev/null 2>&1 || true", 20*time.Second)
	}

	h.liveSetupMu.Lock()
	finalSnap := cloneLiveSetupJob(tmpJob)
	h.liveSetupMu.Unlock()
	if onProgress != nil && finalSnap != nil {
		onProgress(finalSnap)
	}

	okCnt, failCnt, usedSrc, errTxt := finalSnap.OKCount, finalSnap.FailCount, finalSnap.SourceUsed, finalSnap.Error
	if errTxt != "" && okCnt == 0 {
		return okCnt, failCnt, usedSrc, finalSnap.Engines, fmt.Errorf("%s", errTxt)
	}
	return okCnt, failCnt, usedSrc, finalSnap.Engines, nil
}

// startBackgroundServerRestSetup runs Stage 1b (remaining tunnel engines only) asynchronously in the background
// after fast Server Edit/Replace has already brought tunnels back online. Prerequisites are not auto-installed.
func (h *Handler) startBackgroundServerRestSetup(srv *db.Server, skipKeys map[string]bool) {
	if srv == nil || h.isStopped() {
		return
	}
	var specs []liveEngineSpec
	for _, sp := range stage1EngineSpecs {
		if skipKeys != nil && skipKeys[sp.Key] {
			continue
		}
		specs = append(specs, sp)
	}
	if len(specs) == 0 {
		return
	}
	h.liveSetupMu.Lock()
	if existing := h.liveSetupJobs[srv.ID]; existing != nil && existing.Running {
		h.liveSetupMu.Unlock()
		return
	}
	now := time.Now().Unix()
	h.pruneLiveSetupJobsLocked(now)
	order := make([]string, 0, len(specs))
	engMap := make(map[string]*LiveEngineState, len(specs))
	for _, sp := range specs {
		order = append(order, sp.Key)
		engMap[sp.Key] = &LiveEngineState{Key: sp.Key, Label: sp.Label, State: "pending"}
	}
	job := &ServerLiveSetupJob{
		ServerID:     srv.ID,
		Action:       "bundle",
		Running:      true,
		Percent:      5,
		Stage:        "Background Stage 2: Installing remaining engines & prerequisites...",
		StageFa:      "پس‌زمینه (مرحله ۲): نصب سایر موتورها و پیش‌نیازها...",
		EnginesOrder: order,
		Engines:      engMap,
		StartedAt:    now,
		UpdatedAt:    now,
	}
	h.liveSetupJobs[srv.ID] = job
	h.liveSetupMu.Unlock()

	go h.executeServerLiveSetupJob(srv, job, specs, "bundle", "auto", false)
}

