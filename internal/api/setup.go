package api

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/htzserv/MControl/internal/db"
	"github.com/htzserv/MControl/internal/sshclient"
	"github.com/htzserv/MControl/internal/sysinfo"
	"github.com/htzserv/MControl/internal/updater"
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
for _b in curl unzip jq iperf3 speedtest bh backhaul xray rathole paqet realm gost mpulse wattun; do
  if [ -f "/usr/local/bin/$_b" ] && ! [ -L "/usr/local/bin/$_b" ]; then
    mc_elf_arch_ok "/usr/local/bin/$_b" || rm -f "/usr/local/bin/$_b" 2>/dev/null || true
  fi
done
hash -r 2>/dev/null || true
`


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
	return h.ensureCachedFileEx(false, relPath, urls...)
}

func (h *Handler) ensureCachedFileEx(force bool, relPath string, urls ...string) error {
	setupCacheMu.Lock()
	defer setupCacheMu.Unlock()
	base := h.cacheDir()
	dest := filepath.Join(base, filepath.FromSlash(relPath))
	hasStale := false
	if fi, err := os.Stat(dest); err == nil && !fi.IsDir() && fi.Size() > 16 {
		if !force && time.Since(fi.ModTime()) < 6*time.Hour {
			return nil
		}
		hasStale = true
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0750); err != nil {
		return err
	}
	client := updater.MakeHTTPClient(45*time.Second, h.githubSocksProxy())
	var lastErr error
	for _, u := range urls {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		resp, err := client.Get(u)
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
		_, copyErr := io.Copy(f, io.LimitReader(resp.Body, 200<<20))
		f.Close()
		resp.Body.Close()
		if copyErr != nil {
			_ = os.Remove(tmp)
			lastErr = copyErr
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
ag=0; ag_v=""; if systemctl is-active --quiet mcontrol-agent.service 2>/dev/null; then ag=1; ag_v="v4.1"; fi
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
  for _cf in "/etc/mcontrol/tunnels/${_bn}.toml" "/etc/mcontrol/tunnels/${_bn}.yaml" "/etc/mcontrol/tunnels/${_bn}.yml" "/etc/mcontrol/tunnels/${_bn}.mpulse.json" "/etc/mcontrol/tunnels/${_bn}.json" "/etc/mcontrol/tunnels/${_bn}.sh"; do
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
printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' \
  "$arch" "$os_name" "$ip3" "$sp" "$jqo" "$bh" "$rh" "$pq" "$rl" "$km" "$ag" "$xr" \
  "$bh_v" "$xr_v" "$rh_v" "$pq_v" "$rl_v" "$ip3_v" "$sp_v" "$jq_v" "$ag_v" "$mc_tuns" \
  "$cu" "$uz" "$ap" "$cu_v" "$uz_v" "$ap_v" "$gs" "$gs_v" "$mp" "$mp_v" "$wt" "$wt_v"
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
		irBase := strings.TrimRight(st.IranMirrorURL, "/")
		dlURL := archBundleGH
		curlFlags := "-fsSL"
		if src == "mirror" && irBase != "" {
			dlURL = irBase + "/" + archBundleFile
		} else if src == "master" {
			curlFlags = "-kfsSL"
			if err := h.ensureCachedFile("bundle/"+archBundleFile, archBundleGH, irBase+"/"+archBundleFile); err == nil {
				dlURL = h.masterDistBaseURL(h.createDistToken()) + "/bundle/" + archBundleFile
			} else {
				dlURL = archBundleGH
				curlFlags = "-fsSL"
			}
		}
		bundleCmd := mcArchSelfHealSh + fmt.Sprintf(`set -e
TMPD=$(mktemp -d)
trap 'rm -rf "$TMPD"' EXIT
curl %s %s -o "$TMPD/bundle.tar.gz"
tar -xzf "$TMPD/bundle.tar.gz" -C "$TMPD"
for f in "$TMPD/bin/"*; do
  [ -f "$f" ] || continue
  bn=$(basename "$f")
  case "$bn" in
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
if [ -x /usr/local/bin/bh ]; then ln -sf /usr/local/bin/bh /usr/local/bin/backhaul 2>/dev/null || true; fi
chmod +x /usr/local/bin/bh /usr/local/bin/backhaul /usr/local/bin/xray /usr/local/bin/rathole /usr/local/bin/paqet /usr/local/bin/mpulse /usr/local/bin/wattun /usr/local/bin/wattun-wprobe /usr/local/bin/gost /usr/local/bin/realm /usr/local/bin/iperf3 /usr/local/bin/speedtest /usr/local/bin/jq /usr/local/bin/socat 2>/dev/null || true
%s`, curlFlags, sshclient.ShQuote(dlURL), srvArch, kernelModulesCmd)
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
			irCmd, frCmd := buildTunnelDeployScripts(tun, irS, frS, ports, h.panelInstanceID())
			var wg sync.WaitGroup
			var r1, r2 sshclient.Result
			wg.Add(2)
			go func() { defer wg.Done(); r1 = h.runOnServer(irS, irCmd, 50*time.Second) }()
			go func() { defer wg.Done(); r2 = h.runOnServer(frS, frCmd, 50*time.Second) }()
			wg.Wait()
			if r1.Err == nil && r2.Err == nil {
				_ = h.store.UpdateTunnelStatus(tun.ID, "active", "")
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
	irBase := strings.TrimRight(st.IranMirrorURL, "/")
	bundleGH := bundleGHForArch(srvArch)
	bundleIR := irBase + "/" + archBundleFile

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
		dlFlags := "-fsSL"
		srcLbl := "GitHub"
		if primarySrc == "mirror" {
			srcLbl = "Iran Mirror"
		} else if primarySrc == "master" {
			dlFlags = "-kfsSL"
			srcLbl = "Master Cache"
		}
		fallbackBlock := ""
		if primarySrc != "master" && inlineMasterURL != "" {
			fallbackBlock = fmt.Sprintf(`
if [ "$DL_OK" != "1" ]; then
  echo " Primary (%s) failed or timed out — switching IMMEDIATELY to Master Server Cache..."
  rm -f "$TMPD/bundle.tar.gz"
  if curl -kfsSL --connect-timeout 8 --max-time 60 %s -o "$TMPD/bundle.tar.gz" && tar -tzf "$TMPD/bundle.tar.gz" >/dev/null 2>&1; then
    DL_OK=1
    USED_SRC="master"
  fi
fi`, srcLbl, sshclient.ShQuote(inlineMasterURL))
		}
		wipeBlock := ""
		if isFresh {
			wipeBlock = `
echo "=== Fresh Clean Install: Removing all old tunnel engine binaries (tunnels & existing prerequisites preserved) ==="
for b in bh backhaul rathole paqet realm gost mpulse wattun wattun-wprobe xray; do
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
		return mcArchSelfHealSh + fmt.Sprintf(`TMPD=$(mktemp -d)
trap 'rm -rf "$TMPD"' EXIT
DL_OK=0
USED_SRC=%s
echo "=== Downloading MControl Static Bundle from %s ==="
if curl %s --connect-timeout 6 --max-time 25 --retry 0 %s -o "$TMPD/bundle.tar.gz" && tar -tzf "$TMPD/bundle.tar.gz" >/dev/null 2>&1; then
  DL_OK=1
fi
%s
if [ "$DL_OK" != "1" ]; then
  echo "MC_BUNDLE_DL_FAIL" >&2
  exit 42
fi
tar -xzf "$TMPD/bundle.tar.gz" -C "$TMPD" || { echo "MC_BUNDLE_DL_FAIL" >&2; exit 42; }
if [ ! -d "$TMPD/bin" ]; then
  echo "MC_BUNDLE_DL_FAIL" >&2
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
if [ -x /usr/local/bin/bh ]; then
  ln -sf /usr/local/bin/bh /usr/local/bin/backhaul 2>/dev/null || true
fi
hash -r 2>/dev/null || true
sysctl -w net.ipv6.bindv6only=0 >/dev/null 2>&1 || true
%s
%s
echo "=== Install Summary (source=$USED_SRC): OK=$OK_CNT [$OK_LIST] | Failed=$FAIL_CNT [$FAIL_LIST] ==="
[ "$OK_CNT" -gt 0 ] || { echo "No binaries could be installed" >&2; exit 1; }
`, sshclient.ShQuote(primarySrc), srcLbl, dlFlags, sshclient.ShQuote(primaryURL), fallbackBlock, wipeBlock, kernelModulesCmd, restartBlock)
	}

	var cmd string
	canAutoMasterFallback := false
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
			"bh": true, "xray": true, "rathole": true, "paqet": true, "realm": true, "gost": true, "mpulse": true, "wattun": true,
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
			mpBase := "https://c107328.parspack.net/c107328/MControl/mpulse"
			if irBase != "" {
				mpBase = irBase + "/mpulse"
			}
			mpIR := mpBase + "/mpulse-linux-" + srvArch
			fallbackCmd = fmt.Sprintf(` || (MP_T=$(mktemp); trap 'rm -f "$MP_T"' EXIT; curl -fsSL --connect-timeout 8 --max-time 45 -H 'Cache-Control: no-cache' %s -o "$MP_T" && mc_elf_arch_ok "$MP_T" && install -m 755 "$MP_T" /usr/local/bin/mpulse.mcnew && mv -f /usr/local/bin/mpulse.mcnew /usr/local/bin/mpulse)`, sshclient.ShQuote(mpIR))
		} else if eng == "wattun" {
			wtGH := "https://github.com/JohnWatsoon/WatTunnel/releases/latest/download/wattun-linux-" + srvArch
			wtIR := wtGH
			if irBase != "" {
				wtIR = irBase + "/wattun-linux-" + srvArch
			}
			fallbackCmd = fmt.Sprintf(` || (WT_T=$(mktemp); trap 'rm -f "$WT_T"' EXIT; (curl -fsSL --connect-timeout 8 --max-time 45 %s -o "$WT_T" || curl -fsSL --connect-timeout 8 --max-time 45 %s -o "$WT_T") && mc_elf_arch_ok "$WT_T" && install -m 755 "$WT_T" /usr/local/bin/wattun.mcnew && mv -f /usr/local/bin/wattun.mcnew /usr/local/bin/wattun)`, sshclient.ShQuote(wtIR), sshclient.ShQuote(wtGH))
		}
		if req.Source == "master" {
			rel := "engines/" + eng
			if srvArch == "amd64" {
				if _, err := os.Stat(filepath.Join(h.cacheDir(), filepath.FromSlash(rel))); err == nil {
					dlURL := h.masterDistBaseURL(h.createDistToken()) + "/" + rel
					cmd = mcArchSelfHealSh + fmt.Sprintf(`TMPF=$(mktemp); trap 'rm -f "$TMPF"' EXIT; curl -kfsSL --connect-timeout 8 --max-time 45 %[1]s -o "$TMPF" && mc_elf_arch_ok "$TMPF" && install -m 755 "$TMPF" /usr/local/bin/%[2]s && echo "%[2]s installed from Master Cache."`, sshclient.ShQuote(dlURL), eng)
					if eng == "bh" {
						cmd += ` && ln -sf /usr/local/bin/bh /usr/local/bin/backhaul`
					}
				}
			}
			if cmd == "" {
				if err := h.ensureCachedFile("bundle/"+archBundleFile, bundleGH, bundleIR); err != nil {
					fail(w, http.StatusBadGateway, "failed to cache bundle on Master: "+err.Error())
					return
				}
				dlURL := h.masterDistBaseURL(h.createDistToken()) + "/bundle/" + archBundleFile
				cmd = mcArchSelfHealSh + fmt.Sprintf(`TMPD=$(mktemp -d); trap 'rm -rf "$TMPD"' EXIT; curl -kfsSL --connect-timeout 8 --max-time 60 %s -o "$TMPD/b.tar.gz" && tar -xzf "$TMPD/b.tar.gz" -C "$TMPD" && ( [ -s "$TMPD/bin/%s" ] && mc_elf_arch_ok "$TMPD/bin/%s" && { rm -f /usr/local/bin/%s 2>/dev/null || true; install -m 755 "$TMPD/bin/%s" /usr/local/bin/%s; } )%s && { [ "%s" = "bh" ] && ln -sf /usr/local/bin/bh /usr/local/bin/backhaul || true; echo "%s updated cleanly (%s)."; }`, sshclient.ShQuote(dlURL), eng, eng, eng, eng, eng, fallbackCmd, eng, eng, srvArch)
			}
		} else if eng == "mpulse" {
			mpBase := defaultMPulseMirrorBase
			if irBase != "" {
				mpBase = irBase + "/mpulse"
			}
			ts := strconv.FormatInt(time.Now().Unix(), 10)
			mpLiveURL := mpBase + "/mpulse-linux-" + srvArch + "?t=" + ts
			mpDefURL := defaultMPulseMirrorBase + "/mpulse-linux-" + srvArch + "?t=" + ts
			mpGHURL := "https://github.com/htzserv/MControl/releases/download/bundle-latest/mpulse-linux-" + srvArch
			dlURL := bundleGH
			if req.Source == "mirror" && bundleIR != "" {
				dlURL = bundleIR
			}
			canAutoMasterFallback = true
			// On Foreign servers, try GitHub standalone & ParsPack (with curl + wget fallback) before bundle tarball!
			firstU, secondU, thirdU := mpLiveURL, mpGHURL, mpDefURL
			if req.Source == "github" || (req.Source != "mirror" && srv.Role != "iran") {
				firstU, secondU, thirdU = mpGHURL, mpLiveURL, mpDefURL
			}
			cmd = mcArchSelfHealSh + fmt.Sprintf(`TMPD=$(mktemp -d); trap 'rm -rf "$TMPD"' EXIT
MP_OK=0
_mp_fetch() {
  local u="$1" out="$2"
  rm -f "$out" 2>/dev/null || true
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --connect-timeout 8 --max-time 45 -H 'Cache-Control: no-cache' "$u" -o "$out" 2>/dev/null && return 0
    curl -kfsSL --connect-timeout 8 --max-time 45 -H 'Cache-Control: no-cache' "$u" -o "$out" 2>/dev/null && return 0
  fi
  if command -v wget >/dev/null 2>&1; then
    wget -q --tries=1 --timeout=12 --no-check-certificate -O "$out" "$u" 2>/dev/null && return 0
  fi
  return 1
}
for _u in %s %s %s; do
  if _mp_fetch "$_u" "$TMPD/mpulse" && mc_elf_arch_ok "$TMPD/mpulse"; then
    install -m 755 "$TMPD/mpulse" /usr/local/bin/mpulse.mcnew && mv -f /usr/local/bin/mpulse.mcnew /usr/local/bin/mpulse && MP_OK=1 && break
  fi
done
if [ "$MP_OK" != "1" ]; then
  if _mp_fetch %s "$TMPD/b.tar.gz" && tar -xzf "$TMPD/b.tar.gz" -C "$TMPD" 2>/dev/null && [ -s "$TMPD/bin/mpulse" ] && mc_elf_arch_ok "$TMPD/bin/mpulse"; then
    install -m 755 "$TMPD/bin/mpulse" /usr/local/bin/mpulse.mcnew && mv -f /usr/local/bin/mpulse.mcnew /usr/local/bin/mpulse && MP_OK=1
  fi
fi
if [ "$MP_OK" != "1" ]; then
  echo "MPulse download failed on arch=$(uname -m) (tried GitHub + Iran Mirror + Bundle)" >&2
  exit 1
fi
/usr/local/bin/mpulse --version 2>&1 || true
echo "mpulse updated cleanly (%s)."`, sshclient.ShQuote(firstU), sshclient.ShQuote(secondU), sshclient.ShQuote(thirdU), sshclient.ShQuote(dlURL), srvArch)
		} else {
			dlURL := bundleGH
			if req.Source == "mirror" {
				dlURL = bundleIR
			}
			inlineMaster := getReadyMasterURL()
			canAutoMasterFallback = true
			if inlineMaster != "" {
				cmd = mcArchSelfHealSh + fmt.Sprintf(`TMPD=$(mktemp -d); trap 'rm -rf "$TMPD"' EXIT; if ! (curl -fsSL --connect-timeout 6 --max-time 25 %s -o "$TMPD/b.tar.gz" && tar -tzf "$TMPD/b.tar.gz" >/dev/null 2>&1); then echo " Falling back to Master Cache..."; curl -kfsSL --connect-timeout 8 --max-time 60 %s -o "$TMPD/b.tar.gz"; fi; tar -xzf "$TMPD/b.tar.gz" -C "$TMPD" && ( [ -s "$TMPD/bin/%s" ] && mc_elf_arch_ok "$TMPD/bin/%s" && { rm -f /usr/local/bin/%s 2>/dev/null || true; install -m 755 "$TMPD/bin/%s" /usr/local/bin/%s; } )%s && { [ "%s" = "bh" ] && ln -sf /usr/local/bin/bh /usr/local/bin/backhaul || true; echo "%s updated cleanly (%s)."; }`, sshclient.ShQuote(dlURL), sshclient.ShQuote(inlineMaster), eng, eng, eng, eng, eng, fallbackCmd, eng, eng, srvArch)
			} else {
				cmd = mcArchSelfHealSh + fmt.Sprintf(`TMPD=$(mktemp -d); trap 'rm -rf "$TMPD"' EXIT; curl -fsSL --connect-timeout 6 --max-time 25 %s -o "$TMPD/b.tar.gz" && tar -xzf "$TMPD/b.tar.gz" -C "$TMPD" && ( [ -s "$TMPD/bin/%s" ] && mc_elf_arch_ok "$TMPD/bin/%s" && { rm -f /usr/local/bin/%s 2>/dev/null || true; install -m 755 "$TMPD/bin/%s" /usr/local/bin/%s; } )%s && { [ "%s" = "bh" ] && ln -sf /usr/local/bin/bh /usr/local/bin/backhaul || true; echo "%s updated cleanly (%s)."; }`, sshclient.ShQuote(dlURL), eng, eng, eng, eng, eng, fallbackCmd, eng, eng, srvArch)
			}
		}
	case "uninstall_engine":
		eng := strings.TrimSpace(req.Engine)
		if eng == "backhaul" {
			eng = "bh"
		}
		validEng := map[string]bool{
			"bh": true, "xray": true, "rathole": true, "paqet": true, "realm": true, "gost": true, "mpulse": true, "wattun": true,
			"iperf3": true, "speedtest": true, "jq": true, "socat": true,
		}
		if !validEng[eng] {
			fail(w, http.StatusBadRequest, "unsupported component: "+eng)
			return
		}
		extraRm := ""
		if eng == "bh" {
			extraRm = `rm -f /usr/local/bin/backhaul /usr/bin/backhaul 2>/dev/null || true;`
		}
		usrBinRm := ""
		if eng == "bh" || eng == "xray" || eng == "rathole" || eng == "paqet" || eng == "realm" || eng == "gost" || eng == "mpulse" || eng == "wattun" || eng == "speedtest" {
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
			"bh": true, "backhaul": true, "xray": true, "rathole": true, "paqet": true, "realm": true, "gost": true, "mpulse": true, "wattun": true,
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
			for _, b := range []string{"bh", "backhaul", "xray", "rathole", "paqet", "realm", "gost", "mpulse", "wattun"} {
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
			if b == "bh" || b == "backhaul" || b == "xray" || b == "rathole" || b == "paqet" || b == "realm" || b == "gost" || b == "mpulse" || b == "wattun" || b == "speedtest" {
				fmt.Fprintf(&sb, "rm -f /usr/bin/%[1]s 2>/dev/null || true\n", b)
			}
		}
		sb.WriteString("hash -r 2>/dev/null || true\n")
		fmt.Fprintf(&sb, `echo " Removed selected cores (%s). All tunnels, systemd units & firewall rules were preserved."`+"\n", strings.Join(targets, ", "))
		cmd = sb.String()

	case "uninstall_bundles":
		cmd = `echo "=== Removing all static bundles, tunnel engines & prerequisites ==="
for b in bh backhaul xray rathole paqet realm iperf3 speedtest jq socat gost mpulse wattun wattun-wprobe; do
  rm -f "/usr/local/bin/$b" 2>/dev/null || true
done
for b in bh backhaul xray rathole paqet realm gost mpulse wattun wattun-wprobe speedtest; do
  rm -f "/usr/bin/$b" 2>/dev/null || true
done
rm -f /etc/modules-load.d/mcontrol.conf 2>/dev/null || true
hash -r 2>/dev/null || true
echo " All bundles & engines removed cleanly."`

	case "uninstall_tunnels":
		cmd = `echo "=== Stopping & removing all tunnels, virtual interfaces & firewall rules ==="
for svc in /etc/systemd/system/mcontrol-tun-*.service /etc/systemd/system/backhaul*.service /etc/systemd/system/rathole*.service /etc/systemd/system/paqet*.service /etc/systemd/system/realm*.service /etc/systemd/system/gost*.service /etc/systemd/system/mpulse*.service; do
  [ -e "$svc" ] || continue
  bn=$(basename "$svc")
  systemctl disable --now "$bn" >/dev/null 2>&1 || true
  rm -f "$svc" 2>/dev/null || true
done
rm -rf /etc/mcontrol/tunnels /tmp/mc-bench-* /run/mc_bench_sink.pid 2>/dev/null || true
for ifc in $(ip -o link show 2>/dev/null | awk -F': ' '{sub(/@.*/,"",$2); if($2 ~ /^(mctun[0-9]+|mcvip[0-9]+|sit_mctun[0-9]+|mcb[a-z0-9]+|sit_mcb[a-z0-9]+|wg_mc[0-9]+|mpl3_[0-9a-f]+|mpmsh_[0-9a-f]+)$/) print $2}'); do
  ip link del "$ifc" >/dev/null 2>&1 || true
  ip tunnel del "$ifc" >/dev/null 2>&1 || true
  ip -6 tunnel del "$ifc" >/dev/null 2>&1 || true
done
for tbl in nat raw mangle filter; do
  for ipt in iptables ip6tables; do
    command -v "$ipt" >/dev/null 2>&1 || continue
    if "$ipt"-save -t "$tbl" 2>/dev/null | grep -qE 'mc_tun_|mc_bench_|mpulse_'; then
      "$ipt"-save -t "$tbl" 2>/dev/null | grep -vE 'mc_tun_|mc_bench_|mpulse_' | "$ipt"-restore -w 5 -T "$tbl" 2>/dev/null || true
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
ip route flush cache 2>/dev/null || true
systemctl daemon-reload >/dev/null 2>&1 || true
echo " All tunnels, virtual interfaces & rules removed cleanly."`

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
for svc in /etc/systemd/system/mcontrol-tun-*.service /etc/systemd/system/backhaul*.service /etc/systemd/system/rathole*.service /etc/systemd/system/paqet*.service /etc/systemd/system/realm*.service /etc/systemd/system/gost*.service /etc/systemd/system/mpulse*.service; do
  [ -e "$svc" ] || continue
  bn=$(basename "$svc")
  systemctl disable --now "$bn" >/dev/null 2>&1 || true
  rm -f "$svc" 2>/dev/null || true
done
rm -rf /etc/mcontrol/tunnels /tmp/mc-bench-* /run/mc_bench_sink.pid /run/mc_bench_fw.list 2>/dev/null || true
for ifc in $(ip -o link show 2>/dev/null | awk -F': ' '{sub(/@.*/,"",$2); if($2 ~ /^(mctun[0-9]+|mcvip[0-9]+|sit_mctun[0-9]+|mcb[a-z0-9]+|sit_mcb[a-z0-9]+|wg_mc[0-9]+|mpl3_[0-9a-f]+|mpmsh_[0-9a-f]+)$/) print $2}'); do
  ip link del "$ifc" >/dev/null 2>&1 || true
  ip tunnel del "$ifc" >/dev/null 2>&1 || true
  ip -6 tunnel del "$ifc" >/dev/null 2>&1 || true
done
for tbl in nat raw mangle filter; do
  for ipt in iptables ip6tables; do
    command -v "$ipt" >/dev/null 2>&1 || continue
    if "$ipt"-save -t "$tbl" 2>/dev/null | grep -qE 'mc_tun_|mc_bench_|mpulse_'; then
      "$ipt"-save -t "$tbl" 2>/dev/null | grep -vE 'mc_tun_|mc_bench_|mpulse_' | "$ipt"-restore -w 5 -T "$tbl" 2>/dev/null || true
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
for b in bh backhaul xray rathole paqet realm iperf3 speedtest jq socat gost mpulse wattun wattun-wprobe; do
  rm -f "/usr/local/bin/$b" 2>/dev/null || true
done
for b in bh backhaul xray rathole paqet realm gost mpulse wattun wattun-wprobe speedtest; do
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
nohup bash -c 'sleep 1; for svc in /etc/systemd/system/mcontrol-agent*.service; do [ -e "$svc" ] || continue; systemctl disable --now "$(basename "$svc")" >/dev/null 2>&1 || true; rm -f "$svc"; done; rm -rf /etc/mcontrol-agent /usr/local/bin/mcontrol-agent /usr/local/bin/mcontrol-agent.py; systemctl daemon-reload >/dev/null 2>&1 || true' >/dev/null 2>&1 &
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
	if res.Err != nil && canAutoMasterFallback && req.Source != "master" {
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
				fbCmd = mcArchSelfHealSh + fmt.Sprintf(`TMPD=$(mktemp -d); trap 'rm -rf "$TMPD"' EXIT; curl -kfsSL --connect-timeout 8 --max-time 60 %s -o "$TMPD/b.tar.gz" && tar -xzf "$TMPD/b.tar.gz" -C "$TMPD" && [ -s "$TMPD/bin/%s" ] && mc_elf_arch_ok "$TMPD/bin/%s" && { rm -f /usr/local/bin/%s 2>/dev/null || true; install -m 755 "$TMPD/bin/%s" /usr/local/bin/%s; [ "%s" = "bh" ] && ln -sf /usr/local/bin/bh /usr/local/bin/backhaul || true; echo "%s installed from Master Cache."; }`, sshclient.ShQuote(masterURL), eng, eng, eng, eng, eng, eng, eng)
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
const defaultMPulseMirrorBase = "https://c107328.parspack.net/c107328/MControl/mpulse"

// fetchLiveMPulseVersion reads the live MPulse VERSION directly from ParsPack S3 mirror
// so MControl immediately detects new MPulse releases (e.g. 1.5.0) even before bundle-latest rebuilds.
func fetchLiveMPulseVersion(client *http.Client, irBase string) string {
	var urls []string
	if b := strings.TrimRight(strings.TrimSpace(irBase), "/"); b != "" {
		urls = append(urls, b+"/mpulse/VERSION")
	}
	defU := defaultMPulseMirrorBase + "/VERSION"
	if len(urls) == 0 || urls[0] != defU {
		urls = append(urls, defU)
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	for _, u := range urls {
		req, err := http.NewRequest("GET", u+"?t="+ts, nil)
		if err != nil {
			continue
		}
		req.Header.Set("Cache-Control", "no-cache, no-store, max-age=0")
		req.Header.Set("Pragma", "no-cache")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		b, rerr := io.ReadAll(io.LimitReader(resp.Body, 128))
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK && rerr == nil {
			v := strings.TrimSpace(string(b))
			v = strings.TrimPrefix(strings.ToLower(v), "v")
			if len(v) >= 3 && len(v) <= 24 && v[0] >= '0' && v[0] <= '9' && strings.Contains(v, ".") {
				return v
			}
		}
	}
	return ""
}

// handleBundleManifest returns the auto-synced upstream versions (Backhaul, Xray, Rathole, Paqet, Realm, jq)
// published in bundle-manifest.json on GitHub / Iran Mirror.
func (h *Handler) handleBundleManifest(w http.ResponseWriter, r *http.Request) {
	st := h.store.GetSettings()
	irBase := strings.TrimRight(st.IranMirrorURL, "/")
	urls := []string{defaultManifestGH}
	if irBase != "" {
		urls = append(urls, irBase+"/bundle-manifest.json")
	}
	client := updater.MakeHTTPClient(12*time.Second, h.githubSocksProxy())
	var manifest map[string]any
	var src string
	for _, u := range urls {
		reqM, rerr := http.NewRequest("GET", u+"?t="+strconv.FormatInt(time.Now().Unix(), 10), nil)
		if rerr != nil {
			continue
		}
		reqM.Header.Set("Cache-Control", "no-cache, no-store, max-age=0")
		reqM.Header.Set("Pragma", "no-cache")
		resp, err := client.Do(reqM)
		if err != nil {
			continue
		}
		if resp.StatusCode == http.StatusOK {
			var m map[string]any
			if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&m); err == nil && m != nil {
				manifest = m
				src = u
				resp.Body.Close()
				break
			}
		}
		resp.Body.Close()
	}
	liveMPVer := fetchLiveMPulseVersion(client, irBase)
	if manifest == nil {
		vers := map[string]string{}
		if liveMPVer != "" {
			vers["mpulse"] = liveMPVer
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "synced": liveMPVer != "", "versions": vers})
		return
	}
	if liveMPVer != "" {
		if vm, ok := manifest["versions"].(map[string]any); ok {
			vm["mpulse"] = liveMPVer
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"synced":     true,
		"source":     src,
		"updated_at": manifest["updated_at"],
		"versions":   manifest["versions"],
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
	manifestCacheMu  sync.Mutex
	manifestCacheVer map[string]string
	manifestCacheAt  time.Time
)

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

func binVersionsDiffer(cur, lat string) bool {
	c := normBinVer(cur)
	l := normBinVer(lat)
	if c == "" || l == "" {
		return false
	}
	if c == l || strings.HasPrefix(c, l) || strings.HasPrefix(l, c) {
		return false
	}
	return true
}

func (h *Handler) fetchManifestVersionsCached(force bool) map[string]string {
	manifestCacheMu.Lock()
	if !force && len(manifestCacheVer) > 0 && time.Since(manifestCacheAt) < 2*time.Minute {
		cp := make(map[string]string, len(manifestCacheVer))
		for k, v := range manifestCacheVer {
			cp[k] = v
		}
		manifestCacheMu.Unlock()
		return cp
	}
	manifestCacheMu.Unlock()

	st := h.store.GetSettings()
	irBase := strings.TrimRight(st.IranMirrorURL, "/")
	urls := []string{defaultManifestGH}
	if irBase != "" {
		urls = append(urls, irBase+"/bundle-manifest.json")
	}
	client := updater.MakeHTTPClient(10*time.Second, h.githubSocksProxy())
	out := map[string]string{}
	for _, u := range urls {
		reqM, rerr := http.NewRequest("GET", u+"?t="+strconv.FormatInt(time.Now().Unix(), 10), nil)
		if rerr != nil {
			continue
		}
		reqM.Header.Set("Cache-Control", "no-cache, no-store, max-age=0")
		reqM.Header.Set("Pragma", "no-cache")
		resp, err := client.Do(reqM)
		if err != nil {
			continue
		}
		var m struct {
			Versions map[string]string `json:"versions"`
		}
		decErr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&m)
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK && decErr == nil && len(m.Versions) > 0 {
			for k, v := range m.Versions {
				out[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
			}
			break
		}
	}
	if liveMP := fetchLiveMPulseVersion(client, irBase); liveMP != "" {
		out["mpulse"] = liveMP
	}
	if len(out) > 0 {
		manifestCacheMu.Lock()
		manifestCacheVer = out
		manifestCacheAt = time.Now()
		manifestCacheMu.Unlock()
	} else {
		manifestCacheMu.Lock()
		if len(manifestCacheVer) > 0 {
			for k, v := range manifestCacheVer {
				out[k] = v
			}
		}
		manifestCacheMu.Unlock()
	}
	return out
}

func evaluateBinInfo(installed map[string]bool, versions, latest map[string]string) (bool, []string, []string) {
	// Only check core tunnel engines for missing/outdated updates — prerequisites are never auto-flagged yellow.
	verCheckedKeys := []string{"mpulse", "wattun", "backhaul", "xray", "rathole", "paqet"}
	outdated := []string{}
	missing := []string{}
	for _, k := range verCheckedKeys {
		if !installed[k] {
			missing = append(missing, k)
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
	knownAnyID := map[string]bool{}
	knownSrvPorts := map[string]bool{}
	var knownSrvFwdCSV []string
	for _, dt := range dbTuns {
		if dt.Status == "deleted" {
			continue
		}
		knownAnyID[strconv.FormatInt(dt.ID, 10)] = true
		if dt.IranServerID == srvID || dt.ForeignServerID == srvID {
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
		// 2) ID matches a non-deleted tunnel in THIS panel's DB -> already ours
		if knownAnyID[idStr] {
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
			if cached, ok := h.binStatusCache[s.ID]; ok && cached.Checked && (now-cached.CheckedAt) < 300 {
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
	case "mpulse", "wattun", "backhaul", "bh", "rathole", "paqet", "xray":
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
			// Auto-detect only outdated + missing components from cache or quick probe
			h.binCacheMu.Lock()
			bi, okB := h.binStatusCache[id]
			h.binCacheMu.Unlock()
			if !okB || !bi.Checked {
				latest := h.fetchManifestVersionsCached(false)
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
	// checkPausedOrCanceled blocks while Paused and returns true if Canceled.
	checkPausedOrCanceled := func() bool {
		for {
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
			time.Sleep(350 * time.Millisecond)
		}
	}

	srvArch := h.detectServerArch(srv)
	archBundleFile := bundleFileForArch(srvArch)
	st := h.store.GetSettings()
	irBase := strings.TrimRight(st.IranMirrorURL, "/")
	bundleGH := bundleGHForArch(srvArch)
	bundleIR := irBase + "/" + archBundleFile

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

	// Step 1: Download & extract bundle to stageDir on remote server with fast Master Cache fallback
	dlURL := bundleGH
	srcEn, srcFa := "GitHub", "گیت‌هاب"
	dlFlags := "-fsSL"
	if src == "mirror" {
		dlURL = bundleIR
		srcEn, srcFa = "Iran Mirror", "میرور ایران"
	} else if src == "master" {
		srcEn, srcFa = "Master Cache", "کش سرور مستر"
		dlFlags = "-kfsSL"
		updateJob(func(j *ServerLiveSetupJob) {
			j.Percent = 8
			j.Stage = "Caching bundle on Master Server..."
			j.StageFa = "در حال کش کردن باندل روی سرور مستر..."
		})
		if err := h.ensureCachedFileEx(action == "fresh", "bundle/"+archBundleFile, bundleGH, bundleIR); err != nil {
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

	cachedBundlePath := filepath.Join(h.cacheDir(), "bundle", archBundleFile)
	inlineMaster := ""
	if src != "master" {
		if fi, serr := os.Stat(cachedBundlePath); serr == nil && !fi.IsDir() && fi.Size() > 1024 {
			inlineMaster = h.masterDistBaseURL(h.createDistToken()) + "/bundle/" + archBundleFile
		}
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
  if curl -kfsSL --connect-timeout 8 --max-time 60 %s -o "%s/bundle.tar.gz" && tar -tzf "%s/bundle.tar.gz" >/dev/null 2>&1; then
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
  if curl -fsSL --connect-timeout 7 --max-time 35 %s -o "%s/bundle.tar.gz" && tar -tzf "%s/bundle.tar.gz" >/dev/null 2>&1; then
    DL_OK=1
    USED_SRC="github"
  fi
fi`, stageDir, sshclient.ShQuote(bundleGH), stageDir, stageDir)
	} else if src == "github" && irBase != "" {
		altFb = fmt.Sprintf(`
if [ "$DL_OK" != "1" ]; then
  rm -f "%s/bundle.tar.gz"
  if curl -fsSL --connect-timeout 7 --max-time 35 %s -o "%s/bundle.tar.gz" && tar -tzf "%s/bundle.tar.gz" >/dev/null 2>&1; then
    DL_OK=1
    USED_SRC="mirror"
  fi
fi`, stageDir, sshclient.ShQuote(bundleIR), stageDir, stageDir)
	}

	dlCmd := mcArchSelfHealSh + fmt.Sprintf(`rm -rf %[1]s && mkdir -p %[1]s
DL_OK=0
USED_SRC=%[2]s
if curl %[3]s --connect-timeout 6 --max-time 30 --retry 1 %[4]s -o "%[1]s/bundle.tar.gz" && tar -tzf "%[1]s/bundle.tar.gz" >/dev/null 2>&1; then
  DL_OK=1
fi
%[6]s
%[5]s
if [ "$DL_OK" != "1" ]; then
  echo "MC_DL_FAIL" >&2
  exit 42
fi
tar -xzf "%[1]s/bundle.tar.gz" -C "%[1]s" || exit 42
[ -d "%[1]s/bin" ] || exit 42
echo "USED_SRC=$USED_SRC"
`, stageDir, sshclient.ShQuote(src), dlFlags, sshclient.ShQuote(dlURL), inlineFb, altFb)

	dlRes := h.runOnServer(srv, dlCmd, 110*time.Second)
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
		if cerr := h.ensureCachedFileEx(action == "fresh", "bundle/"+archBundleFile, bundleGH, bundleIR); cerr == nil {
			masterURL := h.masterDistBaseURL(h.createDistToken()) + "/bundle/" + archBundleFile
			fbCmd := mcArchSelfHealSh + fmt.Sprintf(`rm -rf %[1]s && mkdir -p %[1]s
curl -kfsSL --connect-timeout 8 --max-time 60 %[2]s -o "%[1]s/bundle.tar.gz" && tar -tzf "%[1]s/bundle.tar.gz" >/dev/null 2>&1 && tar -xzf "%[1]s/bundle.tar.gz" -C "%[1]s" && [ -d "%[1]s/bin" ] && echo "USED_SRC=master"
`, stageDir, sshclient.ShQuote(masterURL))
			dlRes = h.runOnServer(srv, fbCmd, 90*time.Second)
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
		wipeCmd := fmt.Sprintf(`for b in bh backhaul rathole paqet mpulse xray wattun wattun-wprobe eztunnel; do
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
		if srvArch == "amd64" {
			if fi, serr := os.Stat(filepath.Join(h.cacheDir(), "engines", sp.Bin)); serr == nil && !fi.IsDir() && fi.Size() > 16 {
				masterSingleURL = h.masterDistBaseURL(h.createDistToken()) + "/engines/" + sp.Bin
			}
		}

		fallbackSingle := ""
		if masterSingleURL != "" {
			fallbackSingle = fmt.Sprintf(`if [ ! -s "$SRC" ]; then curl -kfsSL --connect-timeout 8 --max-time 30 %s -o "$SRC" 2>/dev/null || true; fi`, sshclient.ShQuote(masterSingleURL))
		}
		if sp.Bin == "mpulse" || sp.Bin == "wattun" || sp.Bin == "bh" || sp.Bin == "xray" || sp.Bin == "curl" || sp.Bin == "unzip" || sp.Bin == "rathole" {
			ghStandalone := "https://github.com/htzserv/MControl/releases/download/bundle-latest/" + sp.Bin + "-linux-" + srvArch
			irStandalone := ""
			if irBase != "" {
				irStandalone = irBase + "/" + sp.Bin + "-linux-" + srvArch
			}
			priU, secU := ghStandalone, irStandalone
			if src == "mirror" && irStandalone != "" {
				priU, secU = irStandalone, ghStandalone
			}
			fallbackSingle += fmt.Sprintf(`
if [ ! -s "$SRC" ]; then
  curl -fsSL --connect-timeout 6 --max-time 25 %s -o "$SRC" 2>/dev/null || rm -f "$SRC"
fi`, sshclient.ShQuote(priU))
			if secU != "" {
				fallbackSingle += fmt.Sprintf(`
if [ ! -s "$SRC" ]; then
  curl -fsSL --connect-timeout 6 --max-time 25 %s -o "$SRC" 2>/dev/null || rm -f "$SRC"
fi`, sshclient.ShQuote(secU))
			}
			if sp.Bin == "mpulse" && src != "master" {
				mpBase := defaultMPulseMirrorBase
				if irBase != "" {
					mpBase = irBase + "/mpulse"
				}
				ts := strconv.FormatInt(time.Now().Unix(), 10)
				mpPrimary := mpBase + "/mpulse-linux-" + srvArch + "?t=" + ts
				mpDefault := defaultMPulseMirrorBase + "/mpulse-linux-" + srvArch + "?t=" + ts
				// Always prefer live MPulse release on ParsPack mirror over a potentially older bundle tarball.
				fallbackSingle = fmt.Sprintf(`
MP_LIVE_TMP="${SRC}.live"
for _mpu in %s %s; do
  if (curl -fsSL --connect-timeout 6 --max-time 30 -H 'Cache-Control: no-cache' "$_mpu" -o "$MP_LIVE_TMP" 2>/dev/null || curl -kfsSL --connect-timeout 6 --max-time 30 -H 'Cache-Control: no-cache' "$_mpu" -o "$MP_LIVE_TMP" 2>/dev/null || wget -q --tries=1 --timeout=10 --no-check-certificate -O "$MP_LIVE_TMP" "$_mpu" 2>/dev/null) && mc_elf_arch_ok "$MP_LIVE_TMP"; then
    mv -f "$MP_LIVE_TMP" "$SRC"
    break
  fi
  rm -f "$MP_LIVE_TMP" 2>/dev/null || true
done`, sshclient.ShQuote(mpPrimary), sshclient.ShQuote(mpDefault)) + fallbackSingle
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

		oneCmd := mcArchSelfHealSh + fmt.Sprintf(`%[7]sSRC="%[1]s/bin/%[2]s"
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
  ERR_MSG="missing from bundle"
fi
%[5]s
hash -r 2>/dev/null || true
TARGET=$(command -v %[2]s 2>/dev/null || ([ -x "/usr/local/bin/%[2]s" ] && echo "/usr/local/bin/%[2]s") || true)
if [ "$INSTALLED" = "1" ] && [ -n "$TARGET" ]; then
  EXEC_RC=0; EXEC_OUT=""
  case "%[2]s" in
    bh|backhaul) EXEC_OUT=$(timeout 2 "$TARGET" -v 2>&1); EXEC_RC=$? ;;
    xray)        EXEC_OUT=$(timeout 2 "$TARGET" version 2>&1); EXEC_RC=$? ;;
    speedtest)   EXEC_OUT=$(timeout 2 "$TARGET" --accept-license --accept-gdpr --version 2>&1); EXEC_RC=$? ;;
    unzip)       EXEC_OUT=$(timeout 2 "$TARGET" -v 2>&1); EXEC_RC=$? ;;
    gost)        EXEC_OUT=$(timeout 2 "$TARGET" -V 2>&1); EXEC_RC=$? ;;
    mpulse)      EXEC_OUT=$(timeout 2 "$TARGET" --version 2>&1); EXEC_RC=$? ;;
    wattun)      EXEC_OUT=$(timeout 2 "$TARGET" -version 2>&1); EXEC_RC=$? ;;
    curl)        EXEC_OUT=$(timeout 2 "$TARGET" --version 2>&1); EXEC_RC=$? ;;
    *)           EXEC_OUT=$(timeout 2 "$TARGET" --version 2>&1); EXEC_RC=$? ;;
  esac
  if [ "$EXEC_RC" -eq 126 ] || [ "$EXEC_RC" -eq 127 ]; then
    EXEC_HINT=$(printf '%%s\n' "$EXEC_OUT" | tr '\r\n' ' ' | sed -E 's/[[:space:]]+/ /g' | cut -c1-140)
    rm -f "/usr/local/bin/%[2]s" 2>/dev/null || true
    echo "MC_ENG_FAIL|incompatible binary (exit $EXEC_RC): ${EXEC_HINT:-missing GLIBC or wrong arch}"
  else
    %[6]s
    VER=$(printf '%%s\n' "$raw" | head -n 6 | sed -E 's/\x1B\[[0-9;]*[mK]//g' | grep -oE 'v?[0-9]+\.[0-9]+(\.[0-9]+)?([-._][A-Za-z0-9]+)*' | head -n 1)
    echo "MC_ENG_OK|$VER"
  fi
else
  echo "MC_ENG_FAIL|${ERR_MSG:-install failed}"
fi
`, stageDir, sp.Bin, fallbackSingle, symLink, aptFallback, verExtract, skipPrereqBlock, srvArch)

		oneTmo := 35 * time.Second
		if sp.Bin == "mpulse" {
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
		// Guaranteed fallback for MPulse: if mirror/GitHub/bundle failed on target server, push binary directly from Master over SSH/Peer!
		if !engOK && sp.Bin == "mpulse" && !checkPausedOrCanceled() {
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
	force := true
	if fi, err := os.Stat(full); err == nil && !fi.IsDir() && fi.Size() > 100000 && time.Since(fi.ModTime()) < 20*time.Minute {
		force = false
	}
	if err := h.ensureCachedFileEx(force, rel, wtGH, wtMirror); err != nil {
		if fi, serr := os.Stat(full); serr == nil && !fi.IsDir() && fi.Size() > 100000 {
			return full, nil
		}
		return "", err
	}
	return full, nil
}

// ensureMPulseCachedOnMaster caches the latest MPulse binary for arch (amd64/arm64) on Master
// from ParsPack mirror and GitHub bundle-latest (via Master Outbound proxy if enabled).
func (h *Handler) ensureMPulseCachedOnMaster(arch string) (string, error) {
	a := normalizeLinuxArch(arch)
	rel := "engines/mpulse-" + a
	full := filepath.Join(h.cacheDir(), filepath.FromSlash(rel))
	st := h.store.GetSettings()
	irBase := strings.TrimRight(strings.TrimSpace(st.IranMirrorURL), "/")
	mpMirror := defaultMPulseMirrorBase + "/mpulse-linux-" + a
	if irBase != "" {
		mpMirror = irBase + "/mpulse/mpulse-linux-" + a
	}
	mpGH := "https://github.com/htzserv/MControl/releases/download/bundle-latest/mpulse-linux-" + a
	force := true
	if fi, err := os.Stat(full); err == nil && !fi.IsDir() && fi.Size() > 100000 && time.Since(fi.ModTime()) < 20*time.Minute {
		force = false
	}
	if err := h.ensureCachedFileEx(force, rel, mpGH, mpMirror); err != nil {
		if fi, serr := os.Stat(full); serr == nil && !fi.IsDir() && fi.Size() > 100000 {
			return full, nil
		}
		return "", err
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
	if srv == nil {
		return 0, 0, "", fmt.Errorf("server is nil")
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
			if onStage != nil {
				onStage("Stage 1: Loading kernel tunnel modules...", "مرحله ۱: فعال‌سازی ماژول‌های کرنل تانل...")
			}
			_ = h.runOnServer(srv, kernelModulesCmd+"\nsysctl -w net.ipv6.bindv6only=0 >/dev/null 2>&1 || true", 20*time.Second)
		}
		return 1, 0, "kernel", nil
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
		Percent:      10,
		Stage:        "Stage 1: Installing required tunnel engine(s)...",
		StageFa:      "مرحله ۱: نصب سریع موتور(های) مورد نیاز تانل...",
		EnginesOrder: order,
		Engines:      engMap,
		StartedAt:    now,
		UpdatedAt:    now,
	}

	stopPoll := make(chan struct{})
	if onStage != nil {
		go func() {
			tk := time.NewTicker(450 * time.Millisecond)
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

	// Execute only the required Stage 1 engine specs (no APT, no unused engines, no prereqs!)
	h.executeServerLiveSetupJob(srv, tmpJob, specs, "update", "auto", false)
	close(stopPoll)

	if needKernel {
		_ = h.runOnServer(srv, kernelModulesCmd+"\nsysctl -w net.ipv6.bindv6only=0 >/dev/null 2>&1 || true", 20*time.Second)
	}

	h.liveSetupMu.Lock()
	okCnt, failCnt, usedSrc, errTxt := tmpJob.OKCount, tmpJob.FailCount, tmpJob.SourceUsed, tmpJob.Error
	h.liveSetupMu.Unlock()
	if errTxt != "" && okCnt == 0 {
		return okCnt, failCnt, usedSrc, fmt.Errorf("%s", errTxt)
	}
	return okCnt, failCnt, usedSrc, nil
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

