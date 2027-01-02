package api

import (
	"context"
	"encoding/base64"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/htzserv/MControl/internal/db"
	"github.com/htzserv/MControl/internal/sshclient"
)

// Toolbox: Multi-Server Network Optimizer (DNS Resolver Benchmark/Switcher,
// APT Mirror Speed Matrix, and Live Auto-Pilot Optimization) inspired by MDesign mirror.sh.

type toolboxDNSProvider struct {
	Name  string `json:"name"`
	IP1   string `json:"ip1"`
	IP2   string `json:"ip2"`
	Scope string `json:"scope"` // "iran" | "global"
}

type toolboxMirrorProvider struct {
	Name  string `json:"name"`
	URL   string `json:"url"`
	Scope string `json:"scope"` // "iran" | "global"
}

var toolboxIranDNS = []toolboxDNSProvider{
	{Name: "TIC (Zirsakht)", IP1: "217.218.127.127", IP2: "217.218.155.155", Scope: "iran"},
	{Name: "Pishgaman", IP1: "5.202.100.100", IP2: "5.202.100.101", Scope: "iran"},
	{Name: "Shecan", IP1: "178.22.122.100", IP2: "185.51.200.2", Scope: "iran"},
	{Name: "Electro", IP1: "78.157.42.100", IP2: "78.157.42.101", Scope: "iran"},
	{Name: "403.online", IP1: "10.202.10.202", IP2: "10.202.10.102", Scope: "iran"},
	{Name: "RadarGame", IP1: "10.202.10.10", IP2: "10.202.10.11", Scope: "iran"},
	{Name: "Hostiran", IP1: "172.29.0.100", IP2: "172.29.2.100", Scope: "iran"},
}

var toolboxGlobalDNS = []toolboxDNSProvider{
	{Name: "Cloudflare", IP1: "1.1.1.1", IP2: "1.0.0.1", Scope: "global"},
	{Name: "Google", IP1: "8.8.8.8", IP2: "8.8.4.4", Scope: "global"},
	{Name: "Quad9 (Secured)", IP1: "9.9.9.9", IP2: "149.112.112.112", Scope: "global"},
	{Name: "Cisco OpenDNS", IP1: "208.67.222.222", IP2: "208.67.220.220", Scope: "global"},
	{Name: "AdGuard DNS", IP1: "94.140.14.14", IP2: "94.140.15.15", Scope: "global"},
	{Name: "Control D", IP1: "76.76.2.0", IP2: "76.76.10.0", Scope: "global"},
	{Name: "DNS.WATCH", IP1: "84.200.69.80", IP2: "84.200.70.40", Scope: "global"},
	{Name: "Comodo Secure", IP1: "8.26.56.26", IP2: "8.20.247.20", Scope: "global"},
}

var toolboxIranMirrors = []toolboxMirrorProvider{
	{Name: "Asiatech", URL: "https://mirror.cdn.ir/ubuntu", Scope: "iran"},
	{Name: "LinuxMirrors", URL: "https://linuxmirrors.ir", Scope: "iran"},
	{Name: "Shatel", URL: "https://mirror.shatel.ir", Scope: "iran"},
	{Name: "Pishgaman", URL: "https://ubuntu.pishgaman.net", Scope: "iran"},
	{Name: "ArvanCloud", URL: "https://mirror.arvancloud.ir/ubuntu", Scope: "iran"},
	{Name: "IranServer", URL: "https://mirror.iranserver.com/ubuntu", Scope: "iran"},
	{Name: "AminiDC", URL: "http://mirror.aminidc.com/ubuntu", Scope: "iran"},
	{Name: "KimiaHost", URL: "https://ubuntu-mirror.kimiahost.com", Scope: "iran"},
	{Name: "DigitalVPS", URL: "https://mirror.digitalvps.ir/ubuntu", Scope: "iran"},
	{Name: "Sindad", URL: "https://ir.ubuntu.sindad.cloud/ubuntu", Scope: "iran"},
	{Name: "Petiak", URL: "https://archive.ubuntu.petiak.ir", Scope: "iran"},
	{Name: "0-1 Cloud", URL: "https://mirror.0-1.cloud/ubuntu", Scope: "iran"},
	{Name: "ManageIT", URL: "https://mirror.manageit.ir/ubuntu", Scope: "iran"},
	{Name: "MobinHost", URL: "https://mirror.mobinhost.com/ubuntu", Scope: "iran"},
	{Name: "Afranet", URL: "http://mirror.afranet.com/ubuntu", Scope: "iran"},
	{Name: "Liara", URL: "https://linux-mirror.liara.ir", Scope: "iran"},
	{Name: "AtlantisCloud", URL: "https://mirror.atlantiscloud.ir", Scope: "iran"},
	{Name: "Chabokan", URL: "https://mirror2.chabokan.net", Scope: "iran"},
	{Name: "Abrha", URL: "https://repo.abrha.net", Scope: "iran"},
	{Name: "ParsDev", URL: "https://mirror.parsdev.com", Scope: "iran"},
	{Name: "Kargadan", URL: "https://mirror.kargadan.ir", Scope: "iran"},
	{Name: "HyperClouds", URL: "https://mirror.hyperclouds.ir", Scope: "iran"},
	{Name: "Dimit Cloud", URL: "https://mirrors.ubuntu.dimit.cloud", Scope: "iran"},
	{Name: "Pars.host", URL: "https://ubuntu.pars.host", Scope: "iran"},
	{Name: "Sefroyek Pardaz", URL: "https://mirror.0-1.ir", Scope: "iran"},
	{Name: "IUT", URL: "http://repo.iut.ac.ir/repo/Ubuntu", Scope: "iran"},
	{Name: "Sharif University", URL: "http://mirrors.sharif.ir/ubuntu", Scope: "iran"},
	{Name: "University of Tehran", URL: "http://mirror.ut.ac.ir/ubuntu", Scope: "iran"},
	{Name: "Ubuntu Iran", URL: "https://ir.archive.ubuntu.com/ubuntu", Scope: "iran"},
}

var toolboxGlobalMirrors = []toolboxMirrorProvider{
	{Name: "Hetzner (Germany/EU)", URL: "https://mirror.hetzner.com/ubuntu/packages", Scope: "global"},
	{Name: "OVH (Europe)", URL: "http://mirrors.ovh.net/ubuntu", Scope: "global"},
	{Name: "DigitalOcean", URL: "http://mirrors.digitalocean.com/ubuntu", Scope: "global"},
	{Name: "LeaseWeb (Global)", URL: "http://mirror.leaseweb.com/ubuntu", Scope: "global"},
	{Name: "Ubuntu Germany (DE)", URL: "http://de.archive.ubuntu.com/ubuntu", Scope: "global"},
	{Name: "Ubuntu Netherlands (NL)", URL: "http://nl.archive.ubuntu.com/ubuntu", Scope: "global"},
	{Name: "Ubuntu France (FR)", URL: "http://fr.archive.ubuntu.com/ubuntu", Scope: "global"},
	{Name: "Ubuntu UK (GB)", URL: "http://gb.archive.ubuntu.com/ubuntu", Scope: "global"},
	{Name: "Ubuntu USA (US)", URL: "http://us.archive.ubuntu.com/ubuntu", Scope: "global"},
	{Name: "Ubuntu Turkey (TR)", URL: "http://tr.archive.ubuntu.com/ubuntu", Scope: "global"},
	{Name: "Ubuntu Finland (FI)", URL: "http://fi.archive.ubuntu.com/ubuntu", Scope: "global"},
	{Name: "Ubuntu Sweden (SE)", URL: "http://se.archive.ubuntu.com/ubuntu", Scope: "global"},
	{Name: "Ubuntu Austria (AT)", URL: "http://at.archive.ubuntu.com/ubuntu", Scope: "global"},
	{Name: "Ubuntu Official Main", URL: "http://archive.ubuntu.com/ubuntu", Scope: "global"},
	{Name: "Ubuntu Official HTTPS", URL: "https://archive.ubuntu.com/ubuntu", Scope: "global"},
}

var safeMirrorURLRx = regexp.MustCompile(`^https?://[A-Za-z0-9.\-:/_~%+]+$`)

func isValidToolboxMirrorURL(raw string) bool {
	u := strings.TrimRight(strings.TrimSpace(raw), "/")
	if len(u) < 10 || len(u) > 260 || !safeMirrorURLRx.MatchString(u) {
		return false
	}
	parsed, err := url.Parse(u)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return false
	}
	return true
}

func toolboxMirrorDisplayName(rawURL string) string {
	u := strings.ToLower(strings.TrimRight(strings.TrimSpace(rawURL), "/"))
	switch {
	case strings.Contains(u, "mirror.cdn.ir"):
		return "Asiatech"
	case strings.Contains(u, "aminidc") || strings.Contains(u, "amincloud"):
		return "AminiDC"
	case strings.Contains(u, "faraso"):
		return "Faraso"
	case strings.Contains(u, "sindad"):
		return "Sindad"
	case strings.Contains(u, "kimiahost"):
		return "KimiaHost"
	case strings.Contains(u, "petiak"):
		return "Petiak"
	case strings.Contains(u, "hostiran"):
		return "Hostiran"
	case strings.Contains(u, "bardia"):
		return "Bardia"
	case strings.Contains(u, "iranserver"):
		return "IranServer"
	case strings.Contains(u, "ir.archive.ubuntu.com"):
		return "Ubuntu Iran"
	case strings.Contains(u, "0-1.cloud"):
		return "0-1 Cloud"
	case strings.Contains(u, "linuxmirrors"):
		return "LinuxMirrors"
	case strings.Contains(u, "iut.ac.ir"):
		return "IUT"
	case strings.Contains(u, "shatel"):
		return "Shatel"
	case strings.Contains(u, "byteiran"):
		return "ByteIran"
	case strings.Contains(u, "rasanegar"):
		return "Rasanegar"
	case strings.Contains(u, "arvancloud"):
		return "ArvanCloud"
	case strings.Contains(u, "sharif"):
		return "Sharif Univ"
	case strings.Contains(u, "ut.ac.ir"):
		return "Univ of Tehran"
	case strings.Contains(u, "manageit"):
		return "ManageIT"
	case strings.Contains(u, "pishgaman"):
		return "Pishgaman"
	case strings.Contains(u, "mobinhost"):
		return "MobinHost"
	case strings.Contains(u, "afranet"):
		return "Afranet"
	case strings.Contains(u, "digitalvps"):
		return "DigitalVPS"
	case strings.Contains(u, "liara"):
		return "Liara"
	case strings.Contains(u, "atlantiscloud"):
		return "AtlantisCloud"
	case strings.Contains(u, "chabokan"):
		return "Chabokan"
	case strings.Contains(u, "abrha"):
		return "Abrha"
	case strings.Contains(u, "parsdev"):
		return "ParsDev"
	case strings.Contains(u, "kargadan"):
		return "Kargadan"
	case strings.Contains(u, "hyperclouds"):
		return "HyperClouds"
	case strings.Contains(u, "dimit"):
		return "Dimit Cloud"
	case strings.Contains(u, "pars.host"):
		return "Pars.host"
	case strings.Contains(u, "0-1.ir"):
		return "Sefroyek Pardaz"
	case strings.Contains(u, "hetzner"):
		return "Hetzner Cloud"
	case strings.Contains(u, "ovh"):
		return "OVH Cloud"
	case strings.Contains(u, "digitalocean"):
		return "DigitalOcean"
	case strings.Contains(u, "leaseweb"):
		return "LeaseWeb"
	case strings.Contains(u, "de.archive.ubuntu.com"):
		return "Ubuntu Germany"
	case strings.Contains(u, "nl.archive.ubuntu.com"):
		return "Ubuntu Netherlands"
	case strings.Contains(u, "fr.archive.ubuntu.com"):
		return "Ubuntu France"
	case strings.Contains(u, "gb.archive.ubuntu.com"):
		return "Ubuntu UK"
	case strings.Contains(u, "us.archive.ubuntu.com"):
		return "Ubuntu USA"
	case strings.Contains(u, "tr.archive.ubuntu.com"):
		return "Ubuntu Turkey"
	case strings.Contains(u, "fi.archive.ubuntu.com"):
		return "Ubuntu Finland"
	case strings.Contains(u, "se.archive.ubuntu.com"):
		return "Ubuntu Sweden"
	case strings.Contains(u, "at.archive.ubuntu.com"):
		return "Ubuntu Austria"
	case strings.Contains(u, "archive.ubuntu.com"):
		return "Official Archive"
	}
	if p, err := url.Parse(rawURL); err == nil && p.Host != "" {
		return p.Host
	}
	return "Default"
}

func toolboxDNSDisplayName(ip1, ip2 string) string {
	for _, list := range [][]toolboxDNSProvider{toolboxIranDNS, toolboxGlobalDNS} {
		for _, p := range list {
			if ip1 == p.IP1 || ip1 == p.IP2 {
				return p.Name
			}
		}
	}
	if ip1 == "" || ip1 == "None" {
		return "Default"
	}
	return "Custom"
}

func formatMirrorSpeed(bps float64) (string, float64) {
	if bps <= 0 {
		return "Unreachable", 0
	}
	mbps := math.Round(((bps*8.0)/1_000_000.0)*100) / 100
	kb := bps / 1024.0
	if kb >= 1024.0 {
		mb := kb / 1024.0
		return fmt.Sprintf("%.2f MB/s (%.1f Mbps)", mb, mbps), mbps
	}
	return fmt.Sprintf("%.1f KB/s (%.2f Mbps)", kb, mbps), mbps
}

// toolboxExecTarget runs a bash script on either a managed server (id > 0) or Master local host (id == 0, non-tenant only).
func (h *Handler) toolboxExecTarget(id int64, cmd string, timeout time.Duration) (srvName, srvRole, srvHost string, res sshclient.Result) {
	if id == 0 {
		if h.tenantMode {
			return "Master", "local", "127.0.0.1", sshclient.Result{Err: fmt.Errorf("master host toolbox access is restricted to superadmin")}
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		out, err := exec.CommandContext(ctx, "bash", "-c", cmd).CombinedOutput()
		return "Master (Local)", "local", "127.0.0.1", sshclient.Result{Output: strings.TrimSpace(string(out)), Err: err}
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		return fmt.Sprintf("#%d", id), "", "", sshclient.Result{Err: fmt.Errorf("server #%d not found", id)}
	}
	host := strings.TrimSpace(srv.IPv4)
	if host == "" || strings.EqualFold(host, "N/A") {
		host = srv.Host
	}
	return srv.Name, srv.Role, host, h.runOnServer(srv, cmd, timeout)
}

func (h *Handler) resolveToolboxScope(scope string, srvRole string, srv *db.Server) string {
	s := strings.ToLower(strings.TrimSpace(scope))
	if s == "iran" || s == "global" {
		return s
	}
	if strings.EqualFold(srvRole, "iran") || (srv != nil && strings.EqualFold(strings.TrimSpace(srv.CountryCode), "IR")) {
		return "iran"
	}
	return "global"
}

// ── 1. Catalog Endpoint ─────────────────────────────────────────────────────

func (h *Handler) handleToolboxCatalog(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"iran_dns":       toolboxIranDNS,
		"global_dns":     toolboxGlobalDNS,
		"iran_mirrors":   toolboxIranMirrors,
		"global_mirrors": toolboxGlobalMirrors,
		"can_master":     !h.tenantMode,
	})
}

// ── 2. Server Network Status Probe (OS / Active Mirror / Active DNS) ────────

type toolboxServerStatus struct {
	ServerID   int64  `json:"server_id"`
	Name       string `json:"name"`
	Role       string `json:"role"`
	Host       string `json:"host"`
	OK         bool   `json:"ok"`
	OSID       string `json:"os_id"`
	OSRelease  string `json:"os_release"`
	Codename   string `json:"codename"`
	Arch       string `json:"arch"`
	HasApt     bool   `json:"has_apt"`
	AptFormat  string `json:"apt_format"` // "deb822" | "legacy" | "none"
	MirrorURL  string `json:"mirror_url"`
	MirrorName string `json:"mirror_name"`
	DNS1       string `json:"dns1"`
	DNS2       string `json:"dns2"`
	DNSName    string `json:"dns_name"`
	Error      string `json:"error,omitempty"`
}

const toolboxStatusProbeSh = `
OS_ID="linux"; OS_REL=""; CODENAME=""
if [ -r /etc/os-release ]; then
  OS_ID=$(awk -F= '/^ID=/{gsub(/"/,"",$2); print tolower($2); exit}' /etc/os-release 2>/dev/null)
  OS_REL=$(awk -F= '/^VERSION_ID=/{gsub(/"/,"",$2); print $2; exit}' /etc/os-release 2>/dev/null)
  CODENAME=$(awk -F= '/^(UBUNTU_CODENAME|VERSION_CODENAME)=/{gsub(/"/,"",$2); if($2!=""){print $2; exit}}' /etc/os-release 2>/dev/null)
fi
if [ -z "$CODENAME" ] && command -v lsb_release >/dev/null 2>&1; then
  CODENAME=$(lsb_release -cs 2>/dev/null || true)
fi
[ -z "$CODENAME" ] && CODENAME="jammy"
ARCH=$(dpkg --print-architecture 2>/dev/null || uname -m)
HAS_APT="0"; command -v apt-get >/dev/null 2>&1 && HAS_APT="1"
APT_FMT="none"; MURL=""
if [ -f /etc/apt/sources.list.d/ubuntu.sources ]; then
  APT_FMT="deb822"
  MURL=$(awk '/^[[:space:]]*URIs:/{print $2; exit}' /etc/apt/sources.list.d/ubuntu.sources 2>/dev/null)
elif [ -f /etc/apt/sources.list ]; then
  APT_FMT="legacy"
  MURL=$(awk '/^[[:space:]]*deb[[:space:]]+/{for(i=2;i<=NF;i++){if($i ~ /^https?:\/\//){print $i; exit}}}' /etc/apt/sources.list 2>/dev/null)
fi
[ -z "$MURL" ] && MURL="http://archive.ubuntu.com/ubuntu"
DNS_ARR=""
if command -v resolvectl >/dev/null 2>&1; then
  DNS_ARR=$(resolvectl dns 2>/dev/null | awk -F': ' '{print $2}' | tr ' ' '\n' | grep -E '^[0-9a-fA-F:.]+$' | grep -v '^127\.' | awk '!seen[$0]++' | head -n 2 | tr '\n' ' ')
fi
if [ -z "$(echo "$DNS_ARR" | tr -d ' ')" ] && [ -f /etc/resolv.conf ]; then
  DNS_ARR=$(awk '/^[[:space:]]*nameserver[[:space:]]+/{print $2}' /etc/resolv.conf 2>/dev/null | grep -v '^127\.' | awk '!seen[$0]++' | head -n 2 | tr '\n' ' ')
fi
DNS1=$(echo "$DNS_ARR" | awk '{print $1}')
DNS2=$(echo "$DNS_ARR" | awk '{print $2}')
[ -z "$DNS1" ] && DNS1="None"
[ -z "$DNS2" ] && DNS2="None"
printf 'TB_STAT|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' "$OS_ID" "$OS_REL" "$CODENAME" "$ARCH" "$HAS_APT" "$APT_FMT" "$MURL" "$DNS1" "$DNS2"
`

func (h *Handler) probeOneToolboxStatus(id int64) toolboxServerStatus {
	name, role, host, res := h.toolboxExecTarget(id, toolboxStatusProbeSh, 15*time.Second)
	st := toolboxServerStatus{
		ServerID: id,
		Name:     name,
		Role:     role,
		Host:     host,
	}
	if res.Err != nil && !strings.Contains(res.Output, "TB_STAT|") {
		st.Error = res.Err.Error()
		return st
	}
	for _, ln := range strings.Split(res.Output, "\n") {
		ln = strings.TrimSpace(ln)
		if !strings.HasPrefix(ln, "TB_STAT|") {
			continue
		}
		parts := strings.Split(ln, "|")
		if len(parts) >= 10 {
			st.OK = true
			st.OSID = parts[1]
			st.OSRelease = parts[2]
			st.Codename = parts[3]
			st.Arch = parts[4]
			st.HasApt = parts[5] == "1"
			st.AptFormat = parts[6]
			st.MirrorURL = strings.TrimRight(parts[7], "/")
			st.MirrorName = toolboxMirrorDisplayName(st.MirrorURL)
			st.DNS1 = parts[8]
			st.DNS2 = parts[9]
			st.DNSName = toolboxDNSDisplayName(st.DNS1, st.DNS2)
			break
		}
	}
	if !st.OK {
		st.Error = "could not parse server status"
	}
	return st
}

func (h *Handler) handleToolboxStatus(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ServerIDs []int64 `json:"server_ids"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	ids := dedupInt64(req.ServerIDs)
	if len(ids) == 0 {
		srvs, _ := h.store.ListServers()
		for _, s := range srvs {
			ids = append(ids, s.ID)
		}
	}
	out := make([]toolboxServerStatus, len(ids))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Add(1)
		go func(idx int, sid int64) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out[idx] = h.probeOneToolboxStatus(sid)
		}(i, id)
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "servers": out})
}

// ── 3. DNS Benchmark & Apply ────────────────────────────────────────────────

type toolboxDNSBenchItem struct {
	Name  string  `json:"name"`
	IP1   string  `json:"ip1"`
	IP2   string  `json:"ip2"`
	AvgMs float64 `json:"avg_ms"`
	T1Ms  float64 `json:"t1_ms"`
	T2Ms  float64 `json:"t2_ms"`
	OK    bool    `json:"ok"`
	Scope string  `json:"scope"`
}

func buildDNSBenchScript(providers []toolboxDNSProvider) string {
	var sb strings.Builder
	for _, p := range providers {
		sb.WriteString(fmt.Sprintf("%s|%s|%s\n", p.Name, p.IP1, p.IP2))
	}
	b64List := base64.StdEncoding.EncodeToString([]byte(sb.String()))
	return fmt.Sprintf(`
TMPD=$(mktemp -d); trap 'rm -rf "$TMPD"' EXIT
printf '%%s' %s | base64 -d > "$TMPD/list.txt"
HAS_DIG=0; command -v dig >/dev/null 2>&1 && HAS_DIG=1
HAS_PY3=0; command -v python3 >/dev/null 2>&1 && HAS_PY3=1

probe_one_ip() {
  local ip="$1"
  if [ "$HAS_DIG" = "1" ]; then
    dig @"$ip" google.com +time=2 +tries=1 +stats 2>/dev/null | awk '/Query time:/ {print $4; exit}'
  elif [ "$HAS_PY3" = "1" ]; then
    python3 - "$ip" <<'PY' 2>/dev/null
import socket, sys, time
ip = sys.argv[1]
q = b'\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06google\x03com\x00\x00\x01\x00\x01'
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2.0)
t0 = time.monotonic()
try:
    s.sendto(q, (ip, 53))
    data, _ = s.recvfrom(512)
    if len(data) >= 12:
        print(f"{(time.monotonic()-t0)*1000:.1f}")
except Exception:
    pass
finally:
    s.close()
PY
  fi
}

idx=0
while IFS='|' read -r name ip1 ip2; do
  [ -z "$name" ] && continue
  idx=$((idx + 1))
  (
    t1=$(probe_one_ip "$ip1")
    t2=$(probe_one_ip "$ip2")
    avg=$(awk -v a="$t1" -v b="$t2" 'BEGIN{
      ha=(a ~ /^[0-9]+(\.[0-9]+)?$/); hb=(b ~ /^[0-9]+(\.[0-9]+)?$/);
      if(ha && hb) printf "%%.1f", (a+b)/2;
      else if(ha) printf "%%.1f", a;
      else if(hb) printf "%%.1f", b;
      else print "-1";
    }')
    printf 'TB_DNS|%%s|%%s|%%s|%%s|%%s|%%s\n' "$name" "$ip1" "$ip2" "$avg" "${t1:--1}" "${t2:--1}" > "$TMPD/r_${idx}"
  ) &
done < "$TMPD/list.txt"
wait
cat "$TMPD"/r_* 2>/dev/null || true
`, sshclient.ShQuote(b64List))
}

func (h *Handler) runDNSBenchOnTarget(id int64, scope string) ([]toolboxDNSBenchItem, string, error) {
	var srv *db.Server
	role := "local"
	if id > 0 {
		s, err := h.store.GetServerWithSecret(id)
		if err != nil {
			return nil, "", fmt.Errorf("server #%d not found", id)
		}
		srv = s
		role = s.Role
	}
	effScope := h.resolveToolboxScope(scope, role, srv)
	provs := toolboxGlobalDNS
	if effScope == "iran" {
		provs = toolboxIranDNS
	}
	cmd := buildDNSBenchScript(provs)
	_, _, _, res := h.toolboxExecTarget(id, cmd, 25*time.Second)
	if res.Err != nil && !strings.Contains(res.Output, "TB_DNS|") {
		return nil, effScope, res.Err
	}
	var items []toolboxDNSBenchItem
	for _, ln := range strings.Split(res.Output, "\n") {
		ln = strings.TrimSpace(ln)
		if !strings.HasPrefix(ln, "TB_DNS|") {
			continue
		}
		p := strings.Split(ln, "|")
		if len(p) < 7 {
			continue
		}
		avg, _ := strconv.ParseFloat(p[4], 64)
		t1, _ := strconv.ParseFloat(p[5], 64)
		t2, _ := strconv.ParseFloat(p[6], 64)
		items = append(items, toolboxDNSBenchItem{
			Name:  p[1],
			IP1:   p[2],
			IP2:   p[3],
			AvgMs: avg,
			T1Ms:  t1,
			T2Ms:  t2,
			OK:    avg >= 0,
			Scope: effScope,
		})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].OK != items[j].OK {
			return items[i].OK
		}
		return items[i].AvgMs < items[j].AvgMs
	})
	return items, effScope, nil
}

func (h *Handler) handleToolboxDNSBench(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ServerID int64  `json:"server_id"`
		Scope    string `json:"scope"` // "auto" | "iran" | "global"
	}
	if !readJSON(w, r, &req) {
		return
	}
	items, effScope, err := h.runDNSBenchOnTarget(req.ServerID, req.Scope)
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"server_id": req.ServerID,
		"scope":     effScope,
		"results":   items,
	})
}

func buildApplyDNSScript(p1, p2 string) string {
	return fmt.Sprintf(`set -e
P1=%s
P2=%s
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet systemd-resolved 2>/dev/null; then
  mkdir -p /etc/systemd/resolved.conf.d
  cat > /etc/systemd/resolved.conf.d/mcontrol_dns.conf <<EOF
[Resolve]
DNS=${P1} ${P2}
FallbackDNS=1.1.1.1 8.8.8.8
EOF
  rm -f /etc/systemd/resolved.conf.d/mtunnel_dns.conf 2>/dev/null || true
  systemctl restart systemd-resolved 2>/dev/null || true
else
  [ -L /etc/resolv.conf ] && rm -f /etc/resolv.conf || true
  cat > /etc/resolv.conf <<EOF
nameserver ${P1}
nameserver ${P2}
EOF
fi
echo "TB_DNS_APPLIED"
`, sshclient.ShQuote(p1), sshclient.ShQuote(p2))
}

func (h *Handler) handleToolboxDNSApply(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ServerIDs []int64 `json:"server_ids"`
		Name      string  `json:"name"`
		IP1       string  `json:"ip1"`
		IP2       string  `json:"ip2"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	ids := dedupInt64(req.ServerIDs)
	if len(ids) == 0 {
		fail(w, http.StatusBadRequest, "select at least one server")
		return
	}
	ip1 := strings.TrimSpace(req.IP1)
	ip2 := strings.TrimSpace(req.IP2)
	if ip2 == "" {
		ip2 = ip1
	}
	if net.ParseIP(ip1) == nil || net.ParseIP(ip2) == nil {
		fail(w, http.StatusBadRequest, "invalid DNS IP address")
		return
	}
	cmd := buildApplyDNSScript(ip1, ip2)
	type applyRes struct {
		ServerID int64  `json:"server_id"`
		Name     string `json:"name"`
		OK       bool   `json:"ok"`
		DNS1     string `json:"dns1"`
		DNS2     string `json:"dns2"`
		Error    string `json:"error,omitempty"`
	}
	results := make([]applyRes, len(ids))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Add(1)
		go func(idx int, sid int64) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			sName, _, _, res := h.toolboxExecTarget(sid, cmd, 20*time.Second)
			ok := res.Err == nil && strings.Contains(res.Output, "TB_DNS_APPLIED")
			errMsg := ""
			if !ok {
				if res.Err != nil {
					errMsg = res.Err.Error()
				} else {
					errMsg = strings.TrimSpace(res.Output)
				}
			}
			results[idx] = applyRes{ServerID: sid, Name: sName, OK: ok, DNS1: ip1, DNS2: ip2, Error: errMsg}
		}(i, id)
	}
	wg.Wait()
	h.logAudit(r.Header.Get("X-MC-User"), r.Method, r.URL.Path, fmt.Sprintf("dns=%s (%s,%s) servers=%v", req.Name, ip1, ip2, ids))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "results": results})
}

// ── 4. APT Mirror Benchmark & Apply ─────────────────────────────────────────

type toolboxMirrorBenchItem struct {
	Name         string  `json:"name"`
	URL          string  `json:"url"`
	SpeedBps     int64   `json:"speed_bps"`
	Mbps         float64 `json:"mbps"`
	SpeedDisplay string  `json:"speed_display"`
	OK           bool    `json:"ok"`
	Scope        string  `json:"scope"`
}

func buildMirrorBenchScript(mirrors []toolboxMirrorProvider) string {
	var sb strings.Builder
	for _, m := range mirrors {
		sb.WriteString(fmt.Sprintf("%s|%s\n", m.Name, strings.TrimRight(m.URL, "/")))
	}
	b64List := base64.StdEncoding.EncodeToString([]byte(sb.String()))
	return fmt.Sprintf(`
TMPD=$(mktemp -d); trap 'rm -rf "$TMPD"' EXIT
printf '%%s' %s | base64 -d > "$TMPD/list.txt"
CODENAME=""
if [ -r /etc/os-release ]; then
  CODENAME=$(awk -F= '/^(UBUNTU_CODENAME|VERSION_CODENAME)=/{gsub(/"/,"",$2); if($2!=""){print $2; exit}}' /etc/os-release 2>/dev/null)
fi
if [ -z "$CODENAME" ] && command -v lsb_release >/dev/null 2>&1; then
  CODENAME=$(lsb_release -cs 2>/dev/null || true)
fi
[ -z "$CODENAME" ] && CODENAME="jammy"
echo "TB_CODENAME|$CODENAME"

idx=0
running=0
while IFS='|' read -r name murl; do
  [ -z "$name" ] && continue
  idx=$((idx + 1))
  (
    murl="${murl%%%%/}"
    tf="${murl}/dists/${CODENAME}/Release"
    bps=$(curl -s -k -L --connect-timeout 2 -m 5 -o /dev/null -w '%%{http_code}|%%{speed_download}' "$tf" 2>/dev/null || echo "000|0")
    code="${bps%%%%|*}"
    spd="${bps#*|}"
    clean=$(awk -v c="$code" -v s="$spd" 'BEGIN{if(c=="200" && s+0>0) printf "%%.0f", s; else print "0"}')
    printf 'TB_MIR|%%s|%%s|%%s\n' "$name" "$murl" "$clean" > "$TMPD/m_${idx}"
  ) &
  running=$((running + 1))
  if [ "$running" -ge 6 ]; then
    wait
    running=0
  fi
done < "$TMPD/list.txt"
wait
cat "$TMPD"/m_* 2>/dev/null || true
`, sshclient.ShQuote(b64List))
}

func (h *Handler) runMirrorBenchOnTarget(id int64, scope string) ([]toolboxMirrorBenchItem, string, string, error) {
	var srv *db.Server
	role := "local"
	if id > 0 {
		s, err := h.store.GetServerWithSecret(id)
		if err != nil {
			return nil, "", "", fmt.Errorf("server #%d not found", id)
		}
		srv = s
		role = s.Role
	}
	effScope := h.resolveToolboxScope(scope, role, srv)
	list := toolboxGlobalMirrors
	if effScope == "iran" {
		list = toolboxIranMirrors
	}
	cmd := buildMirrorBenchScript(list)
	_, _, _, res := h.toolboxExecTarget(id, cmd, 45*time.Second)
	if res.Err != nil && !strings.Contains(res.Output, "TB_MIR|") {
		return nil, effScope, "", res.Err
	}
	codename := ""
	var items []toolboxMirrorBenchItem
	for _, ln := range strings.Split(res.Output, "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "TB_CODENAME|") {
			codename = strings.TrimPrefix(ln, "TB_CODENAME|")
			continue
		}
		if !strings.HasPrefix(ln, "TB_MIR|") {
			continue
		}
		p := strings.Split(ln, "|")
		if len(p) < 4 {
			continue
		}
		bps, _ := strconv.ParseInt(strings.TrimSpace(p[3]), 10, 64)
		disp, mbps := formatMirrorSpeed(float64(bps))
		items = append(items, toolboxMirrorBenchItem{
			Name:         p[1],
			URL:          p[2],
			SpeedBps:     bps,
			Mbps:         mbps,
			SpeedDisplay: disp,
			OK:           bps > 0,
			Scope:        effScope,
		})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].OK != items[j].OK {
			return items[i].OK
		}
		return items[i].SpeedBps > items[j].SpeedBps
	})
	return items, effScope, codename, nil
}

func (h *Handler) handleToolboxMirrorBench(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ServerID int64  `json:"server_id"`
		Scope    string `json:"scope"` // "auto" | "iran" | "global"
	}
	if !readJSON(w, r, &req) {
		return
	}
	items, effScope, codename, err := h.runMirrorBenchOnTarget(req.ServerID, req.Scope)
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"server_id": req.ServerID,
		"scope":     effScope,
		"codename":  codename,
		"results":   items,
	})
}

func buildApplyMirrorScript(mirrorURL string) string {
	return fmt.Sprintf(`set -e
command -v apt-get >/dev/null 2>&1 || { echo "TB_ERR|apt-get not found on this OS"; exit 1; }
OS_ID=""
CODENAME=""
if [ -r /etc/os-release ]; then
  OS_ID=$(awk -F= '/^ID=/{gsub(/"/,"",$2); print tolower($2); exit}' /etc/os-release 2>/dev/null)
  CODENAME=$(awk -F= '/^(UBUNTU_CODENAME|VERSION_CODENAME)=/{gsub(/"/,"",$2); if($2!=""){print $2; exit}}' /etc/os-release 2>/dev/null)
fi
if [ -z "$CODENAME" ] && command -v lsb_release >/dev/null 2>&1; then
  CODENAME=$(lsb_release -cs 2>/dev/null || true)
fi
if [ -n "$OS_ID" ] && [ "$OS_ID" != "ubuntu" ]; then
  echo "TB_ERR|Ubuntu APT mirror cannot be applied to non-Ubuntu OS ($OS_ID)"
  exit 1
fi
[ -z "$CODENAME" ] && CODENAME="jammy"
MURL=%s
BDIR="/etc/apt/backup_$(date +%%Y%%m%%d_%%H%%M%%S)"
mkdir -p "$BDIR"
if [ -f /etc/apt/sources.list.d/ubuntu.sources ]; then
  cp /etc/apt/sources.list.d/ubuntu.sources "$BDIR/" 2>/dev/null || true
  cat > /etc/apt/sources.list.d/ubuntu.sources <<EOF
Types: deb
URIs: ${MURL}
Suites: ${CODENAME} ${CODENAME}-updates ${CODENAME}-backports ${CODENAME}-security
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
EOF
else
  [ -f /etc/apt/sources.list ] && cp /etc/apt/sources.list "$BDIR/" 2>/dev/null || true
  cat > /etc/apt/sources.list <<EOF
deb ${MURL} ${CODENAME} main restricted universe multiverse
deb ${MURL} ${CODENAME}-updates main restricted universe multiverse
deb ${MURL} ${CODENAME}-backports main restricted universe multiverse
deb ${MURL} ${CODENAME}-security main restricted universe multiverse
EOF
fi
DEBIAN_FRONTEND=noninteractive apt-get update -qq 2>&1 || true
echo "TB_MIRROR_APPLIED|${CODENAME}"
`, sshclient.ShQuote(strings.TrimRight(strings.TrimSpace(mirrorURL), "/")))
}

func (h *Handler) handleToolboxMirrorApply(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ServerIDs  []int64 `json:"server_ids"`
		MirrorURL  string  `json:"mirror_url"`
		MirrorName string  `json:"mirror_name"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	ids := dedupInt64(req.ServerIDs)
	if len(ids) == 0 {
		fail(w, http.StatusBadRequest, "select at least one server")
		return
	}
	murl := strings.TrimRight(strings.TrimSpace(req.MirrorURL), "/")
	if !isValidToolboxMirrorURL(murl) {
		fail(w, http.StatusBadRequest, "invalid APT mirror URL")
		return
	}
	mname := strings.TrimSpace(req.MirrorName)
	if mname == "" {
		mname = toolboxMirrorDisplayName(murl)
	}
	cmd := buildApplyMirrorScript(murl)
	type applyRes struct {
		ServerID   int64  `json:"server_id"`
		Name       string `json:"name"`
		OK         bool   `json:"ok"`
		MirrorName string `json:"mirror_name"`
		MirrorURL  string `json:"mirror_url"`
		Codename   string `json:"codename,omitempty"`
		Error      string `json:"error,omitempty"`
	}
	results := make([]applyRes, len(ids))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Add(1)
		go func(idx int, sid int64) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			sName, _, _, res := h.toolboxExecTarget(sid, cmd, 50*time.Second)
			ok := false
			code := ""
			errMsg := ""
			for _, ln := range strings.Split(res.Output, "\n") {
				ln = strings.TrimSpace(ln)
				if strings.HasPrefix(ln, "TB_MIRROR_APPLIED|") {
					ok = true
					code = strings.TrimPrefix(ln, "TB_MIRROR_APPLIED|")
				} else if strings.HasPrefix(ln, "TB_ERR|") {
					errMsg = strings.TrimPrefix(ln, "TB_ERR|")
				}
			}
			if !ok && errMsg == "" {
				if res.Err != nil {
					errMsg = res.Err.Error()
				} else {
					errMsg = strings.TrimSpace(res.Output)
				}
			}
			results[idx] = applyRes{
				ServerID: sid, Name: sName, OK: ok,
				MirrorName: mname, MirrorURL: murl, Codename: code, Error: errMsg,
			}
		}(i, id)
	}
	wg.Wait()
	h.logAudit(r.Header.Get("X-MC-User"), r.Method, r.URL.Path, fmt.Sprintf("mirror=%s (%s) servers=%v", mname, murl, ids))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "results": results})
}

// ── 5. Async Live Auto-Pilot Optimization (Multi-Server Progress) ───────────

type toolboxAutoServerItem struct {
	ServerID     int64   `json:"server_id"`
	Name         string  `json:"name"`
	Role         string  `json:"role"`
	Scope        string  `json:"scope"`
	State        string  `json:"state"` // "queued" | "running" | "done" | "error"
	Stage        string  `json:"stage"`
	Percent      int     `json:"percent"`
	DNSName      string  `json:"dns_name,omitempty"`
	DNS1         string  `json:"dns1,omitempty"`
	DNS2         string  `json:"dns2,omitempty"`
	DNSMs        float64 `json:"dns_ms,omitempty"`
	MirrorName   string  `json:"mirror_name,omitempty"`
	MirrorURL    string  `json:"mirror_url,omitempty"`
	MirrorSpeed  string  `json:"mirror_speed,omitempty"`
	Error        string  `json:"error,omitempty"`
}

type toolboxAutoJob struct {
	ID          string                  `json:"id"`
	Running     bool                    `json:"running"`
	Done        bool                    `json:"done"`
	Scope       string                  `json:"scope"`
	ApplyDNS    bool                    `json:"apply_dns"`
	ApplyMirror bool                    `json:"apply_mirror"`
	Percent     int                     `json:"percent"`
	DoneCount   int                     `json:"done_count"`
	TotalCount  int                     `json:"total_count"`
	StartedAt   int64                   `json:"started_at"`
	Items       []toolboxAutoServerItem `json:"items"`
}

var (
	toolboxJobMu   sync.Mutex
	toolboxJobs    = map[string]*toolboxAutoJob{}
	toolboxJobSeq  atomic.Uint64
	toolboxLastID  string
)

func cloneToolboxJob(j *toolboxAutoJob) toolboxAutoJob {
	cp := *j
	cp.Items = append([]toolboxAutoServerItem(nil), j.Items...)
	return cp
}

func (h *Handler) handleToolboxAutoPilotStart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ServerIDs   []int64 `json:"server_ids"`
		Scope       string  `json:"scope"` // "auto" | "iran" | "global"
		ApplyDNS    *bool   `json:"apply_dns"`
		ApplyMirror *bool   `json:"apply_mirror"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	ids := dedupInt64(req.ServerIDs)
	if len(ids) == 0 {
		fail(w, http.StatusBadRequest, "select at least one server")
		return
	}
	doDNS := req.ApplyDNS == nil || *req.ApplyDNS
	doMir := req.ApplyMirror == nil || *req.ApplyMirror
	if !doDNS && !doMir {
		fail(w, http.StatusBadRequest, "enable at least DNS or APT Mirror optimization")
		return
	}
	scope := strings.ToLower(strings.TrimSpace(req.Scope))
	if scope != "iran" && scope != "global" {
		scope = "auto"
	}

	items := make([]toolboxAutoServerItem, len(ids))
	for i, sid := range ids {
		name, role := "Master (Local)", "local"
		var srv *db.Server
		if sid > 0 {
			if s, err := h.store.GetServerWithSecret(sid); err == nil {
				name, role = s.Name, s.Role
				srv = s
			} else {
				name = fmt.Sprintf("#%d", sid)
			}
		}
		items[i] = toolboxAutoServerItem{
			ServerID: sid,
			Name:     name,
			Role:     role,
			Scope:    h.resolveToolboxScope(scope, role, srv),
			State:    "queued",
			Stage:    "Waiting in queue...",
			Percent:  0,
		}
	}

	jid := fmt.Sprintf("tb_%d_%d", time.Now().Unix(), toolboxJobSeq.Add(1))
	job := &toolboxAutoJob{
		ID:          jid,
		Running:     true,
		Scope:       scope,
		ApplyDNS:    doDNS,
		ApplyMirror: doMir,
		TotalCount:  len(ids),
		StartedAt:   time.Now().Unix(),
		Items:       items,
	}

	toolboxJobMu.Lock()
	if len(toolboxJobs) > 20 {
		for k, v := range toolboxJobs {
			if v.Done && time.Now().Unix()-v.StartedAt > 1800 {
				delete(toolboxJobs, k)
			}
		}
	}
	toolboxJobs[jid] = job
	toolboxLastID = jid
	snap := cloneToolboxJob(job)
	toolboxJobMu.Unlock()

	h.logAudit(r.Header.Get("X-MC-User"), r.Method, r.URL.Path, fmt.Sprintf("job=%s scope=%s dns=%v mirror=%v servers=%v", jid, scope, doDNS, doMir, ids))

	go func() {
		updItem := func(idx int, fn func(*toolboxAutoServerItem)) {
			toolboxJobMu.Lock()
			fn(&job.Items[idx])
			sumPct := 0
			doneCnt := 0
			for _, it := range job.Items {
				sumPct += it.Percent
				if it.State == "done" || it.State == "error" {
					doneCnt++
				}
			}
			job.DoneCount = doneCnt
			if len(job.Items) > 0 {
				job.Percent = sumPct / len(job.Items)
			}
			toolboxJobMu.Unlock()
		}

		sem := make(chan struct{}, 4)
		var wg sync.WaitGroup
		for i, sid := range ids {
			wg.Add(1)
			go func(idx int, serverID int64) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				var errs []string
				itemScope := job.Items[idx].Scope

				if doDNS {
					updItem(idx, func(it *toolboxAutoServerItem) {
						it.State = "running"
						it.Stage = "Benchmarking DNS resolvers..."
						it.Percent = 18
					})
					dnsList, _, err := h.runDNSBenchOnTarget(serverID, itemScope)
					if err != nil {
						errs = append(errs, "DNS bench: "+err.Error())
					} else if len(dnsList) > 0 && dnsList[0].OK {
						best := dnsList[0]
						updItem(idx, func(it *toolboxAutoServerItem) {
							it.Stage = fmt.Sprintf("Applying fastest DNS (%s · %.1fms)...", best.Name, best.AvgMs)
							it.Percent = 40
						})
						_, _, _, ares := h.toolboxExecTarget(serverID, buildApplyDNSScript(best.IP1, best.IP2), 20*time.Second)
						if ares.Err == nil && strings.Contains(ares.Output, "TB_DNS_APPLIED") {
							updItem(idx, func(it *toolboxAutoServerItem) {
								it.DNSName = best.Name
								it.DNS1 = best.IP1
								it.DNS2 = best.IP2
								it.DNSMs = best.AvgMs
								it.Percent = 50
							})
						} else {
							errs = append(errs, "DNS apply failed")
						}
					} else {
						errs = append(errs, "No DNS responded")
					}
				}

				if doMir {
					updItem(idx, func(it *toolboxAutoServerItem) {
						it.State = "running"
						it.Stage = "Benchmarking APT mirrors..."
						if it.Percent < 55 {
							it.Percent = 55
						}
					})
					mirList, _, _, err := h.runMirrorBenchOnTarget(serverID, itemScope)
					if err != nil {
						errs = append(errs, "Mirror bench: "+err.Error())
					} else if len(mirList) > 0 && mirList[0].OK {
						best := mirList[0]
						updItem(idx, func(it *toolboxAutoServerItem) {
							it.Stage = fmt.Sprintf("Applying %s (%s) & updating APT...", best.Name, best.SpeedDisplay)
							it.Percent = 82
						})
						_, _, _, ares := h.toolboxExecTarget(serverID, buildApplyMirrorScript(best.URL), 55*time.Second)
						if strings.Contains(ares.Output, "TB_MIRROR_APPLIED|") {
							updItem(idx, func(it *toolboxAutoServerItem) {
								it.MirrorName = best.Name
								it.MirrorURL = best.URL
								it.MirrorSpeed = best.SpeedDisplay
							})
						} else {
							mErr := "APT mirror apply failed"
							for _, ln := range strings.Split(ares.Output, "\n") {
								if strings.HasPrefix(strings.TrimSpace(ln), "TB_ERR|") {
									mErr = strings.TrimPrefix(strings.TrimSpace(ln), "TB_ERR|")
								}
							}
							errs = append(errs, mErr)
						}
					} else {
						errs = append(errs, "No responsive APT mirror")
					}
				}

				updItem(idx, func(it *toolboxAutoServerItem) {
					it.Percent = 100
					if len(errs) > 0 {
						it.Error = strings.Join(errs, " · ")
						if it.DNSName != "" || it.MirrorName != "" {
							it.State = "done"
							it.Stage = "Partial complete"
						} else {
							it.State = "error"
							it.Stage = "Failed"
						}
					} else {
						it.State = "done"
						it.Stage = "Optimized"
					}
				})
			}(i, sid)
		}
		wg.Wait()

		toolboxJobMu.Lock()
		job.Running = false
		job.Done = true
		job.Percent = 100
		toolboxJobMu.Unlock()
	}()

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": snap})
}

func (h *Handler) handleToolboxAutoPilotStatus(w http.ResponseWriter, r *http.Request) {
	jid := strings.TrimSpace(r.URL.Query().Get("job_id"))
	toolboxJobMu.Lock()
	if jid == "" {
		jid = toolboxLastID
	}
	j := toolboxJobs[jid]
	var snap *toolboxAutoJob
	if j != nil {
		cp := cloneToolboxJob(j)
		snap = &cp
	}
	toolboxJobMu.Unlock()
	if snap == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": nil})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": snap})
}

func dedupInt64(in []int64) []int64 {
	seen := map[int64]bool{}
	var out []int64
	for _, v := range in {
		if v < 0 || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}
