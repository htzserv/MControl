package api

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"math"
	"math/big"
	"net"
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

func normalizeWattunTransport(raw string) (carrier string, reverse bool, udpDNS bool, udpHop int) {
	base, _ := splitTransportIPMode(raw)
	tr := strings.ToLower(strings.TrimSpace(base))
	if tr == "" || tr == "raw" {
		tr = "tcp"
	}
	if strings.HasSuffix(tr, "-rev") && !strings.Contains(tr, "+") {
		reverse = true
		tr = strings.TrimSuffix(tr, "-rev")
	}
	switch tr {
	case "udp-dns":
		return "udp", reverse, true, 0
	case "udp-hop":
		return "udp", reverse, false, 16
	}
	return tr, reverse, false, 0
}

func wattunIsBareIPCarrier(carrier string) bool {
	switch strings.ToLower(strings.TrimSpace(carrier)) {
	case "icmp", "gre", "ipip", "sit", "6to4", "xfrm-ipsec", "etherip", "l2tpv3":
		return true
	}
	return false
}

func wattunIsUDPBased(carrier string) bool {
	c := strings.ToLower(strings.TrimSpace(carrier))
	switch c {
	case "udp", "udp-dns", "udp-hop", "spray", "fou-gre", "gue-ipip", "vxlan", "geneve", "dnscrypt-udp", "ntp-direct", "openvpn-dco", "srtp-direct":
		return true
	}
	return false
}

func wattunIsReverse(t *db.Tunnel) bool {
	if t == nil {
		return false
	}
	_, rev, _, _ := normalizeWattunTransport(t.Transport)
	if rev {
		return true
	}
	if strings.TrimSpace(t.ExtraJSON) != "" {
		var ex backhaulExtraOpts
		if json.Unmarshal([]byte(t.ExtraJSON), &ex) == nil && ex.WatReverse {
			return true
		}
	}
	return false
}

func wattunBaseNeedsForeignFirst(trans string) bool {
	_, rev, _, _ := normalizeWattunTransport(trans)
	return !rev
}

func tunnelNeedsForeignFirst(t *db.Tunnel) bool {
	if t == nil {
		return false
	}
	eng := strings.ToLower(strings.TrimSpace(t.Engine))
	return eng == "gost" || eng == "paqet" ||
		(eng == "mpulse" && mpulseIsDirect(t)) ||
		(eng == "wattun" && !wattunIsReverse(t)) ||
		(eng == "backpack" && backpackBaseNeedsForeignFirst(t.Transport)) ||
		(eng == "eztunnel" && eztunnelBaseNeedsForeignFirst(t.Transport))
}

func tunnelNeedsIranFirst(t *db.Tunnel) bool {
	if t == nil {
		return false
	}
	eng := strings.ToLower(strings.TrimSpace(t.Engine))
	return eng == "rathole" || eng == "backhaul" ||
		(eng == "mpulse" && !mpulseIsKernelTransport(t.Transport) && !mpulseIsDirect(t)) ||
		(eng == "wattun" && wattunIsReverse(t)) ||
		(eng == "backpack" && !backpackIsDirect(t)) ||
		(eng == "eztunnel" && !eztunnelIsDirect(t))
}

func tunnelBaseNeedsForeignFirst(eng, trans string) bool {
	e := strings.ToLower(strings.TrimSpace(eng))
	return e == "gost" ||
		(e == "mpulse" && mpulseBaseNeedsForeignFirst(trans)) ||
		(e == "wattun" && wattunBaseNeedsForeignFirst(trans)) ||
		(e == "backpack" && backpackBaseNeedsForeignFirst(trans)) ||
		(e == "eztunnel" && eztunnelBaseNeedsForeignFirst(trans))
}

func tunnelBaseNeedsIranFirst(eng, trans string) bool {
	e := strings.ToLower(strings.TrimSpace(eng))
	return (e == "mpulse" && !mpulseIsKernelTransport(trans) && !mpulseBaseNeedsForeignFirst(trans)) ||
		(e == "wattun" && !wattunBaseNeedsForeignFirst(trans)) ||
		(e == "backpack" && !normalizeBackPackTransport(trans).Direct) ||
		(e == "eztunnel" && !normalizeEZTunnelTransport(trans).Direct)
}

func tunnelHasIranControlPort(eng, trans string) bool {
	switch strings.ToLower(strings.TrimSpace(eng)) {
	case "backhaul", "rathole", "paqet", "gost", "vxlan":
		return true
	case "mpulse":
		return strings.TrimSpace(trans) == "" || mpulseHasIranControlPort(trans)
	case "wattun":
		if strings.TrimSpace(trans) == "" {
			return true
		}
		c, _, _, _ := normalizeWattunTransport(trans)
		return !wattunIsBareIPCarrier(c)
	case "backpack":
		return strings.TrimSpace(trans) == "" || backpackHasIranControlPort(trans)
	case "eztunnel":
		return strings.TrimSpace(trans) == "" || eztunnelHasIranControlPort(trans)
	default:
		return false
	}
}

func randTunnelToken() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ratholeNoiseKeypair derives a deterministic RFC 7748 X25519 keypair from the tunnel token
// encoded in standard Base64 (matching `rathole --genkey` / Noise_NK_25519_ChaChaPoly_BLAKE2s).
func ratholeNoiseKeypair(token string) (string, string) {
	seed := sha256.Sum256([]byte("mc-rathole-noise-v1:" + token))
	seed[0] &= 248
	seed[31] &= 127
	seed[31] |= 64
	priv, err := ecdh.X25519().NewPrivateKey(seed[:])
	if err != nil {
		return "", ""
	}
	return base64.StdEncoding.EncodeToString(priv.Bytes()), base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
}

var cleanAntiDPISNIPool = []string{
	"updates.cdn-apple.com",
	"cdn.jsdelivr.net",
	"www.microsoft.com",
	"dl.google.com",
	"www.samsung.com",
	"ajax.googleapis.com",
}

func pickCleanAntiDPISNI(seed string) string {
	sum := sha256.Sum256([]byte("mc-sni:" + seed))
	return cleanAntiDPISNIPool[int(sum[0])%len(cleanAntiDPISNIPool)]
}

// ratholeSelfSignedTLS generates a self-signed RSA-2048 CA/server certificate + key PEM pair
// for Rathole TLS / WSS transports (compatible with both native-tls/OpenSSL and rustls/p12).
func ratholeSelfSignedTLS(sni string) (certPEM, keyPEM string, err error) {
	sni = strings.TrimSpace(sni)
	if sni == "" {
		sni = pickCleanAntiDPISNI("rh-default")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		serial = big.NewInt(time.Now().UnixNano())
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: sni},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{sni},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	cPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return string(cPEM), string(kPEM), nil
}

type tunnelLivePing struct {
	PingMs        string  `json:"ping_ms"`
	ServiceActive bool    `json:"service_active"`
	Connected     bool    `json:"connected"`
	ConnState     string  `json:"conn_state"`
	ConnCount     int     `json:"conn_count"`
	ConnDetail    string  `json:"conn_detail"`
	RxRate        string  `json:"rx_rate"`
	TxRate        string  `json:"tx_rate"`
	RxBps         float64 `json:"rx_bps"`
	TxBps         float64 `json:"tx_bps"`
	RxTotal       string  `json:"rx_total"`
	TxTotal       string  `json:"tx_total"`
	TotalTraffic  string  `json:"total_traffic"`
	TrafficSource string  `json:"traffic_source,omitempty"`
	Uptime        string  `json:"uptime"`
	UptimeSec     int64   `json:"uptime_sec"`
}

func fmtTunUptime(sec int64) string {
	if sec < 0 {
		return "—"
	}
	if sec < 60 {
		return fmt.Sprintf("%ds", sec)
	}
	d := sec / 86400
	h := (sec % 86400) / 3600
	m := (sec % 3600) / 60
	if d > 0 {
		return fmt.Sprintf("%dd %02dh", d, h)
	}
	if h > 0 {
		return fmt.Sprintf("%dh %02dm", h, m)
	}
	return fmt.Sprintf("%dm", m)
}

func fmtTunBytes(b uint64) string {
	if b == 0 {
		return "0 B"
	}
	f := float64(b)
	if f < 1024 {
		return fmt.Sprintf("%d B", b)
	}
	if f < 1024*1024 {
		return fmt.Sprintf("%.1f KB", f/1024)
	}
	if f < 1024*1024*1024 {
		return fmt.Sprintf("%.2f MB", f/(1024*1024))
	}
	if f < 1024*1024*1024*1024 {
		return fmt.Sprintf("%.2f GB", f/(1024*1024*1024))
	}
	return fmt.Sprintf("%.2f TB", f/(1024*1024*1024*1024))
}

type tunTrafficSample struct {
	rx       uint64
	tx       uint64
	at       time.Time
	remoteMs int64
	source   string
}



func fmtTunRate(bps float64) string {
	if bps <= 0 {
		return "0 B/s"
	}
	if bps < 1024 {
		return fmt.Sprintf("%.0f B/s", bps)
	}
	if bps < 1024*1024 {
		return fmt.Sprintf("%.1f KB/s", bps/1024)
	}
	if bps < 1024*1024*1024 {
		return fmt.Sprintf("%.2f MB/s", bps/(1024*1024))
	}
	return fmt.Sprintf("%.2f GB/s", bps/(1024*1024*1024))
}

// handleTunnelLivePings runs fast concurrent live RTT, service status & live RX/TX throughput checks
// for all tunnels (or ?id=<id>), grouped by entry (Iran) server so each node runs a single batch.
func (h *Handler) handleTunnelLivePings(w http.ResponseWriter, r *http.Request) {
	onlyID, _ := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("id")), 10, 64)
	onlyServerID, _ := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("server_id")), 10, 64)
	if r.URL.Query().Get("cached") == "1" {
		var allowedTids map[int64]bool
		if onlyServerID > 0 {
			allowedTids = map[int64]bool{}
			if allTuns, lerr := h.store.ListTunnels(); lerr == nil {
				for _, t := range allTuns {
					if t.IranServerID == onlyServerID {
						allowedTids[t.ID] = true
					}
				}
			}
		}
		cachedOut := map[string]tunnelLivePing{}
		nowC := time.Now()
		h.tunLiveCacheMu.RLock()
		for tid, val := range h.tunLiveCache {
			if onlyID > 0 && tid != onlyID {
				continue
			}
			if allowedTids != nil && !allowedTids[tid] {
				continue
			}
			if at, ok := h.tunLiveCacheAt[tid]; ok && nowC.Sub(at) < 120*time.Second {
				cachedOut[strconv.FormatInt(tid, 10)] = val
			}
		}
		h.tunLiveCacheMu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":     true,
			"cached": true,
			"pings":  cachedOut,
		})
		return
	}
	tuns, err := h.store.ListTunnels()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	srvs, _ := h.store.ListServers()
	srvHost := map[int64]db.Server{}
	for _, s := range srvs {
		srvHost[s.ID] = s
	}

	byIran := map[int64][]db.Tunnel{}
	baseRxMap := map[int64]uint64{}
	baseTxMap := map[int64]uint64{}
	var targetIDs []int64
	for _, t := range tuns {
		if onlyID > 0 && t.ID != onlyID {
			continue
		}
		if onlyID == 0 && (t.Status == "deleted" || t.Status == "stopped" || t.Status == "deploying" || h.isTunnelDeleting(t.ID)) {
			continue
		}
		if onlyServerID > 0 && t.IranServerID != onlyServerID {
			continue
		}
		if t.IranServerID <= 0 {
			continue
		}
		targetIDs = append(targetIDs, t.ID)
		if strings.TrimSpace(t.ExtraJSON) != "" {
			var ex backhaulExtraOpts
			if json.Unmarshal([]byte(t.ExtraJSON), &ex) == nil {
				baseRxMap[t.ID] = ex.TrafficRxBase
				baseTxMap[t.ID] = ex.TrafficTxBase
			}
		}
		byIran[t.IranServerID] = append(byIran[t.IranServerID], t)
	}
	// Short freshness dedupe (< 6s) when not explicitly forced so multi-tab UI polling never floods Iran servers
	if onlyID == 0 && r.URL.Query().Get("force") != "1" && len(targetIDs) > 0 {
		nowFresh := time.Now()
		allFresh := true
		freshOut := make(map[string]tunnelLivePing, len(targetIDs))
		h.tunLiveCacheMu.RLock()
		for _, tid := range targetIDs {
			val, okV := h.tunLiveCache[tid]
			at, okA := h.tunLiveCacheAt[tid]
			if !okV || !okA || nowFresh.Sub(at) >= 6*time.Second {
				allFresh = false
				break
			}
			freshOut[strconv.FormatInt(tid, 10)] = val
		}
		h.tunLiveCacheMu.RUnlock()
		if allFresh {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":     true,
				"cached": true,
				"pings":  freshOut,
			})
			return
		}
	}

	if onlyID == 0 && onlyServerID == 0 && r.URL.Query().Get("force") != "1" {
		h.tunLiveRunMu.Lock()
		if h.tunLiveRunning {
			h.tunLiveRunMu.Unlock()
			cachedOut := map[string]tunnelLivePing{}
			h.tunLiveCacheMu.RLock()
			for _, tid := range targetIDs {
				if val, ok := h.tunLiveCache[tid]; ok {
					cachedOut[strconv.FormatInt(tid, 10)] = val
				}
			}
			h.tunLiveCacheMu.RUnlock()
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cached": true, "pings": cachedOut})
			return
		}
		h.tunLiveRunning = true
		h.tunLiveRunMu.Unlock()
		defer func() {
			h.tunLiveRunMu.Lock()
			h.tunLiveRunning = false
			h.tunLiveRunMu.Unlock()
		}()
	}

	now := time.Now()
	hasBaseline := map[int64]bool{}
	h.tunTrafficMu.Lock()
	for id, smp := range h.tunTrafficCache {
		if now.Sub(smp.at) < 45*time.Second {
			hasBaseline[id] = true
		}
	}
	h.tunTrafficMu.Unlock()
	savedTraffic := h.store.ListTunnelTraffic()

	var mu sync.Mutex
	results := map[string]tunnelLivePing{}
	var wg sync.WaitGroup

	// Reads NIC-level cumulative RX/TX bytes (virtual kernel NICs + physical NIC tc clsact driver counters + fallbacks),
	// live real tunnel RTT, uptime, and strict connection state.
	const readBytesFn = `_MC_IPT_IN=""; _MC_IPT_OUT=""; _MC_IP6_IN=""; _MC_IP6_OUT=""
if command -v iptables >/dev/null 2>&1; then
  _MC_IPT_IN=$(iptables -w 2 -t mangle -L INPUT -vnx 2>/dev/null || true)
  _MC_IPT_OUT=$(iptables -w 2 -t mangle -L OUTPUT -vnx 2>/dev/null || true)
fi
if command -v ip6tables >/dev/null 2>&1; then
  _MC_IP6_IN=$(ip6tables -w 2 -t mangle -L INPUT -vnx 2>/dev/null || true)
  _MC_IP6_OUT=$(ip6tables -w 2 -t mangle -L OUTPUT -vnx 2>/dev/null || true)
fi
_MC_SS_LISTEN=$(ss -H -tuln 2>/dev/null || true)
_MC_SS_CW=$(ss -Htp state close-wait 2>/dev/null || true)
_MC_HAS_TC=0
if command -v tc >/dev/null 2>&1; then _MC_HAS_TC=1; fi
mc_find_phys_nic() {
  local rhost="$1" dev=""
  if [ -n "$rhost" ]; then
    case "$rhost" in
      *:*) dev=$(ip -6 route get "$rhost" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}') ;;
      *)   dev=$(ip -4 route get "$rhost" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}') ;;
    esac
  fi
  if [ -z "$dev" ] || [[ "$dev" =~ ^(lo|mctun|mpl3_|mpmsh_|mps6_|mcvip|sit|gre|ip6gre|ip6tnl|ipip|tunl|vxlan|wg|tun|tap|docker|veth|br-|virbr) ]]; then
    dev=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
  fi
  if [ -z "$dev" ]; then
    dev=$(ip -6 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
  fi
  echo "$dev"
}
mc_resolve_ip() {
  local h="$1"
  [ -z "$h" ] && return 0
  if printf '%s' "$h" | grep -qE '^([0-9]{1,3}\.){3}[0-9]{1,3}$|^[0-9a-fA-F:]+$'; then
    echo "$h"
    return 0
  fi
  getent ahosts "$h" 2>/dev/null | awk '{print $1; exit}'
}
mc_tc_sum_pref() {
  local raw="$1" pref="$2"
  [ -z "$raw" ] && { echo "-1"; return 0; }
  printf '%s\n' "$raw" | awk -v p="$pref" '
    /^filter / { cur = (index($0, " pref " p " ") > 0) ? 1 : 0 }
    cur && /Sent [0-9]+ bytes/ {
      for (i=1; i<=NF; i++) if ($i == "Sent" && (i+1) <= NF) { s += $(i+1) + 0; found=1; break }
    }
    END { if (found) printf "%.0f\n", s+0; else print "-1" }
  '
}
mc_tc_ensure() {
  local dev="$1" pref="$2" rip="$3" scope="$4" proto="$5" port="$6" is_srv="$7" hop_range="$8"
  [ "$_MC_HAS_TC" != "1" ] || [ -z "$dev" ] || [ -z "$rip" ] || [ -z "$pref" ] && return 0
  [ ! -d "/sys/class/net/$dev" ] && return 0
  rip=$(mc_resolve_ip "$rip")
  [ -z "$rip" ] && return 0
  local has_in has_out
  has_in=$(tc filter show dev "$dev" ingress pref "$pref" 2>/dev/null || true)
  has_out=$(tc filter show dev "$dev" egress pref "$pref" 2>/dev/null || true)
  if [ -n "$has_in" ] && [ -n "$has_out" ] && printf '%s' "$has_in" | grep -qF "$rip"; then
    if [ "$scope" = "ip" ] || [ -z "$port" ] || [ "$port" -le 0 ] 2>/dev/null; then
      if ! printf '%s' "$has_in" | grep -qE 'dst_port|src_port'; then
        return 0
      fi
    else
      if printf '%s' "$has_in" | grep -qE "(dst_port|src_port) ${port}([^0-9]|$)"; then
        return 0
      fi
    fi
  fi
  modprobe cls_flower act_gact 2>/dev/null || true
  tc qdisc replace dev "$dev" clsact 2>/dev/null || true
  tc filter del dev "$dev" ingress pref "$pref" 2>/dev/null || true
  tc filter del dev "$dev" egress pref "$pref" 2>/dev/null || true
  local l3="ip" cidr="${rip}/32"
  case "$rip" in *:*) l3="ipv6"; cidr="${rip}/128" ;; esac
  if [ "$scope" = "ip" ] || [ -z "$port" ] || [ "$port" -le 0 ] 2>/dev/null; then
    tc filter add dev "$dev" ingress protocol "$l3" pref "$pref" flower src_ip "$cidr" action pass 2>/dev/null || true
    tc filter add dev "$dev" egress protocol "$l3" pref "$pref" flower dst_ip "$cidr" action pass 2>/dev/null || true
    return 0
  fi
  local in_p="dst_port" out_p="src_port"
  if [ "$is_srv" = "0" ]; then in_p="src_port"; out_p="dst_port"; fi
  local protos="$proto"
  [ "$proto" = "both" ] && protos="tcp udp"
  local pr
  for pr in $protos; do
    tc filter add dev "$dev" ingress protocol "$l3" pref "$pref" flower src_ip "$cidr" ip_proto "$pr" "$in_p" "$port" action pass 2>/dev/null || true
    tc filter add dev "$dev" egress protocol "$l3" pref "$pref" flower dst_ip "$cidr" ip_proto "$pr" "$out_p" "$port" action pass 2>/dev/null || true
    if [ -n "$hop_range" ] && [ "$pr" = "udp" ]; then
      tc filter add dev "$dev" ingress protocol "$l3" pref "$pref" flower src_ip "$cidr" ip_proto udp "$in_p" "$hop_range" action pass 2>/dev/null || true
      tc filter add dev "$dev" egress protocol "$l3" pref "$pref" flower dst_ip "$cidr" ip_proto udp "$out_p" "$hop_range" action pass 2>/dev/null || true
    fi
  done
}
mc_port_listening() {
  local p="$1"
  [ -z "$p" ] && return 1
  printf '%s\n' "$_MC_SS_LISTEN" | awk -v p="$p" '{n=split($5,a,":"); if(a[n]==p){found=1; exit}} END{exit !found}'
}
mc_find_kern_iface() {
  local want="$1" rhost="$2" found=""
  if [ -n "$want" ] && [ -d "/sys/class/net/$want" ]; then
    echo "$want"
    return
  fi
  if [ -n "$rhost" ]; then
    found=$(ip -o tunnel show 2>/dev/null | awk -v r="$rhost" '$1 !~ /^sit_/ && ($0 ~ ("remote " r "([^0-9a-fA-F:]|$)")) {sub(/:$/,"",$1); print $1; exit}')
    [ -z "$found" ] && found=$(ip -o -d link show 2>/dev/null | awk -v r="$rhost" '$2 !~ /^sit_/ && ($0 ~ /gre|ipip|vxlan/) && ($0 ~ ("remote " r "([^0-9a-fA-F:]|$)")) {sub(/:$/,"",$2); sub(/@.*/,"",$2); print $2; exit}')
  fi
  echo "${found:-$want}"
}
mc_ping_avg() {
  local flag="$1" dev="$2" tgt="$3" wsec="${4:-1}" out="" ms=""
  [ -z "$tgt" ] && return 0
  if [ -n "$dev" ] && [ -d "/sys/class/net/$dev" ]; then
    out=$(ping $flag -I "$dev" -c 2 -i 0.15 -W "$wsec" "$tgt" 2>/dev/null || true)
  else
    out=$(ping $flag -c 2 -i 0.15 -W "$wsec" "$tgt" 2>/dev/null || true)
  fi
  ms=$(printf '%s\n' "$out" | awk -F'/' '/^(rtt|round-trip)/ {print $5; exit}')
  if [ -z "$ms" ]; then
    ms=$(printf '%s\n' "$out" | sed -n 's/.*time=\([0-9.]*\).*/\1/p' | awk '{s+=$1; n++} END{if(n>0) printf "%.1f", s/n}')
  fi
  echo "$ms"
}
mc_tcp_health() {
  local port="$1" max_idle="${2:-35000}"
  [ -z "$port" ] || [ "$port" -le 0 ] 2>/dev/null && { echo "0||0"; return 0; }
  ss -Htin state established "( sport = :$port or dport = :$port )" 2>/dev/null | awk -v max_idle="$max_idle" '
    BEGIN { healthy=0; alive=0; n=0; in_rec=0; rem=""; rtt=0; dead=0; stale=0 }
    function flush() {
      if (!in_rec) return
      if (!dead) {
        alive++
        if (rtt > 0.05 && rtt < 5000) vals[++n] = rtt
        if (!stale) {
          healthy++
        }
      }
    }
    /^[^ \t]/ {
      flush()
      in_rec = 1; rtt = 0; dead = 0; stale = 0
      rem = $4
      if (rem ~ /^(127\.|\[::1\]|::1:)/) dead = 1
      next
    }
    {
      for (i=1; i<=NF; i++) {
        if ($i ~ /^rtt:/) {
          t = $i; sub(/^rtt:/, "", t); split(t, a, "/"); rtt = a[1] + 0
        } else if ($i ~ /^lastrcv:/) {
          t = $i; sub(/^lastrcv:/, "", t)
          if ((t + 0) > (max_idle + 0)) stale = 1
        } else if ($i ~ /^retrans:/) {
          t = $i; sub(/^retrans:/, "", t); split(t, a, "/")
          if ((a[1] + 0) >= 24) dead = 1
        } else if ($i ~ /^rto:/) {
          t = $i; sub(/^rto:/, "", t)
          if ((t + 0) >= 30000) dead = 1
        }
      }
    }
    END {
      flush()
      med = ""
      if (n > 0) {
        for (i=1; i<=n; i++) {
          for (j=i+1; j<=n; j++) {
            if (vals[i] > vals[j]) { tmp=vals[i]; vals[i]=vals[j]; vals[j]=tmp }
          }
        }
        med = sprintf("%.1f", vals[int((n + 1) / 2)])
      }
      printf "%d|%s|%d\n", healthy, med, alive
    }'
}
mc_kern_peer_ip() {
  local dev="$1"
  [ -z "$dev" ] || [ ! -d "/sys/class/net/$dev" ] && return 0
  local peer=""
  peer=$(ip -4 -o addr show dev "$dev" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="peer"){split($(i+1),a,"/"); print a[1]; exit}}')
  if [ -n "$peer" ]; then
    echo "$peer"
    return
  fi
  ip -4 -o addr show dev "$dev" 2>/dev/null | awk '
    {
      split($4, a, "/")
      n = split(a[1], o, ".")
      if (n == 4) {
        last = o[4] + 0
        if (last % 2 == 1) printf "%s.%s.%s.%d", o[1], o[2], o[3], last + 1
        else if (last > 1) printf "%s.%s.%s.%d", o[1], o[2], o[3], last - 1
        exit
      }
    }'
}
mc_read_bytes() {
  local mode="$1" key="$2" arg3="$3" arg4="$4" live="${5:-0}" tc_pref="${6:-0}" nic_dev="${7:-}" single_srv="${8:-0}" rx=0 tx=0 src="none"
  [ -z "$nic_dev" ] && nic_dev="$_MC_DEF_NIC"
  if [ "$mode" = "iface" ]; then
    local dev="$key"
    if [ ! -d "/sys/class/net/$dev" ]; then
      dev=$(mc_find_kern_iface "$key" "$arg4")
    fi
    if [ -n "$dev" ] && [ -r "/sys/class/net/$dev/statistics/rx_bytes" ]; then
      rx=$(cat "/sys/class/net/$dev/statistics/rx_bytes" 2>/dev/null || echo 0)
      tx=$(cat "/sys/class/net/$dev/statistics/tx_bytes" 2>/dev/null || echo 0)
      src="nic:${dev}"
    elif [ -n "$dev" ] && [ -r /proc/net/dev ]; then
      read -r rx tx < <(awk -v d="${dev}:" '$1==d {printf "%.0f %.0f\n", $2+0, $10+0; found=1; exit} END{if(!found) print "0 0"}' /proc/net/dev 2>/dev/null)
      src="nic:${dev}"
    fi
    if [ "${rx:-0}" -eq 0 ] 2>/dev/null && [ "${tx:-0}" -eq 0 ] 2>/dev/null && [ -n "$arg3" ]; then
      local frx=0 ftx=0
      read -r frx ftx < <(iptables -w 2 -L FORWARD -vnx 2>/dev/null | awk -v tag="$arg3" -v d="$dev" '
        index($0, tag) {
          if ($6 == d) r += $2+0
          else if ($7 == d) t += $2+0
        }
        END { printf "%.0f %.0f\n", r+0, t+0 }')
      if [ "${frx:-0}" -gt 0 ] 2>/dev/null || [ "${ftx:-0}" -gt 0 ] 2>/dev/null; then
        rx="$frx"; tx="$ftx"; src="fwd:${dev}"
      fi
    fi
    printf '%s %s %s\n' "${rx:-0}" "${tx:-0}" "$src"
    return 0
  fi

  # Priority 1: Server Physical NIC driver-level accounting via tc clsact (100% accurate for Paqet, Backhaul hop/game, WatTunnel bare-IP, Rathole UDP, MPulse, GOST!)
  if [ "$_MC_HAS_TC" = "1" ] && [ -n "$nic_dev" ] && [ "${tc_pref:-0}" -gt 0 ] 2>/dev/null; then
    local _tin="" _tout="" _trx="-1" _ttx="-1"
    if [ "$live" = "1" ] || [ "$nic_dev" != "$_MC_DEF_NIC" ]; then
      _tin=$(tc -s filter show dev "$nic_dev" ingress pref "$tc_pref" 2>/dev/null || true)
      _tout=$(tc -s filter show dev "$nic_dev" egress pref "$tc_pref" 2>/dev/null || true)
    else
      _tin="$_MC_TC_IN"
      _tout="$_MC_TC_OUT"
    fi
    _trx=$(mc_tc_sum_pref "$_tin" "$tc_pref")
    _ttx=$(mc_tc_sum_pref "$_tout" "$tc_pref")
    if [ "$_trx" != "-1" ] && [ "$_ttx" != "-1" ]; then
      printf '%s %s nic:%s\n' "${_trx:-0}" "${_ttx:-0}" "$nic_dev"
      return 0
    fi
  fi

  # Priority 2: Direct Physical NIC stats when tc/cls_flower is unavailable on a single-tunnel server
  if [ "$single_srv" = "1" ] && [ -n "$nic_dev" ] && [ -r "/sys/class/net/$nic_dev/statistics/rx_bytes" ]; then
    rx=$(cat "/sys/class/net/$nic_dev/statistics/rx_bytes" 2>/dev/null || echo 0)
    tx=$(cat "/sys/class/net/$nic_dev/statistics/tx_bytes" 2>/dev/null || echo 0)
    printf '%s %s nic-raw:%s\n' "${rx:-0}" "${tx:-0}" "$nic_dev"
    return 0
  fi

  local tid_num="${key#mcontrol-tun-}"
  tid_num="${tid_num%.service}"

  # Priority 3: iptables/ip6tables mangle counters (now preserved with -c across all restores)
  local mrx=0 mtx=0
  if [[ "$tid_num" =~ ^[0-9]+$ ]]; then
    if [ "$live" = "1" ]; then
      for _ipt in iptables ip6tables; do
        command -v "$_ipt" >/dev/null 2>&1 || continue
        local _r _t
        _r=$("$_ipt" -w 2 -t mangle -L INPUT -vnx 2>/dev/null | awk -v tg="mc_tun_${tid_num}_rx" 'index($0,tg){s+=$2+0} END{printf "%.0f\n", s+0}')
        _t=$("$_ipt" -w 2 -t mangle -L OUTPUT -vnx 2>/dev/null | awk -v tg="mc_tun_${tid_num}_tx" 'index($0,tg){s+=$2+0} END{printf "%.0f\n", s+0}')
        mrx=$(awk -v a="$mrx" -v b="${_r:-0}" 'BEGIN{printf "%.0f", a+b}')
        mtx=$(awk -v a="$mtx" -v b="${_t:-0}" 'BEGIN{printf "%.0f", a+b}')
      done
    else
      local _r4=0 _t4=0 _r6=0 _t6=0
      [ -n "$_MC_IPT_IN" ] && _r4=$(printf '%s\n' "$_MC_IPT_IN" | awk -v tg="mc_tun_${tid_num}_rx" 'index($0,tg){s+=$2+0} END{printf "%.0f\n", s+0}')
      [ -n "$_MC_IPT_OUT" ] && _t4=$(printf '%s\n' "$_MC_IPT_OUT" | awk -v tg="mc_tun_${tid_num}_tx" 'index($0,tg){s+=$2+0} END{printf "%.0f\n", s+0}')
      [ -n "$_MC_IP6_IN" ] && _r6=$(printf '%s\n' "$_MC_IP6_IN" | awk -v tg="mc_tun_${tid_num}_rx" 'index($0,tg){s+=$2+0} END{printf "%.0f\n", s+0}')
      [ -n "$_MC_IP6_OUT" ] && _t6=$(printf '%s\n' "$_MC_IP6_OUT" | awk -v tg="mc_tun_${tid_num}_tx" 'index($0,tg){s+=$2+0} END{printf "%.0f\n", s+0}')
      mrx=$(awk -v a="${_r4:-0}" -v b="${_r6:-0}" 'BEGIN{printf "%.0f", a+b}')
      mtx=$(awk -v a="${_t4:-0}" -v b="${_t6:-0}" 'BEGIN{printf "%.0f", a+b}')
    fi
  fi
  if [ "$mrx" != "0" ] || [ "$mtx" != "0" ]; then
    printf '%s %s mangle\n' "$mrx" "$mtx"
    return 0
  fi

  # Priority 4: systemd cgroup IPAccounting (now enabled on all tunnel services)
  local v1 v2
  v1=$(systemctl show "$key" -p IPIngressBytes --value 2>/dev/null || true)
  v2=$(systemctl show "$key" -p IPEgressBytes --value 2>/dev/null || true)
  if [[ "$v1" =~ ^[0-9]+$ ]] && [[ "$v2" =~ ^[0-9]+$ ]] && [ "${#v1}" -lt 19 ] && [ "${#v2}" -lt 19 ] && ( [ "$v1" != "0" ] || [ "$v2" != "0" ] ); then
    printf '%s %s cgroup\n' "$v1" "$v2"
    return 0
  fi

  # Priority 5: MPulse / WatTunnel / BackPack / EZTunnel native telemetry (only if non-zero)
  if [[ "$tid_num" =~ ^[0-9]+$ ]]; then
    if [ -f "/etc/mcontrol/tunnels/mcontrol-tun-${tid_num}.bp.toml" ]; then
      local _bpraw="" _brx="" _btx=""
      if [ -S "/run/backpack/mcontrol-tun-${tid_num}.bp.sock" ] && command -v python3 >/dev/null 2>&1; then
        _bpraw=$(python3 -c 'import socket,json,sys
try:
  s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.settimeout(1.2)
  s.connect(sys.argv[1]); s.sendall(b"{\"op\":\"status\"}\n")
  d=b""
  while not d.endswith(b"\n"):
    c=s.recv(4096)
    if not c: break
    d+=c
  s.close()
  j=json.loads(d.decode("utf-8","ignore"))
  b=j.get("body") or {}
  print(int(b.get("bytesIn",0)), int(b.get("bytesOut",0)))
except Exception: pass' "/run/backpack/mcontrol-tun-${tid_num}.bp.sock" 2>/dev/null || true)
      fi
      if [ -n "$_bpraw" ]; then
        read -r _brx _btx <<< "$_bpraw"
      elif [ -r "/etc/mcontrol/tunnels/mcontrol-tun-${tid_num}.bp.metrics.json" ]; then
        local _mraw
        _mraw=$(cat "/etc/mcontrol/tunnels/mcontrol-tun-${tid_num}.bp.metrics.json" 2>/dev/null || true)
        _brx=$(printf '%s' "$_mraw" | sed -nE 's/.*"bytes_in"[[:space:]]*:[[:space:]]*([0-9]+).*/\1/p')
        _btx=$(printf '%s' "$_mraw" | sed -nE 's/.*"bytes_out"[[:space:]]*:[[:space:]]*([0-9]+).*/\1/p')
      fi
      if [[ "$_brx" =~ ^[0-9]+$ ]] && [[ "$_btx" =~ ^[0-9]+$ ]] && ( [ "$_brx" != "0" ] || [ "$_btx" != "0" ] ); then
        printf '%s %s stats\n' "$_brx" "$_btx"
        return 0
      fi
    elif [ -S "/run/mcontrol-ez-${tid_num}.sock" ] && command -v python3 >/dev/null 2>&1; then
      local _ezraw="" _erx="" _etx=""
      _ezraw=$(python3 -c 'import socket,json,sys
try:
  s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.settimeout(1.2)
  s.connect(sys.argv[1]); s.sendall(b"{\"cmd\":\"status\"}\n")
  d=b""
  while not d.endswith(b"\n"):
    c=s.recv(4096)
    if not c: break
    d+=c
  s.close()
  j=json.loads(d.decode("utf-8","ignore"))
  print(int(j.get("bytes_from_peer",0)), int(j.get("bytes_to_peer",0)))
except Exception: pass' "/run/mcontrol-ez-${tid_num}.sock" 2>/dev/null || true)
      if [ -n "$_ezraw" ]; then
        read -r _erx _etx <<< "$_ezraw"
        if [[ "$_erx" =~ ^[0-9]+$ ]] && [[ "$_etx" =~ ^[0-9]+$ ]] && ( [ "$_erx" != "0" ] || [ "$_etx" != "0" ] ); then
          printf '%s %s stats\n' "$_erx" "$_etx"
          return 0
        fi
      fi
    elif command -v curl >/dev/null 2>&1; then
      local _sp=0
      if [ -f "/etc/mcontrol/tunnels/mcontrol-tun-${tid_num}.mpulse.json" ]; then
        _sp=$((17000 + (tid_num % 1000)))
      elif [ -f "/etc/mcontrol/tunnels/mcontrol-tun-${tid_num}.yml" ]; then
        _sp=$((19000 + (tid_num % 1000)))
      fi
      if [ "$_sp" -gt 0 ] && mc_port_listening "$_sp"; then
        local _sraw _srx _stx
        _sraw=$(curl -fsS --max-time 1.5 "http://127.0.0.1:${_sp}/stats" 2>/dev/null || true)
        if [ -n "$_sraw" ]; then
          _srx=$(printf '%s' "$_sraw" | sed -nE 's/.*"bytes_in_total"[[:space:]]*:[[:space:]]*([0-9]+).*/\1/p')
          _stx=$(printf '%s' "$_sraw" | sed -nE 's/.*"bytes_out_total"[[:space:]]*:[[:space:]]*([0-9]+).*/\1/p')
          if [[ "$_srx" =~ ^[0-9]+$ ]] && [[ "$_stx" =~ ^[0-9]+$ ]] && ( [ "$_srx" != "0" ] || [ "$_stx" != "0" ] ); then
            printf '%s %s stats\n' "$_srx" "$_stx"
            return 0
          fi
        fi
      fi
    fi
  fi

  # Priority 6: ss socket fallback (supports both bytes_sent and bytes_acked on older kernels)
  if [ -n "$arg3" ] && [ "$arg3" -gt 0 ] 2>/dev/null; then
    read -r rx tx < <(ss -tiH "( sport = :$arg3 or dport = :$arg3 )" 2>/dev/null | awk '
      {
        bs=0; ba=0
        for(i=1;i<=NF;i++){
          if($i ~ /^bytes_received:/){ split($i,a,":"); r+=a[2]+0 }
          else if($i ~ /^bytes_sent:/){ split($i,a,":"); bs=a[2]+0 }
          else if($i ~ /^bytes_acked:/){ split($i,a,":"); ba=a[2]+0 }
        }
        t += (bs > 0 ? bs : ba)
      }
      END{ printf "%.0f %.0f\n", r+0, t+0 }')
    if [ "${rx:-0}" != "0" ] || [ "${tx:-0}" != "0" ]; then
      src="ss"
    fi
  fi
  printf '%s %s %s\n' "${rx:-0}" "${tx:-0}" "$src"
}
mc_read_uptime() {
  local unit="$1" mode="$2" dev="$3" rhost="$4" sec=-1
  local started now
  started=$(systemctl show "$unit" -p ActiveEnterTimestampMonotonic --value 2>/dev/null || true)
  if [[ "$started" =~ ^[0-9]+$ ]] && [ "$started" -gt 0 ]; then
    now=$(awk '{printf "%d", $1*1000000}' /proc/uptime 2>/dev/null || echo 0)
    if [[ "$now" =~ ^[0-9]+$ ]] && [ "$now" -ge "$started" ]; then
      sec=$(( (now - started) / 1000000 ))
    fi
  fi
  if [ "$sec" -lt 0 ] && [ "$mode" = "iface" ]; then
    [ ! -d "/sys/class/net/$dev" ] && dev=$(mc_find_kern_iface "$dev" "$rhost")
    if [ -n "$dev" ] && [ -d "/sys/class/net/$dev" ]; then
      local cr cur
      cr=$(stat -c %Y "/sys/class/net/$dev" 2>/dev/null || echo 0)
      cur=$(date +%s 2>/dev/null || echo 0)
      if [[ "$cr" =~ ^[0-9]+$ ]] && [ "$cr" -gt 0 ] && [ "$cur" -ge "$cr" ]; then
        sec=$(( cur - cr ))
      fi
    fi
  fi
  echo "$sec"
}
mc_wt_health() {
  local hp="$1" raw="" conn="" rtt=""
  [ -z "$hp" ] || [ "$hp" -le 0 ] 2>/dev/null && return 0
  command -v curl >/dev/null 2>&1 || return 0
  mc_port_listening "$hp" || return 0
  raw=$(curl -fsS --max-time 2.0 "http://127.0.0.1:${hp}/stats" 2>/dev/null || true)
  [ -z "$raw" ] && return 0
  if printf '%s' "$raw" | grep -q '"alive":true'; then conn=1
  elif printf '%s' "$raw" | grep -q '"alive":false'; then conn=0
  fi
  rtt=$(printf '%s' "$raw" | sed -nE 's/.*"srtt_ms":([0-9]+(\.[0-9]+)?).*/\1/p')
  if [ "$rtt" = "0" ] || [ "$rtt" = "0.0" ]; then rtt=""; fi
  printf '%s|%s\n' "$conn" "$rtt"
}
mc_bh_health() {
  local hp="$1" raw="" conn="" rtt=""
  [ -z "$hp" ] || [ "$hp" -le 0 ] 2>/dev/null && return 0
  command -v curl >/dev/null 2>&1 || return 0
  mc_port_listening "$hp" || return 0
  raw=$(curl -fsS --max-time 2.5 "http://127.0.0.1:${hp}/health" 2>/dev/null || true)
  [ -z "$raw" ] && return 0
  if printf '%s' "$raw" | grep -q '"connected":true'; then conn=1
  elif printf '%s' "$raw" | grep -q '"connected":false'; then conn=0
  fi
  rtt=$(printf '%s' "$raw" | sed -nE 's/.*"rtt_ms":([0-9]+(\.[0-9]+)?).*/\1/p')
  if [ "$rtt" = "0" ] || [ "$rtt" = "0.0" ]; then rtt=""; fi
  printf '%s|%s\n' "$conn" "$rtt"
}
mc_bp_health() {
  local tid="$1" sock="" mfile="" raw="" conn=""
  [ -z "$tid" ] && return 0
  sock="/run/backpack/mcontrol-tun-${tid}.bp.sock"
  mfile="/etc/mcontrol/tunnels/mcontrol-tun-${tid}.bp.metrics.json"
  if [ -S "$sock" ]; then
    if command -v python3 >/dev/null 2>&1; then
      conn=$(python3 -c 'import socket,json,sys
try:
  s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.settimeout(1.5)
  s.connect(sys.argv[1]); s.sendall(b"{\"op\":\"status\"}\n")
  d=b""
  while not d.endswith(b"\n"):
    c=s.recv(4096)
    if not c: break
    d+=c
  s.close()
  j=json.loads(d.decode("utf-8","ignore"))
  b=j.get("body") or {}
  if "connected" in b: print("1" if b["connected"] else "0")
except Exception: pass' "$sock" 2>/dev/null || true)
    elif command -v socat >/dev/null 2>&1; then
      raw=$(printf '{"op":"status"}\n' | timeout 1.5 socat - UNIX-CONNECT:"$sock" 2>/dev/null || true)
      if printf '%s' "$raw" | grep -q '"connected":true'; then conn=1
      elif printf '%s' "$raw" | grep -q '"connected":false'; then conn=0
      fi
    fi
  fi
  if [ -z "$conn" ] && [ -r "$mfile" ]; then
    raw=$(cat "$mfile" 2>/dev/null || true)
    if printf '%s' "$raw" | grep -q '"connected":[[:space:]]*true'; then conn=1
    elif printf '%s' "$raw" | grep -q '"connected":[[:space:]]*false'; then conn=0
    fi
  fi
  printf '%s|\n' "$conn"
}
mc_ez_health() {
  local tid="$1" sock="" raw=""
  [ -z "$tid" ] && return 0
  sock="/run/mcontrol-ez-${tid}.sock"
  [ ! -S "$sock" ] && return 0
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import socket,json,sys
try:
  s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.settimeout(1.5)
  s.connect(sys.argv[1]); s.sendall(b"{\"cmd\":\"status\"}\n")
  d=b""
  while not d.endswith(b"\n"):
    c=s.recv(4096)
    if not c: break
    d+=c
  s.close()
  j=json.loads(d.decode("utf-8","ignore"))
  if not j.get("ok"): sys.exit(0)
  sess=int(j.get("sessions",0))
  conn="1" if sess > 0 else "0"
  rtts=sorted([float(x) for x in (j.get("rtt_ms") or []) if isinstance(x,(int,float)) and 0.05 < x < 5000])
  rtt="{:.1f}".format(rtts[len(rtts)//2]) if rtts else ""
  print("{}|{}".format(conn, rtt))
except Exception: pass' "$sock" 2>/dev/null || true
  elif command -v socat >/dev/null 2>&1; then
    raw=$(printf '{"cmd":"status"}\n' | timeout 1.5 socat - UNIX-CONNECT:"$sock" 2>/dev/null || true)
    local sc=""
    sc=$(printf '%s' "$raw" | sed -nE 's/.*"sessions"[[:space:]]*:[[:space:]]*([0-9]+).*/\1/p')
    if [[ "$sc" =~ ^[0-9]+$ ]]; then
      if [ "$sc" -gt 0 ]; then printf '1|\n'; else printf '0|\n'; fi
    fi
  fi
}
mc_check_conn() {
  local st="$1" eng="$2" tr="$3" dev="$4" port="$5" tgt="$6" rhost="$7" ms="$8" drx="$9" dtx="${10}" est_in="${11:-0}" rh_alive="${12:-0}" exp_ports="${13:-0}" rh_miss="${14:-0}" rh_cw="${15:-0}" bh_conn="${16:-}"
  if [ "$st" != "active" ]; then
    if [ "$eng" = "gre" ] || [ "$eng" = "ip6gre" ] || [ "$eng" = "ipip" ] || [ "$eng" = "vxlan" ]; then
      [ ! -d "/sys/class/net/$dev" ] && dev=$(mc_find_kern_iface "$dev" "$rhost")
      if [ -n "$dev" ] && [ -d "/sys/class/net/$dev" ] && [ -n "$ms" ] && [ "$ms" != "N/A" ]; then
        echo "1|1|tunnel ping OK"
        return
      fi
    fi
    echo "0|0|service stopped"
    return
  fi
  if [ "$eng" = "gre" ] || [ "$eng" = "ip6gre" ] || [ "$eng" = "ipip" ] || [ "$eng" = "vxlan" ]; then
    if [ -n "$ms" ] && [ "$ms" != "N/A" ]; then
      echo "1|1|tunnel ping OK"
      return
    fi
    # Only actual INCOMING RX bytes from Foreign prove a kernel tunnel is alive (never TX-only blackhole!)
    if [ "${drx:-0}" -gt 0 ] 2>/dev/null; then
      echo "1|1|active rx traffic"
      return
    fi
    echo "0|0|tunnel unreachable"
    return
  fi
  local tr_low="${tr,,}"
  # MPulse: verify forwarded listeners (userspace) + native /stats alive/RTT (userspace & kernel modes with 8 auto vIPs)
  if [ "$eng" = "mpulse" ]; then
    if [ "${rh_miss:-0}" -gt 0 ] 2>/dev/null; then
      echo "0|${rh_alive:-0}|mpulse port missing (${rh_miss})"
      return
    fi
    if [ "$bh_conn" = "1" ]; then
      echo "1|1|mpulse live session"
      return
    fi
    if [ "$bh_conn" = "0" ]; then
      echo "0|0|mpulse unreachable"
      return
    fi
    if [ "${est_in:-0}" -gt 0 ] 2>/dev/null || [ "${rh_alive:-0}" -gt 0 ] 2>/dev/null || [ "${drx:-0}" -gt 0 ] 2>/dev/null; then
      echo "1|1|mpulse active"
      return
    fi
    if [ -n "$ms" ] && [ "$ms" != "N/A" ]; then
      echo "1|1|mpulse reachable"
      return
    fi
    echo "0|0|mpulse unreachable"
    return
  fi
  # WatTunnel v4.7+: verify forwarded listeners + native /stats alive/RTT or socket activity
  if [ "$eng" = "wattun" ]; then
    if [ "${rh_miss:-0}" -gt 0 ] 2>/dev/null; then
      echo "0|${rh_alive:-0}|wattun port missing (${rh_miss})"
      return
    fi
    if [ "$bh_conn" = "1" ]; then
      echo "1|1|wattun live session"
      return
    fi
    if [ "$bh_conn" = "0" ]; then
      echo "0|0|wattun session disconnected"
      return
    fi
    if [ "${est_in:-0}" -gt 0 ] 2>/dev/null || [ "${rh_alive:-0}" -gt 0 ] 2>/dev/null || [ "${drx:-0}" -gt 0 ] 2>/dev/null; then
      echo "1|1|wattun active"
      return
    fi
    if [ -n "$ms" ] && [ "$ms" != "N/A" ]; then
      echo "1|1|wattun reachable"
      return
    fi
    echo "0|0|wattun unreachable"
    return
  fi
  # BackPack v2.2+: verify forwarded listeners + live control socket / metrics snapshot or tunnel NIC ping
  if [ "$eng" = "backpack" ]; then
    if [ "${rh_miss:-0}" -gt 0 ] 2>/dev/null; then
      echo "0|${rh_alive:-0}|backpack port missing (${rh_miss})"
      return
    fi
    if [ "$bh_conn" = "1" ]; then
      echo "1|1|backpack live session"
      return
    fi
    if [ "$bh_conn" = "0" ]; then
      echo "0|0|backpack disconnected"
      return
    fi
    if [ "${est_in:-0}" -gt 0 ] 2>/dev/null || [ "${rh_alive:-0}" -gt 0 ] 2>/dev/null || [ "${drx:-0}" -gt 0 ] 2>/dev/null; then
      echo "1|1|backpack active"
      return
    fi
    if [ -n "$ms" ] && [ "$ms" != "N/A" ]; then
      echo "1|1|backpack reachable"
      return
    fi
    echo "0|0|backpack unreachable"
    return
  fi
  # EZTunnel v0.18+: verify forwarded listeners + live EZTunnel control socket sessions/RTT
  if [ "$eng" = "eztunnel" ]; then
    if [ "${rh_miss:-0}" -gt 0 ] 2>/dev/null; then
      echo "0|${rh_alive:-0}|eztunnel port missing (${rh_miss})"
      return
    fi
    if [ "$bh_conn" = "1" ]; then
      echo "1|1|eztunnel live session"
      return
    fi
    if [ "$bh_conn" = "0" ]; then
      echo "0|0|eztunnel disconnected"
      return
    fi
    if [ "${est_in:-0}" -gt 0 ] 2>/dev/null || [ "${rh_alive:-0}" -gt 0 ] 2>/dev/null || [ "${drx:-0}" -gt 0 ] 2>/dev/null; then
      echo "1|1|eztunnel active"
      return
    fi
    if [ -n "$ms" ] && [ "$ms" != "N/A" ]; then
      echo "1|1|eztunnel reachable"
      return
    fi
    echo "0|0|eztunnel unreachable"
    return
  fi
  # Direct encrypted tunnel (GOST v3 — Iran -> Foreign): verify listeners, CLOSE_WAIT leak count, active/idle sockets, traffic, or Foreign listener reachability
  if [ "$eng" = "gost" ]; then
    if [ "${rh_miss:-0}" -gt 0 ] 2>/dev/null; then
      echo "0|${rh_alive:-0}|gost port missing (${rh_miss})"
      return
    fi
    if [ "${rh_cw:-0}" -ge 8000 ] 2>/dev/null; then
      echo "0|${rh_alive:-0}|gost close_wait leak (${rh_cw})"
      return
    fi
    if [ "${est_in:-0}" -gt 0 ] 2>/dev/null; then
      echo "1|${est_in}|gost active"
      return
    fi
    if [ "${rh_alive:-0}" -gt 0 ] 2>/dev/null; then
      echo "1|${rh_alive}|gost established (idle)"
      return
    fi
    if [[ "$tr_low" == *"quic"* ]] && [ -n "$port" ] && [ "$port" -gt 0 ] 2>/dev/null; then
      local gucnt
      gucnt=$(ss -Hun "( sport = :$port or dport = :$port )" 2>/dev/null | awk '$5 !~ /^(\*|0\.0\.0\.0|\[::\]|::):/ {c++} END{print c+0}')
      if [[ "$gucnt" =~ ^[0-9]+$ ]] && [ "$gucnt" -gt 0 ]; then
        echo "1|${gucnt}|gost quic active"
        return
      fi
    fi
    if [ "${drx:-0}" -gt 0 ] 2>/dev/null; then
      echo "1|1|gost rx active"
      return
    fi
    if [ -n "$ms" ] && [ "$ms" != "N/A" ]; then
      echo "1|1|gost listener reachable"
      return
    fi
    echo "0|0|gost exit unreachable"
    return
  fi
  if [ "$eng" = "paqet" ] || [[ "$tr_low" == *"udp"* ]] || [[ "$tr_low" == *"quic"* ]] || [[ "$tr_low" == *"kcp"* ]]; then
    if [ "$eng" = "backhaul" ] && [ "$bh_conn" = "1" ]; then
      if [ "${rh_miss:-0}" -gt 0 ] 2>/dev/null; then
        echo "0|0|backhaul port missing (${rh_miss})"
        return
      fi
      echo "1|1|backhaul live health"
      return
    fi
    if [ "$eng" = "backhaul" ] && [ "$bh_conn" = "0" ]; then
      echo "0|0|backhaul disconnected"
      return
    fi
    local ucnt=0
    if [ -n "$port" ] && [ "$port" -gt 0 ] 2>/dev/null; then
      ucnt=$(ss -Hun "( sport = :$port or dport = :$port )" 2>/dev/null | awk '$5 !~ /^(\*|0\.0\.0\.0|\[::\]|::):/ {c++} END{print c+0}')
      [[ "$ucnt" =~ ^[0-9]+$ ]] || ucnt=0
    fi
    if [ "$ucnt" -gt 0 ]; then
      echo "1|${ucnt}|udp peer active"
      return
    fi
    if [ "${drx:-0}" -gt 0 ] 2>/dev/null; then
      echo "1|1|active udp traffic"
      return
    fi
    if [ -n "$ms" ] && [ "$ms" != "N/A" ] && [ "${rh_miss:-0}" -eq 0 ] 2>/dev/null; then
      echo "1|1|udp tunnel ready"
      return
    fi
    echo "0|0|no active udp peer"
    return
  fi
  if [ "$eng" = "rathole" ] && [[ "$tr_low" != *"udp"* ]]; then
    if [ "${rh_cw:-0}" -ge 8000 ] 2>/dev/null; then
      echo "0|${rh_alive:-0}|rathole close_wait leak (${rh_cw})"
      return
    fi
    if [ "${exp_ports:-0}" -gt 0 ] 2>/dev/null && [ "${rh_miss:-0}" -ge "${exp_ports:-0}" ] 2>/dev/null && [ "${est_in:-0}" -eq 0 ] 2>/dev/null && [ "${rh_alive:-0}" -eq 0 ] 2>/dev/null; then
      echo "0|0|rathole port missing (${rh_miss})"
      return
    fi
    if [ "${est_in:-0}" -gt 0 ] 2>/dev/null; then
      echo "1|${est_in}|healthy established"
      return
    fi
    if [ "${rh_alive:-0}" -gt 0 ] 2>/dev/null; then
      if [ "${exp_ports:-0}" -gt 0 ] 2>/dev/null && [ "${rh_alive:-0}" -lt "${exp_ports:-0}" ] 2>/dev/null; then
        echo "1|${rh_alive}|connected (${rh_alive}/${exp_ports} ports)"
      else
        echo "1|${rh_alive}|established (idle)"
      fi
      return
    fi
    if [ "${drx:-0}" -gt 0 ] 2>/dev/null; then
      echo "1|1|active rx traffic"
      return
    fi
    if [ "${rh_miss:-0}" -gt 0 ] 2>/dev/null; then
      echo "0|0|rathole port missing (${rh_miss})"
      return
    fi
    echo "0|0|no active peer"
    return
  fi
  # TCP userspace tunnels (Backhaul / others): verify forwarded ports, CLOSE_WAIT leak count, and healthy/idle control sockets!
  if [ "${rh_miss:-0}" -gt 0 ] 2>/dev/null; then
    echo "0|${rh_alive:-0}|backhaul port missing (${rh_miss})"
    return
  fi
  if [ "${rh_cw:-0}" -ge 8000 ] 2>/dev/null; then
    echo "0|${rh_alive:-0}|backhaul close_wait leak (${rh_cw})"
    return
  fi
  if [ "$eng" = "backhaul" ] && [ "$bh_conn" = "1" ]; then
    local bc="${est_in:-0}"
    [ "${bc:-0}" -le 0 ] 2>/dev/null && bc="${rh_alive:-1}"
    [ "${bc:-0}" -le 0 ] 2>/dev/null && bc=1
    echo "1|${bc}|backhaul live health"
    return
  fi
  if [ "$eng" = "backhaul" ] && [ "$bh_conn" = "0" ] && [ "${est_in:-0}" -eq 0 ] 2>/dev/null; then
    echo "0|0|backhaul disconnected"
    return
  fi
  if [ "${est_in:-0}" -gt 0 ] 2>/dev/null; then
    echo "1|${est_in}|healthy established"
    return
  fi
  if [ "${rh_alive:-0}" -gt 0 ] 2>/dev/null; then
    echo "1|${rh_alive}|established (idle)"
    return
  fi
  echo "0|0|no active peer"
}
`

	joinNormalizedPorts := func(raw string) (int, string) {
		_, pList, _ := normalizePorts(raw)
		pStrs := make([]string, 0, len(pList))
		for _, rp := range pList {
			pStrs = append(pStrs, strconv.Itoa(rp))
		}
		return len(pList), strings.Join(pStrs, " ")
	}
	mkTcpCtrlCheck := func(port int, portsCSV, unitName string) (int, string) {
		cnt, pCheck := joinNormalizedPorts(portsCSV)
		return cnt, fmt.Sprintf(`IFS='|' read -r EST_CNT MS RH_ALIVE < <(mc_tcp_health %d 90000)
  EST_CNT="${EST_CNT:-0}"; RH_ALIVE="${RH_ALIVE:-0}"; RH_MISS=0; RH_CW=0
  if [ "$ST" = "active" ]; then
    for _rp in %s; do
      mc_port_listening "$_rp" || RH_MISS=$((RH_MISS + 1))
    done
    _rpid=$(systemctl show %s -p MainPID --value 2>/dev/null || echo 0)
    if [[ "$_rpid" =~ ^[0-9]+$ ]] && [ "$_rpid" -gt 1 ]; then
      RH_CW=$(printf '%%s\n' "$_MC_SS_CW" | grep -c "pid=${_rpid}," || true)
      [[ "$RH_CW" =~ ^[0-9]+$ ]] || RH_CW=0
    fi
  fi`, port, pCheck, sshclient.ShQuote(unitName))
	}

	forceLive := r.URL.Query().Get("force") == "1"
	bypassBusy := forceLive || onlyID > 0
	for iranID, group := range byIran {
		// Per-Iran-server singleflight guard prevents UI ?server_id=X and background checker from colliding (<0.4s -> 0 B/s flicker)
		if !bypassBusy {
			h.tunLiveSrvMu.Lock()
			if h.tunLiveSrvBusy == nil {
				h.tunLiveSrvBusy = map[int64]bool{}
			}
			busy := h.tunLiveSrvBusy[iranID]
			if !busy {
				h.tunLiveSrvBusy[iranID] = true
			}
			h.tunLiveSrvMu.Unlock()
			if busy {
				h.tunLiveCacheMu.RLock()
				for _, t := range group {
					if val, ok := h.tunLiveCache[t.ID]; ok {
						mu.Lock()
						results[strconv.FormatInt(t.ID, 10)] = val
						mu.Unlock()
					}
				}
				h.tunLiveCacheMu.RUnlock()
				continue
			}
		}
		iranSrv, err := h.store.GetServerWithSecret(iranID)
		if err != nil || iranSrv == nil {
			if !bypassBusy {
				h.tunLiveSrvMu.Lock()
				delete(h.tunLiveSrvBusy, iranID)
				h.tunLiveSrvMu.Unlock()
			}
			continue
		}

		// Pre-resolve remote peer IPs across all tunnels on this Iran server so we know whether
		// each tunnel is the sole peer to that Foreign IP (enabling protocol/port-agnostic NIC accounting!)
		type tunPeerMeta struct {
			remoteV4       string
			remoteV6       string
			remotePub      string
			isKernel       bool
			isMPulseKernel bool
			isBPIface      bool
			isEZTun        bool
			baseTr         string
			ipMode         string
			tcPref         int
			tcScope        string
			tcProto        string
			tcIsSrv        string
			tcHopRange     string
		}
		peerCnt := map[string]int{}
		metas := make([]tunPeerMeta, len(group))
		for i, t := range group {
			baseTr, ipMode := splitTransportIPMode(t.Transport)
			forSrv := srvHost[t.ForeignServerID]
			remoteV4 := strings.TrimSpace(t.ForeignHost)
			remoteV6 := ""
			if forSrv.ID > 0 {
				if effV4 := effectiveServerIPv4(&forSrv); effV4 != "" {
					remoteV4 = effV4
				}
				if strings.Contains(forSrv.IPv6, ":") && forSrv.IPv6 != "N/A" {
					remoteV6 = strings.TrimSpace(forSrv.IPv6)
				}
			}
			remotePub := remoteV4
			if (ipMode == "v6" || ipMode == "6to6" || t.Engine == "ip6gre") && remoteV6 != "" {
				remotePub = remoteV6
			}
			isKernel := t.Engine == "gre" || t.Engine == "ip6gre" || t.Engine == "ipip" || t.Engine == "vxlan"
			isMPK := t.Engine == "mpulse" && normalizeMPulseTransport(baseTr).Kernel
			isBPIface := t.Engine == "backpack" && normalizeBackPackTransport(baseTr).HasIface
			isEZTun := t.Engine == "eztunnel" && normalizeEZTunnelTransport(baseTr).IsTun
			if !isKernel && !isMPK && !isBPIface && !isEZTun && remotePub != "" {
				peerCnt[strings.ToLower(remotePub)]++
			}
			var exOpts backhaulExtraOpts
			if strings.TrimSpace(t.ExtraJSON) != "" {
				_ = json.Unmarshal([]byte(t.ExtraJSON), &exOpts)
			}
			tcProto := "tcp"
			tcIsSrv := "1"
			tcHop := strings.TrimSpace(exOpts.PortHopRange)
			trLow := strings.ToLower(baseTr)
			switch strings.ToLower(t.Engine) {
			case "gost":
				tcIsSrv = "0"
				if trLow == "quic" {
					tcProto = "udp"
				}
			case "paqet":
				tcIsSrv = "0"
				tcProto = "tcp"
			case "mpulse":
				mpS := normalizeMPulseTransport(baseTr)
				if mpS.Direct {
					tcIsSrv = "0"
				}
				tcProto = "both"
			case "backpack":
				bpS := normalizeBackPackTransport(baseTr)
				if bpS.Direct {
					tcIsSrv = "0"
				}
				if bpS.UDPBased {
					tcProto = "udp"
				} else {
					tcProto = "both"
				}
			case "eztunnel":
				ezS := normalizeEZTunnelTransport(baseTr)
				if ezS.Direct && !ezS.Raw {
					tcIsSrv = "0"
				}
				if ezS.UDPBased || ezS.GameMode {
					tcProto = "both"
				}
			case "wattun":
				wtC, wtRev, _, _ := normalizeWattunTransport(baseTr)
				if exOpts.WatReverse {
					wtRev = true
				}
				if !wtRev {
					tcIsSrv = "0"
				}
				if strings.Contains(wtC, "+") {
					tcProto = "both"
				} else if wattunIsUDPBased(wtC) {
					tcProto = "udp"
				}
			case "rathole":
				tcProto = "both"
			default: // backhaul & others
				if trLow == "failover" || exOpts.GameMode {
					tcProto = "both"
				} else if trLow == "udp" || trLow == "kcp" || trLow == "kcpmux" || trLow == "quic" || trLow == "quicmux" {
					tcProto = "udp"
				}
			}
			metas[i] = tunPeerMeta{
				remoteV4: remoteV4, remoteV6: remoteV6, remotePub: remotePub,
				isKernel: isKernel, isMPulseKernel: isMPK, isBPIface: isBPIface, isEZTun: isEZTun, baseTr: baseTr, ipMode: ipMode,
				tcPref: 20000 + int(t.ID%40000), tcProto: tcProto, tcIsSrv: tcIsSrv, tcHopRange: tcHop,
			}
		}

		var sb strings.Builder
		sb.WriteString(readBytesFn)
		sb.WriteString("_MC_DEF_NIC=$(mc_find_phys_nic \"\")\n")
		// Ensure per-tunnel physical NIC tc filters serially BEFORE launching parallel subshells
		for i, t := range group {
			m := &metas[i]
			if m.isKernel || m.isMPulseKernel || m.isBPIface || m.isEZTun || m.remotePub == "" {
				continue
			}
			if peerCnt[strings.ToLower(m.remotePub)] <= 1 {
				m.tcScope = "ip"
			} else {
				m.tcScope = "port"
			}
			fmt.Fprintf(&sb, "_MC_NIC_%d=$(mc_find_phys_nic %s); mc_tc_ensure \"$_MC_NIC_%d\" %d %s %s %s %d %s %s\n",
				t.ID, sshclient.ShQuote(m.remotePub), t.ID, m.tcPref, sshclient.ShQuote(m.remotePub),
				sshclient.ShQuote(m.tcScope), sshclient.ShQuote(m.tcProto), t.TunnelPort,
				sshclient.ShQuote(m.tcIsSrv), sshclient.ShQuote(m.tcHopRange))
		}
		sb.WriteString("_MC_TC_IN=\"\"; _MC_TC_OUT=\"\"\nif [ \"$_MC_HAS_TC\" = \"1\" ] && [ -n \"$_MC_DEF_NIC\" ]; then\n  _MC_TC_IN=$(tc -s filter show dev \"$_MC_DEF_NIC\" ingress 2>/dev/null || true)\n  _MC_TC_OUT=$(tc -s filter show dev \"$_MC_DEF_NIC\" egress 2>/dev/null || true)\nfi\n")

		singleSrvFlag := "0"
		if len(group) == 1 {
			singleSrvFlag = "1"
		}

		for i, t := range group {
			m := metas[i]
			isKernel := m.isKernel
			isMPK := m.isMPulseKernel
			isBPIface := m.isBPIface
			isEZTun := m.isEZTun
			baseTr, ipMode := m.baseTr, m.ipMode
			remoteV4, remoteV6, remotePub := m.remoteV4, m.remoteV6, m.remotePub
			target := remotePub
			iface := ""
			v6Inner := ""
			if isKernel {
				iface = fmt.Sprintf("mctun%d", t.ID)
				sub := strings.TrimSpace(t.Subnet)
				if sub == "" {
					sub = fmt.Sprintf("10.10.%d", (t.ID%240)+10)
				}
				target = sub + ".2"
			} else if isMPK {
				iface = mpulseIfaceName(t.Token, t.ID, baseTr)
			} else if isBPIface {
				bpSpec := normalizeBackPackTransport(baseTr)
				iface = backpackIfaceName(t.ID, baseTr)
				_, target = backpackTunnelIPs(t.ID, bpSpec.Mode)
			} else if isEZTun {
				iface = eztunnelIfaceName(t.ID, baseTr)
				_, target = eztunnelTunIPs(t.ID)
			}
			if target == "" && remoteV4 == "" && remoteV6 == "" {
				continue
			}
			unit := fmt.Sprintf("mcontrol-tun-%d.service", t.ID)
			tag := fmt.Sprintf("mc_tun_%d", t.ID)
			bMode := "svc"
			bKey := unit
			bArg3 := strconv.Itoa(t.TunnelPort)
			bArg4 := remotePub
			tcPrefArg := m.tcPref
			if isKernel || isMPK || isBPIface || isEZTun {
				bMode = "iface"
				bKey = iface
				bArg3 = tag
				bArg4 = remotePub
				tcPrefArg = 0
			}
			needBurst := "0"
			if !hasBaseline[t.ID] {
				needBurst = "1"
			}

			trLow := strings.ToLower(baseTr)
			isUDPLike := t.Engine == "paqet" || strings.Contains(trLow, "udp") || strings.Contains(trLow, "quic") || strings.Contains(trLow, "kcp") ||
				(t.Engine == "mpulse" && normalizeMPulseTransport(baseTr).UDPBased) ||
				(t.Engine == "backpack" && backpackIsUDPBased(baseTr)) ||
				(t.Engine == "eztunnel" && eztunnelIsUDPBased(baseTr))
			fbFlag := "-4"
			fbTarget := remoteV4
			if (ipMode == "v6" || ipMode == "6to6") && remoteV6 != "" {
				fbFlag = "-6"
				fbTarget = remoteV6
			}

			var probeBlock string
			rhExpected := 0
			if isKernel {
				if t.Engine == "vxlan" {
					// VXLAN (L2 over UDP): allow 2s wait for cold ARP resolution, try both routed & -I $DEV,
					// and also try auto-detected peer IP so VXLAN ping always resolves reliably.
					probeBlock = fmt.Sprintf(`EST_CNT=0; MS=""
  DEV=$(mc_find_kern_iface %[1]s %[2]s)
  if [ -n "$DEV" ] && [ -d "/sys/class/net/$DEV" ]; then
    MS=$(mc_ping_avg -4 "" %[3]s 2)
    [ -z "$MS" ] && MS=$(mc_ping_avg -4 "$DEV" %[3]s 1)
    if [ -z "$MS" ]; then
      AP=$(mc_kern_peer_ip "$DEV")
      [ -n "$AP" ] && [ "$AP" != %[3]s ] && MS=$(mc_ping_avg -4 "" "$AP" 1)
    fi
  fi`, sshclient.ShQuote(iface), sshclient.ShQuote(remotePub), sshclient.ShQuote(target))
				} else {
					// GRE / IP6GRE / IPIP: fast single-shot inner ping (max ~1.15s if dead)
					probeBlock = fmt.Sprintf(`EST_CNT=0; MS=""
  DEV=$(mc_find_kern_iface %[1]s %[2]s)
  if [ -n "$DEV" ] && [ -d "/sys/class/net/$DEV" ]; then
    MS=$(mc_ping_avg -4 "$DEV" %[3]s 1)
    if [ -z "$MS" ]; then
      AP=$(mc_kern_peer_ip "$DEV")
      [ -n "$AP" ] && [ "$AP" != %[3]s ] && MS=$(mc_ping_avg -4 "$DEV" "$AP" 1)
    fi
    [ -z "$MS" ] && [ -n %[4]s ] && MS=$(mc_ping_avg -6 "$DEV" %[4]s 1)
  fi`, sshclient.ShQuote(iface), sshclient.ShQuote(remotePub), sshclient.ShQuote(target), sshclient.ShQuote(v6Inner))
				}
			} else if t.Engine == "mpulse" {
				mpSP := mpulseStatsPort(t.ID)
				mpSpec := normalizeMPulseTransport(baseTr)
				if mpSpec.Kernel {
					probeBlock = fmt.Sprintf(`EST_CNT=0; MS=""; RH_MISS=0
  if [ "$ST" = "active" ]; then
    IFS='|' read -r BH_CONN BH_RTT < <(mc_wt_health %d)
    [ -n "$BH_RTT" ] && MS="$BH_RTT"
  fi
  if [ "$ST" = "active" ] && [ -z "$MS" ] && [ -n %s ]; then
    MS=$(mc_ping_avg %s "" %s 1)
  fi`, mpSP, sshclient.ShQuote(fbTarget), fbFlag, sshclient.ShQuote(fbTarget))
				} else {
					_, pCheck := joinNormalizedPorts(t.Ports)
					probeBlock = fmt.Sprintf(`EST_CNT=0; MS=""; RH_MISS=0
  if [ "$ST" = "active" ]; then
    IFS='|' read -r BH_CONN BH_RTT < <(mc_wt_health %d)
    [ -n "$BH_RTT" ] && MS="$BH_RTT"
    for _rp in %s; do
      mc_port_listening "$_rp" || RH_MISS=$((RH_MISS + 1))
    done
  fi
  if [ "$ST" = "active" ] && [ -z "$MS" ] && [ -n %s ]; then
    MS=$(mc_ping_avg %s "" %s 1)
  fi`, mpSP, pCheck, sshclient.ShQuote(fbTarget), fbFlag, sshclient.ShQuote(fbTarget))
				}
			} else if t.Engine == "wattun" {
				wtMP := 19000 + int(t.ID%1000)
				_, pCheck := joinNormalizedPorts(t.Ports)
				probeBlock = fmt.Sprintf(`EST_CNT=0; MS=""; RH_MISS=0
  if [ "$ST" = "active" ]; then
    IFS='|' read -r BH_CONN BH_RTT < <(mc_wt_health %d)
    [ -n "$BH_RTT" ] && MS="$BH_RTT"
    for _rp in %s; do
      mc_port_listening "$_rp" || RH_MISS=$((RH_MISS + 1))
    done
  fi
  if [ "$ST" = "active" ] && [ -z "$MS" ] && [ -n %s ]; then
    MS=$(mc_ping_avg %s "" %s 1)
  fi`, wtMP, pCheck, sshclient.ShQuote(fbTarget), fbFlag, sshclient.ShQuote(fbTarget))
			} else if t.Engine == "backpack" {
				bpSpec := normalizeBackPackTransport(baseTr)
				if bpSpec.HasIface {
					probeBlock = fmt.Sprintf(`EST_CNT=0; MS=""; RH_MISS=0
  if [ "$ST" = "active" ]; then
    IFS='|' read -r BH_CONN BH_RTT < <(mc_bp_health %d)
    if [ -n %s ] && [ -d "/sys/class/net/%s" ]; then
      MS=$(mc_ping_avg -4 %s %s 1)
      [ -z "$MS" ] && MS=$(mc_ping_avg -4 "" %s 1)
    fi
    if [ -n "$MS" ] && [ "$BH_CONN" != "1" ]; then BH_CONN="1"; fi
    if [ -z "$MS" ] && [ "$BH_CONN" = "1" ] && [ -n %s ]; then
      MS=$(mc_ping_avg %s "" %s 1)
    fi
  fi`, t.ID, sshclient.ShQuote(iface), iface, sshclient.ShQuote(iface), sshclient.ShQuote(target), sshclient.ShQuote(target), sshclient.ShQuote(fbTarget), fbFlag, sshclient.ShQuote(fbTarget))
				} else {
					_, pCheck := joinNormalizedPorts(t.Ports)
					probeBlock = fmt.Sprintf(`EST_CNT=0; MS=""; RH_MISS=0
  if [ "$ST" = "active" ]; then
    IFS='|' read -r BH_CONN BH_RTT < <(mc_bp_health %d)
    for _rp in %s; do
      mc_port_listening "$_rp" || RH_MISS=$((RH_MISS + 1))
    done
    if [ "$BH_CONN" = "1" ] && [ -n %s ]; then
      MS=$(mc_ping_avg %s "" %s 1)
    elif [ -z "$BH_CONN" ] && [ -n %s ]; then
      MS=$(mc_ping_avg %s "" %s 1)
    fi
  fi`, t.ID, pCheck, sshclient.ShQuote(fbTarget), fbFlag, sshclient.ShQuote(fbTarget), sshclient.ShQuote(fbTarget), fbFlag, sshclient.ShQuote(fbTarget))
				}
			} else if t.Engine == "eztunnel" {
				ezSpec := normalizeEZTunnelTransport(baseTr)
				_, pCheck := joinNormalizedPorts(t.Ports)
				if ezSpec.IsTun {
					probeBlock = fmt.Sprintf(`EST_CNT=0; MS=""; RH_MISS=0
  if [ "$ST" = "active" ]; then
    IFS='|' read -r BH_CONN BH_RTT < <(mc_ez_health %d)
    [ -n "$BH_RTT" ] && MS="$BH_RTT"
    if [ -z "$MS" ] && [ -n %s ] && [ -d "/sys/class/net/%s" ]; then
      MS=$(mc_ping_avg -4 %s %s 1)
      [ -z "$MS" ] && MS=$(mc_ping_avg -4 "" %s 1)
    fi
    if [ -n "$MS" ] && [ "$BH_CONN" != "1" ]; then BH_CONN="1"; fi
  fi`, t.ID, sshclient.ShQuote(iface), iface, sshclient.ShQuote(iface), sshclient.ShQuote(target), sshclient.ShQuote(target))
				} else {
					probeBlock = fmt.Sprintf(`EST_CNT=0; MS=""; RH_MISS=0
  if [ "$ST" = "active" ]; then
    IFS='|' read -r BH_CONN BH_RTT < <(mc_ez_health %d)
    [ -n "$BH_RTT" ] && MS="$BH_RTT"
    for _rp in %s; do
      mc_port_listening "$_rp" || RH_MISS=$((RH_MISS + 1))
    done
    if [ -z "$MS" ] && [ "$BH_CONN" = "1" ] && [ -n %s ]; then
      MS=$(mc_ping_avg %s "" %s 1)
    elif [ -z "$MS" ] && [ -z "$BH_CONN" ] && [ -n %s ]; then
      MS=$(mc_ping_avg %s "" %s 1)
    fi
  fi`, t.ID, pCheck, sshclient.ShQuote(fbTarget), fbFlag, sshclient.ShQuote(fbTarget), sshclient.ShQuote(fbTarget), fbFlag, sshclient.ShQuote(fbTarget))
				}
			} else if t.Engine == "gost" && !isUDPLike && t.TunnelPort > 0 {
				// GOST v3 direct TCP/TLS tunnel (mwss / mtls / grpc): verify listeners, established/idle sockets, CLOSE_WAIT leak count; if idle, probe Foreign listener TCP RTT
				_, ctrlChk := mkTcpCtrlCheck(t.TunnelPort, t.Ports, unit)
				probeBlock = fmt.Sprintf(`%s
  if [ "$EST_CNT" -eq 0 ] 2>/dev/null && [ "$RH_ALIVE" -eq 0 ] 2>/dev/null && [ "$ST" = "active" ] && [ -n %s ]; then
    if command -v python3 >/dev/null 2>&1; then
      MS=$(python3 -c 'import socket,time,sys
try:
  t0=time.time()
  s=socket.create_connection((sys.argv[1], int(sys.argv[2])), 1.2)
  dt=(time.time()-t0)*1000.0
  s.close()
  print("{:.1f}".format(dt))
except Exception:
  pass' %s %d 2>/dev/null || true)
    fi
  elif ( [ "$EST_CNT" -gt 0 ] 2>/dev/null || [ "$RH_ALIVE" -gt 0 ] 2>/dev/null ) && [ -z "$MS" ] && [ -n %s ]; then
    MS=$(mc_ping_avg %s "" %s 1)
  fi`, ctrlChk, sshclient.ShQuote(fbTarget), sshclient.ShQuote(fbTarget), t.TunnelPort, sshclient.ShQuote(fbTarget), fbFlag, sshclient.ShQuote(fbTarget))
			} else if t.Engine == "rathole" && !isUDPLike && t.TunnelPort > 0 {
				// Rathole has one control channel per forwarded port; verify listeners, control connections, and CLOSE_WAIT leak count.
				var ctrlChk string
				rhExpected, ctrlChk = mkTcpCtrlCheck(t.TunnelPort, t.Ports, unit)
				probeBlock = fmt.Sprintf(`%s
  if ( [ "$EST_CNT" -gt 0 ] 2>/dev/null || [ "$RH_ALIVE" -gt 0 ] 2>/dev/null ) && [ -z "$MS" ] && [ -n %s ]; then
    MS=$(mc_ping_avg %s "" %s 1)
  fi`, ctrlChk, sshclient.ShQuote(fbTarget), fbFlag, sshclient.ShQuote(fbTarget))
			} else if !isUDPLike && t.TunnelPort > 0 {
				// TCP userspace tunnel (Backhaul): verify forwarded listeners, CLOSE_WAIT leak count, Backhaul v1.3 /health RTT & control sockets!
				_, ctrlChk := mkTcpCtrlCheck(t.TunnelPort, t.Ports, unit)
				bhHealthSnippet := ""
				if strings.EqualFold(t.Engine, "backhaul") {
					bhHP := 18000 + int(t.ID%1000)
					bhHealthSnippet = fmt.Sprintf(`
  if [ "$ST" = "active" ]; then
    IFS='|' read -r BH_CONN BH_RTT < <(mc_bh_health %d)
    [ -n "$BH_RTT" ] && MS="$BH_RTT"
  fi`, bhHP)
				}
				probeBlock = fmt.Sprintf(`%s%s
  if ( [ "$BH_CONN" = "1" ] || [ "$EST_CNT" -gt 0 ] 2>/dev/null || [ "$RH_ALIVE" -gt 0 ] 2>/dev/null ) && [ -z "$MS" ] && [ -n %s ]; then
    MS=$(mc_ping_avg %s "" %s 1)
  fi`, ctrlChk, bhHealthSnippet, sshclient.ShQuote(fbTarget), fbFlag, sshclient.ShQuote(fbTarget))
			} else {
				// UDP / KCP / QUIC / Paqet (read Backhaul v1.3 /health live RTT + status when available)
				bhHealthSnippet := ""
				if strings.EqualFold(t.Engine, "backhaul") {
					bhHP := 18000 + int(t.ID%1000)
					_, pCheck := joinNormalizedPorts(t.Ports)
					bhHealthSnippet = fmt.Sprintf(`
  if [ "$ST" = "active" ]; then
    IFS='|' read -r BH_CONN BH_RTT < <(mc_bh_health %d)
    [ -n "$BH_RTT" ] && MS="$BH_RTT"
    for _rp in %s; do
      mc_port_listening "$_rp" || RH_MISS=$((RH_MISS + 1))
    done
  fi`, bhHP, pCheck)
				}
				probeBlock = fmt.Sprintf(`EST_CNT=0; MS=""%s
  if [ "$ST" = "active" ] && [ -z "$MS" ] && [ -n %s ]; then
    MS=$(mc_ping_avg %s "" %s 1)
  fi`, bhHealthSnippet, sshclient.ShQuote(fbTarget), fbFlag, sshclient.ShQuote(fbTarget))
			}

			// Extra fallback for VXLAN: if traffic is actively arriving (DRX > 0) but inner ICMP is blocked, measure outer endpoint RTT
			vxlanOuterFb := ""
			if t.Engine == "vxlan" && fbTarget != "" {
				vxlanOuterFb = fmt.Sprintf(`if [ -z "$MS" ] && [ "${DRX:-0}" -gt 0 ] 2>/dev/null; then MS=$(mc_ping_avg %s "" %s 1); fi`, fbFlag, sshclient.ShQuote(fbTarget))
			}

			nicVarExpr := fmt.Sprintf("${_MC_NIC_%d:-$_MC_DEF_NIC}", t.ID)
			fmt.Fprintf(&sb, `(
  ST=$(systemctl is-active %s 2>/dev/null || echo inactive)
  RH_ALIVE=0; RH_MISS=0; RH_CW=0; BH_CONN=""; BH_RTT=""
  %s
  _NIC=%q
  read -r RX1 TX1 TSRC < <(mc_read_bytes %s %s %s %s 0 %d "$_NIC" %s)
  NOW_MS=$(awk '{printf "%%.0f", $1*1000}' /proc/uptime 2>/dev/null || echo 0)
  DRX=-1; DTX=-1
  if [ "%s" = "1" ]; then
    read -r RX1 TX1 TSRC < <(mc_read_bytes %s %s %s %s 1 %d "$_NIC" %s)
    T1_MS=$(awk '{printf "%%.0f", $1*1000}' /proc/uptime 2>/dev/null || echo 0)
    sleep 0.25
    read -r RX2 TX2 TSRC2 < <(mc_read_bytes %s %s %s %s 1 %d "$_NIC" %s)
    T2_MS=$(awk '{printf "%%.0f", $1*1000}' /proc/uptime 2>/dev/null || echo 0)
    DT_MS=$((T2_MS - T1_MS))
    [ "$DT_MS" -lt 200 ] 2>/dev/null && DT_MS=250
    DRX=$(awk -v a="${RX1:-0}" -v b="${RX2:-0}" -v dt="$DT_MS" 'BEGIN{d=b-a; if(d<0)d=0; printf "%%.0f", d*1000/dt}')
    DTX=$(awk -v a="${TX1:-0}" -v b="${TX2:-0}" -v dt="$DT_MS" 'BEGIN{d=b-a; if(d<0)d=0; printf "%%.0f", d*1000/dt}')
    RX1="$RX2"; TX1="$TX2"; TSRC="$TSRC2"; NOW_MS="$T2_MS"
  fi
  %s
  UPSEC=$(mc_read_uptime %s %s %s %s)
  CONN_INFO=$(mc_check_conn "$ST" %s %s %s %s %s %s "${MS:-N/A}" "${DRX:-0}" "${DTX:-0}" "${EST_CNT:-0}" "${RH_ALIVE:-0}" "%d" "${RH_MISS:-0}" "${RH_CW:-0}" "${BH_CONN:-}")
  echo "TUN|%d|${MS:-N/A}|$ST|${RX1:-0}|${TX1:-0}|${DRX}|${DTX}|${UPSEC:--1}|${CONN_INFO}|${TSRC:-none}|${NOW_MS:-0}"
) &
`, unit, probeBlock, nicVarExpr, bMode, sshclient.ShQuote(bKey), sshclient.ShQuote(bArg3), sshclient.ShQuote(bArg4), tcPrefArg, singleSrvFlag, needBurst, bMode, sshclient.ShQuote(bKey), sshclient.ShQuote(bArg3), sshclient.ShQuote(bArg4), tcPrefArg, singleSrvFlag, bMode, sshclient.ShQuote(bKey), sshclient.ShQuote(bArg3), sshclient.ShQuote(bArg4), tcPrefArg, singleSrvFlag, vxlanOuterFb, sshclient.ShQuote(unit), bMode, sshclient.ShQuote(bKey), sshclient.ShQuote(bArg4), sshclient.ShQuote(strings.ToLower(t.Engine)), sshclient.ShQuote(t.Transport), sshclient.ShQuote(iface), sshclient.ShQuote(strconv.Itoa(t.TunnelPort)), sshclient.ShQuote(target), sshclient.ShQuote(remotePub), rhExpected, t.ID)
		}
		sb.WriteString("wait\n")
		cmd := sb.String()

		wg.Add(1)
		go func(srv *db.Server, script string, grp []db.Tunnel, releaseSrv int64) {
			defer wg.Done()
			if releaseSrv > 0 {
				defer func() {
					h.tunLiveSrvMu.Lock()
					delete(h.tunLiveSrvBusy, releaseSrv)
					h.tunLiveSrvMu.Unlock()
				}()
			}
			probeTmo := 18 * time.Second
			if srv.Status != "online" {
				probeTmo = 6 * time.Second
			}
			res := h.runOnServer(srv, script, probeTmo)
			sampleNow := time.Now()
			seenIDs := map[int64]bool{}
			for _, ln := range strings.Split(res.Output, "\n") {
				ln = strings.TrimSpace(ln)
				if !strings.HasPrefix(ln, "TUN|") {
					continue
				}
				parts := strings.Split(ln, "|")
				if len(parts) < 8 {
					continue
				}
				tidStr := strings.TrimSpace(parts[1])
				tidInt, _ := strconv.ParseInt(tidStr, 10, 64)
				seenIDs[tidInt] = true
				rawMs := strings.TrimSpace(parts[2])
				st := strings.TrimSpace(parts[3])
				rxCur, _ := strconv.ParseUint(strings.TrimSpace(parts[4]), 10, 64)
				txCur, _ := strconv.ParseUint(strings.TrimSpace(parts[5]), 10, 64)
				burstRx, _ := strconv.ParseFloat(strings.TrimSpace(parts[6]), 64)
				burstTx, _ := strconv.ParseFloat(strings.TrimSpace(parts[7]), 64)
				upSec := int64(-1)
				if len(parts) >= 9 {
					if v, uerr := strconv.ParseInt(strings.TrimSpace(parts[8]), 10, 64); uerr == nil {
						upSec = v
					}
				}
				tSrc := ""
				if len(parts) >= 13 {
					tSrc = strings.TrimSpace(parts[12])
				}
				var remoteMs int64
				if len(parts) >= 14 {
					remoteMs, _ = strconv.ParseInt(strings.TrimSpace(parts[13]), 10, 64)
				}
				upLbl := "—"
				if st != "active" && upSec < 0 {
					upLbl = "DOWN"
				} else if upSec >= 0 {
					upLbl = fmtTunUptime(upSec)
				}

				msLbl := "N/A"
				if rawMs != "" && rawMs != "N/A" {
					if v, perr := strconv.ParseFloat(rawMs, 64); perr == nil && v > 0 {
						if v < 10 {
							msLbl = fmt.Sprintf("%.1f ms", v)
						} else {
							msLbl = fmt.Sprintf("%.0f ms", v)
						}
					}
				}

				var rxBps, txBps float64
				h.tunTrafficMu.Lock()
				prev, okPrev := h.tunTrafficCache[tidInt]
				sameSrc := !okPrev || prev.source == "" || tSrc == "" || prev.source == tSrc
				if okPrev && sameSrc {
					dt := sampleNow.Sub(prev.at).Seconds()
					if remoteMs > prev.remoteMs && prev.remoteMs > 0 {
						rdt := float64(remoteMs-prev.remoteMs) / 1000.0
						if rdt >= 0.4 && rdt <= 120 {
							dt = rdt
						}
					}
					if dt >= 0.4 && dt <= 120 {
						if rxCur >= prev.rx {
							rxBps = float64(rxCur-prev.rx) / dt
						}
						if txCur >= prev.tx {
							txBps = float64(txCur-prev.tx) / dt
						}
					}
				}
				if (!okPrev || !sameSrc || (rxBps == 0 && txBps == 0)) && burstRx >= 0 && burstTx >= 0 {
					rxBps = burstRx
					txBps = burstTx
				}
				h.tunTrafficCache[tidInt] = tunTrafficSample{rx: rxCur, tx: txCur, at: sampleNow, remoteMs: remoteMs, source: tSrc}

				// Persistent monotonic accumulator (survives service restarts, reboots, and never hits reset cliff-drop!)
				prevTT, hasTT := savedTraffic[tidInt]
				var effRx, effTx uint64
				if !hasTT {
					if strings.HasPrefix(tSrc, "nic-raw:") {
						effRx, effTx = 0, 0
					} else {
						effRx, effTx = rxCur, txCur
						if bRx := baseRxMap[tidInt]; bRx > 0 && rxCur >= bRx {
							effRx = rxCur - bRx
						}
						if bTx := baseTxMap[tidInt]; bTx > 0 && txCur >= bTx {
							effTx = txCur - bTx
						}
					}
				} else if prevTT.Source != "" && tSrc != "" && prevTT.Source != tSrc {
					// Accounting source upgraded (e.g. mangle -> nic:eth0): preserve accumulated total, re-anchor raw baseline
					effRx, effTx = prevTT.AccRx, prevTT.AccTx
				} else {
					if rxCur >= prevTT.LastRawRx {
						effRx = prevTT.AccRx + (rxCur - prevTT.LastRawRx)
					} else {
						effRx = prevTT.AccRx + rxCur
					}
					if txCur >= prevTT.LastRawTx {
						effTx = prevTT.AccTx + (txCur - prevTT.LastRawTx)
					} else {
						effTx = prevTT.AccTx + txCur
					}
				}
				newTT := db.TunnelTraffic{
					TunnelID:  tidInt,
					AccRx:     effRx,
					AccTx:     effTx,
					LastRawRx: rxCur,
					LastRawTx: txCur,
					Source:    tSrc,
					UpdatedAt: sampleNow.Unix(),
				}
				needPersist := !hasTT || effRx != prevTT.AccRx || effTx != prevTT.AccTx || prevTT.Source != tSrc || (sampleNow.Unix()-prevTT.UpdatedAt) >= 60
				savedTraffic[tidInt] = newTT
				h.tunTrafficMu.Unlock()
				if needPersist && tSrc != "" && tSrc != "none" {
					_ = h.store.UpsertTunnelTraffic(newTT)
				}

				connOK := false
				connCnt := 0
				connDet := "disconnected"
				if len(parts) >= 12 {
					connOK = strings.TrimSpace(parts[9]) == "1"
					connCnt, _ = strconv.Atoi(strings.TrimSpace(parts[10]))
					connDet = strings.TrimSpace(parts[11])
				} else {
					connOK = st == "active" && msLbl != "N/A"
					if connOK {
						connDet = "reachable"
					}
				}
				// Fix DRX=-1 false-disconnect bug: when needBurst=0, bash cannot see cached rxBps delta,
				// so if the service is active and real incoming traffic (rxBps > 0) arrived since last sample,
				// treat transient ICMP/probe misses as CONNECTED rather than flapping DOWN!
				if !connOK && st == "active" && rxBps > 0 {
					detLow := strings.ToLower(connDet)
					if detLow == "tunnel unreachable" || detLow == "no active udp peer" || detLow == "gost exit unreachable" || detLow == "no active peer" ||
						detLow == "mpulse unreachable" || detLow == "wattun session disconnected" || detLow == "wattun unreachable" ||
						detLow == "backpack disconnected" || detLow == "backpack unreachable" ||
						detLow == "eztunnel disconnected" || detLow == "eztunnel unreachable" ||
						strings.HasPrefix(detLow, "rathole degraded") || strings.HasPrefix(detLow, "rathole port missing") {
						connOK = true
						if connCnt <= 0 {
							connCnt = 1
						}
						connDet = "active rx traffic"
					}
				}
				// Do not show a misleading green ping when the tunnel itself is disconnected
				if !connOK {
					msLbl = "N/A"
				}
				connState := "disconnected"
				if connOK {
					connState = "connected"
				}

				mu.Lock()
				results[tidStr] = tunnelLivePing{
					PingMs:        msLbl,
					ServiceActive: st == "active",
					Connected:     connOK,
					ConnState:     connState,
					ConnCount:     connCnt,
					ConnDetail:    connDet,
					RxRate:        fmtTunRate(rxBps),
					TxRate:        fmtTunRate(txBps),
					RxBps:         rxBps,
					TxBps:         txBps,
					RxTotal:       fmtTunBytes(effRx),
					TxTotal:       fmtTunBytes(effTx),
					TotalTraffic:  fmtTunBytes(effRx + effTx),
					TrafficSource: tSrc,
					Uptime:        upLbl,
					UptimeSec:     upSec,
				}
				mu.Unlock()
			}
			// If the Iran server is unreachable/offline, do NOT leave stale CONNECTED green state forever!
			if res.Err != nil {
				h.iranUnreachMu.Lock()
				if h.iranUnreach == nil {
					h.iranUnreach = map[int64]int{}
				}
				h.iranUnreach[srv.ID]++
				unCnt := h.iranUnreach[srv.ID]
				h.iranUnreachMu.Unlock()

				if srv.Status != "online" || forceLive || unCnt >= 2 {
					detail := "Iran server offline"
					if srv.Status == "online" {
						detail = "Iran server unreachable"
					}
					h.tunLiveCacheMu.RLock()
					prevCopy := map[int64]tunnelLivePing{}
					for _, t := range grp {
						if pv, ok := h.tunLiveCache[t.ID]; ok {
							prevCopy[t.ID] = pv
						}
					}
					h.tunLiveCacheMu.RUnlock()
					for _, t := range grp {
						pv := prevCopy[t.ID]
						mu.Lock()
						results[strconv.FormatInt(t.ID, 10)] = tunnelLivePing{
							PingMs:        "N/A",
							ServiceActive: false,
							Connected:     false,
							ConnState:     "disconnected",
							ConnCount:     0,
							ConnDetail:    detail,
							RxRate:        "0 B/s",
							TxRate:        "0 B/s",
							RxTotal:       pv.RxTotal,
							TxTotal:       pv.TxTotal,
							TotalTraffic:  pv.TotalTraffic,
							TrafficSource: pv.TrafficSource,
							Uptime:        "DOWN",
							UptimeSec:     -1,
						}
						mu.Unlock()
					}
				} else {
					// Strike 1 on an online Iran server: schedule immediate fast confirmation of both server & tunnels!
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
			h.iranUnreachMu.Lock()
			if h.iranUnreach != nil {
				delete(h.iranUnreach, srv.ID)
			}
			h.iranUnreachMu.Unlock()
			// Mark only individual tunnels whose subshell timed out / omitted output while server answered.
			for _, t := range grp {
				if seenIDs[t.ID] {
					continue
				}
				mu.Lock()
				results[strconv.FormatInt(t.ID, 10)] = tunnelLivePing{
					PingMs:        "N/A",
					ServiceActive: false,
					Connected:     false,
					ConnState:     "disconnected",
					ConnCount:     0,
					ConnDetail:    "probe timeout",
					RxRate:        "0 B/s",
					TxRate:        "0 B/s",
					Uptime:        "DOWN",
					UptimeSec:     -1,
				}
				mu.Unlock()
			}
		}(iranSrv, cmd, group, func() int64 {
			if bypassBusy {
				return 0
			}
			return iranID
		}())
	}
	wg.Wait()

	if len(results) > 0 {
		cacheNow := time.Now()
		healerCfg := h.loadTunnelHealerConfig()
		failLimit := healerCfg.FailThreshold
		if failLimit < 2 {
			failLimit = 2
		}
		h.tunLiveCacheMu.Lock()
		for tidStr, val := range results {
			tidInt, err := strconv.ParseInt(tidStr, 10, 64)
			if err != nil || tidInt <= 0 {
				continue
			}
			if val.Connected {
				h.tunFailStreak[tidInt] = 0
				delete(h.tunFailLastAt, tidInt)
				if h.tunOKStreak == nil {
					h.tunOKStreak = map[int64]int{}
				}
				h.tunOKStreak[tidInt]++
				h.tunLiveCache[tidInt] = val
				h.tunLiveCacheAt[tidInt] = cacheNow
			} else {
				if h.tunOKStreak != nil {
					h.tunOKStreak[tidInt] = 0
				}
				// Separate fast UI/live detection (2-strike with instant 2.5s confirmation) from Telegram alert threshold!
				prev, hasPrev := h.tunLiveCache[tidInt]
				prevAt := h.tunLiveCacheAt[tidInt]
				detLow := strings.ToLower(val.ConnDetail)
				immediateDown := forceLive ||
					strings.Contains(detLow, "service stopped") ||
					strings.Contains(detLow, "offline")
				lastInc, hasLast := h.tunFailLastAt[tidInt]
				if !hasLast || cacheNow.Sub(lastInc) >= 2*time.Second || h.tunFailStreak[tidInt] == 0 {
					h.tunFailStreak[tidInt]++
					h.tunFailLastAt[tidInt] = cacheNow
				}
				if !immediateDown && hasPrev && prev.Connected && cacheNow.Sub(prevAt) < 15*time.Second && h.tunFailStreak[tidInt] < 2 {
					kept := prev
					kept.ConnDetail = strings.TrimSuffix(prev.ConnDetail, " (verifying)") + " (verifying)"
					results[tidStr] = kept
					h.tunLiveCache[tidInt] = kept
					go func(tid int64) {
						select {
						case <-h.stopCh:
							return
						case <-time.After(2500 * time.Millisecond):
						}
						if !h.isStopped() {
							_, _ = h.probeTunnelLive(tid)
						}
					}(tidInt)
				} else {
					h.tunLiveCache[tidInt] = val
					h.tunLiveCacheAt[tidInt] = cacheNow
				}
			}
		}
		var alertDownCands []struct {
			id     int64
			detail string
		}
		var alertUpCands []struct {
			id   int64
			ping string
		}
		for tidStr, val := range results {
			tidInt, err := strconv.ParseInt(tidStr, 10, 64)
			if err != nil || tidInt <= 0 || h.isTunnelDeleting(tidInt) || h.isTunnelInMaintenanceGrace(tidInt) {
				continue
			}
			if val.Connected && h.tunFailStreak[tidInt] == 0 && h.tunOKStreak[tidInt] >= 2 {
				alertUpCands = append(alertUpCands, struct {
					id   int64
					ping string
				}{id: tidInt, ping: val.PingMs})
				continue
			}
			if !val.Connected && h.tunFailStreak[tidInt] >= failLimit {
				alertDownCands = append(alertDownCands, struct {
					id     int64
					detail string
				}{id: tidInt, detail: val.ConnDetail})
			}
		}
		h.tunLiveCacheMu.Unlock()
		h.broadcastLive("tunnels")
		// Alert-Only Mode (v1.0.8.4): NEVER auto-restart tunnels; notify via Telegram & Panel only!
		if len(alertUpCands) > 0 || len(alertDownCands) > 0 {
			go func() {
				defer func() {
					if r := recover(); r != nil {
						log.Printf("[tunnel-alert] panic recovered: %v", r)
					}
				}()
				for _, uc := range alertUpCands {
					h.notifyTunnelRecoveredAlert(uc.id, uc.ping)
				}
				for _, dc := range alertDownCands {
					if tu, terr := h.store.GetTunnel(dc.id); terr == nil && tu != nil && (h.isServerReplacing(tu.IranServerID) || h.isServerReplacing(tu.ForeignServerID)) {
						continue
					}
					h.notifyTunnelDownAlert(dc.id, "disconnected: "+dc.detail)
				}
			}()
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"pings": results,
	})
}

// handleTestTunnelProtocol safely tests a candidate protocol/engine on a temporary port & interface
// between the tunnel's Iran and Foreign servers BEFORE replacing the active tunnel.
type protoTestSession struct {
	iranSrv     *db.Server
	forSrv      *db.Server
	eng         string
	baseT       string
	isKernel    bool
	dataPort    int
	okHost      string
	peerIP      string
	cleanupSide string
	cleanupOnce sync.Once
	timer       *time.Timer
}

func (h *Handler) cleanupProtoSession(sid string, s *protoTestSession) {
	if s == nil {
		return
	}
	s.cleanupOnce.Do(func() {
		if s.timer != nil {
			s.timer.Stop()
		}
		h.protoTestMu.Lock()
		delete(h.protoTestSess, sid)
		h.protoTestMu.Unlock()
		go func() {
			var cwg sync.WaitGroup
			cwg.Add(2)
			go func() { defer cwg.Done(); _ = h.runOnServer(s.iranSrv, s.cleanupSide, 12*time.Second) }()
			go func() { defer cwg.Done(); _ = h.runOnServer(s.forSrv, s.cleanupSide, 12*time.Second) }()
			cwg.Wait()
		}()
	})
}

func (h *Handler) handleTestTunnelProtocol(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Engine            string `json:"engine"`
		Transport         string `json:"transport"`
		IPMode            string `json:"ip_mode"`
		Phase             string `json:"phase"`
		SessionID         string `json:"session_id"`
		IranServerID      int64  `json:"iran_server_id"`
		ForeignServerID   int64  `json:"foreign_server_id"`
		IranIPOverride    string `json:"iran_ip_override"`
		ForeignIPOverride string `json:"foreign_ip_override"`
	}
	if !readJSON(w, r, &req) {
		return
	}

	fmtPing := func(raw string) string {
		if raw == "" || raw == "OK" {
			return "OK"
		}
		if v, perr := strconv.ParseFloat(raw, 64); perr == nil {
			if v < 10 {
				return fmt.Sprintf("%.1f ms", v)
			}
			return fmt.Sprintf("%.0f ms", v)
		}
		return raw + " ms"
	}
	fmtSpeed := func(raw string) (string, float64) {
		v, perr := strconv.ParseFloat(strings.TrimSpace(raw), 64)
		if perr != nil || v <= 0 {
			return "", 0
		}
		if v >= 100 {
			return fmt.Sprintf("%.0f Mbps", v), v
		}
		return fmt.Sprintf("%.1f Mbps", v), v
	}

	// ═══════════════════════════════════════════════════════════════════════════
	// PHASE 2 ("speed"): Reuse the already-running isolated tunnel + Foreign sink
	// ═══════════════════════════════════════════════════════════════════════════
	phase := strings.ToLower(strings.TrimSpace(req.Phase))
	if phase == "speed" {
		sid := strings.TrimSpace(req.SessionID)
		h.protoTestMu.Lock()
		sess := h.protoTestSess[sid]
		if sess != nil {
			delete(h.protoTestSess, sid)
			if sess.timer != nil {
				sess.timer.Stop()
			}
		}
		h.protoTestMu.Unlock()
		if sess == nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "speed_mbps": "", "speed_val": 0, "error": "test session expired"})
			return
		}
		defer h.cleanupProtoSession(sid, sess)

		spdLbl, spdVal := "", 0.0
		if sess.isKernel {
			kSpeed := fmt.Sprintf(`python3 -c '
import socket, threading, time
lock = threading.Lock()
rx_steady, rx_all = [0], [0]
t_go, t_warm, t_end = [0.0], [0.0], [0.0]
def wk():
  ls, la = 0, 0
  try:
    s = socket.create_connection(("%s", %d), 4.0)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.settimeout(5.0)
    s.sendall(b"D")
    first = s.recv(65536)
    if first:
      with lock:
        if t_go[0] == 0.0:
          now0 = time.time(); t_go[0] = now0; t_warm[0] = now0 + 1.2; t_end[0] = now0 + 4.4
      la += len(first)
      warm_at, end_at = t_warm[0], t_end[0]
      while time.time() < end_at:
        chunk = s.recv(131072)
        if not chunk: break
        la += len(chunk)
        if time.time() >= warm_at: ls += len(chunk)
    s.close()
  except Exception: pass
  with lock:
    rx_steady[0] += ls; rx_all[0] += la
ts = [threading.Thread(target=wk) for _ in range(4)]
for t in ts: t.start()
for t in ts: t.join()
now_end = time.time()
if rx_steady[0] > 0 and t_warm[0] > 0:
  mbps = (rx_steady[0] * 8.0) / (max(0.5, min(now_end, t_end[0]) - t_warm[0]) * 1e6)
elif rx_all[0] > 0 and t_go[0] > 0:
  mbps = (rx_all[0] * 8.0) / (max(0.3, min(now_end, t_end[0]) - t_go[0]) * 1e6)
else:
  mbps = 0.0
print("SPEED={:.2f}".format(mbps))
' 2>&1`, sess.peerIP, sess.dataPort)
			spRes := h.runOnServer(sess.iranSrv, kSpeed, 14*time.Second)
			for _, ln := range strings.Split(spRes.Output, "\n") {
				if strings.HasPrefix(strings.TrimSpace(ln), "SPEED=") {
					spdLbl, spdVal = fmtSpeed(strings.TrimPrefix(strings.TrimSpace(ln), "SPEED="))
				}
			}
		} else if (sess.eng == "backhaul" && sess.baseT == "udp") || (sess.eng == "mpulse" && (mpulseIsUDPOnly(sess.baseT) || normalizeMPulseTransport(sess.baseT).Transport == "udp-game" || normalizeMPulseTransport(sess.baseT).Transport == "pulse-udp" || normalizeMPulseTransport(sess.baseT).Transport == "pulse-kcp" || normalizeMPulseTransport(sess.baseT).Transport == "pulse-kcpmux")) {
			uHost := sess.okHost
			if uHost == "" {
				uHost = "127.0.0.1"
			}
			udpSpeed := fmt.Sprintf(`python3 -c '
import socket, time
h = "%s"
fam = socket.AF_INET6 if h == "::1" else socket.AF_INET
addr = (h, %d)
s = socket.socket(fam, socket.SOCK_DGRAM)
s.settimeout(1.5)
pkt = b"U" * 1350
t0 = time.time()
sent = 0
while time.time() - t0 < 1.8:
  s.sendto(pkt, addr)
  sent += len(pkt)
dt = max(time.time() - t0, 0.05)
rx = sent
try:
  s.sendto(b"DONE", addr)
  rep, _ = s.recvfrom(64)
  if rep.startswith(b"RX="):
    rx = int(rep[3:])
except Exception:
  pass
s.close()
print("SPEED={:.2f}".format((rx * 8.0) / (dt * 1000000.0)))
' 2>&1`, uHost, sess.dataPort)
			spRes := h.runOnServer(sess.iranSrv, udpSpeed, 9*time.Second)
			for _, ln := range strings.Split(spRes.Output, "\n") {
				if strings.HasPrefix(strings.TrimSpace(ln), "SPEED=") {
					spdLbl, spdVal = fmtSpeed(strings.TrimPrefix(strings.TrimSpace(ln), "SPEED="))
				}
			}
		} else {
			targetHost := sess.okHost
			if targetHost == "" {
				targetHost = "127.0.0.1"
			}
			fallbackHost := "::1"
			if targetHost == "::1" {
				fallbackHost = "127.0.0.1"
			}
			tcpSpeed := fmt.Sprintf(`python3 -c '
import socket, threading, time
hosts, port = ("%s", "%s"), %d
lock = threading.Lock()
rx_steady, rx_all = [0], [0]
t_go, t_warm, t_end = [0.0], [0.0], [0.0]
def dial():
  for h in hosts:
    try:
      s = socket.create_connection((h, port), 4.0)
      s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
      return s
    except Exception:
      pass
  return None
def wk():
  ls, la = 0, 0
  s = dial()
  if not s: return
  try:
    s.settimeout(5.0)
    s.sendall(b"D")
    first = s.recv(65536)
    if first:
      with lock:
        if t_go[0] == 0.0:
          now0 = time.time(); t_go[0] = now0; t_warm[0] = now0 + 1.2; t_end[0] = now0 + 4.4
      la += len(first)
      warm_at, end_at = t_warm[0], t_end[0]
      while time.time() < end_at:
        chunk = s.recv(131072)
        if not chunk: break
        la += len(chunk)
        if time.time() >= warm_at: ls += len(chunk)
  except Exception: pass
  finally:
    try: s.close()
    except Exception: pass
    with lock:
      rx_steady[0] += ls; rx_all[0] += la
ts = [threading.Thread(target=wk) for _ in range(4)]
for t in ts: t.start()
for t in ts: t.join()
now_end = time.time()
if rx_steady[0] > 0 and t_warm[0] > 0:
  mbps = (rx_steady[0] * 8.0) / (max(0.5, min(now_end, t_end[0]) - t_warm[0]) * 1e6)
elif rx_all[0] > 0 and t_go[0] > 0:
  mbps = (rx_all[0] * 8.0) / (max(0.3, min(now_end, t_end[0]) - t_go[0]) * 1e6)
else:
  mbps = 0.0
print("SPEED={:.2f}".format(mbps))
' 2>&1`, targetHost, fallbackHost, sess.dataPort)
			spRes := h.runOnServer(sess.iranSrv, tcpSpeed, 14*time.Second)
			for _, ln := range strings.Split(spRes.Output, "\n") {
				if strings.HasPrefix(strings.TrimSpace(ln), "SPEED=") {
					spdLbl, spdVal = fmtSpeed(strings.TrimPrefix(strings.TrimSpace(ln), "SPEED="))
				}
			}
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         spdVal > 0,
			"speed_mbps": spdLbl,
			"speed_val":  spdVal,
		})
		return
	}

	// ═══════════════════════════════════════════════════════════════════════════
	// PHASE 1 ("ping", or legacy single-call when phase == ""):
	// Deploy isolated tunnel + detached Foreign sink in ONE parallel round-trip!
	// ═══════════════════════════════════════════════════════════════════════════
	tun, err := h.store.GetTunnel(id)
	if err != nil {
		fail(w, http.StatusNotFound, "tunnel not found")
		return
	}
	effIranID := tun.IranServerID
	if req.IranServerID > 0 {
		effIranID = req.IranServerID
	}
	effForID := tun.ForeignServerID
	if req.ForeignServerID > 0 {
		effForID = req.ForeignServerID
	}
	if effIranID == effForID {
		fail(w, http.StatusBadRequest, "entry (Iran) and exit (Foreign) servers must be different")
		return
	}
	iranSrv, err := h.store.GetServerWithSecret(effIranID)
	if err != nil {
		fail(w, http.StatusNotFound, "Iran server not found")
		return
	}
	forSrv, err := h.store.GetServerWithSecret(effForID)
	if err != nil {
		fail(w, http.StatusNotFound, "Foreign server not found")
		return
	}

	eng, _ := normalizeTunnelEngineAlias(req.Engine)
	switch eng {
	case "mpulse", "backpack", "eztunnel", "wattun", "backhaul", "rathole", "paqet", "gost", "gre", "ip6gre", "vxlan":
	default:
		fail(w, http.StatusBadRequest, "unsupported protocol engine: "+eng)
		return
	}
	trans := strings.ToLower(strings.TrimSpace(req.Transport))
	if trans == "" {
		if eng == "backhaul" {
			trans = "tcp"
		} else if eng == "gost" {
			trans = "tls"
		} else if eng == "mpulse" {
			trans = "pulse-reality"
		} else if eng == "backpack" {
			trans = "stealth"
		} else if eng == "eztunnel" {
			trans = "reality"
		} else if eng == "wattun" {
			trans = "tcp"
		} else {
			trans = "raw"
		}
	}
	ipMode := strings.ToLower(strings.TrimSpace(req.IPMode))
	if ipMode == "" || ipMode == "dual" {
		ipMode = "v4"
	}
	if (ipMode == "v6" || ipMode == "v64" || ipMode == "v46" || ipMode == "6to4" || ipMode == "6to6") && !strings.Contains(trans, "@") {
		trans = trans + "@" + ipMode
	}
	if ipMode == "v6" || ipMode == "v64" || ipMode == "v46" || ipMode == "6to6" || eng == "ip6gre" {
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

	h.protoTestMu.Lock()
	h.protoTestSeq++
	seq := h.protoTestSeq
	prefixOld := fmt.Sprintf("pt-%d-", id)
	var staleSess []*protoTestSession
	var staleIDs []string
	for k, s := range h.protoTestSess {
		if strings.HasPrefix(k, prefixOld) {
			staleIDs = append(staleIDs, k)
			staleSess = append(staleSess, s)
		}
	}
	h.protoTestMu.Unlock()
	for i, s := range staleSess {
		h.cleanupProtoSession(staleIDs[i], s)
	}
	// Pick non-ephemeral, verified-free (ctrlPort, dataPort) outside Linux's default 32768-60999
	// outbound ephemeral range so busy proxy/VPN nodes never fail with "bind: address already in use".
	pickFreeTestPortPair := func(exclude ...int) (int, int) {
		busy := map[int]bool{}
		for _, p := range exclude {
			if p > 0 {
				busy[p] = true
			}
		}
		if existing, lerr := h.store.ListTunnels(); lerr == nil {
			for _, t := range existing {
				if t.TunnelPort > 0 {
					busy[t.TunnelPort] = true
				}
				for _, p := range parseOpsPorts(t.Ports) {
					busy[p] = true
				}
			}
		}
		const probeBusyCmd = `if command -v ss >/dev/null 2>&1; then
  (ss -Htan 2>/dev/null; ss -Huan 2>/dev/null) | awk '{a=$4; sub(/^.*:/,"",a); p=a+0; if(p>=21200 && p<=30999) print p}' | sort -u
fi`
		var bMu sync.Mutex
		var bwg sync.WaitGroup
		bwg.Add(2)
		probeNode := func(srv *db.Server) {
			defer bwg.Done()
			res := h.runOnServer(srv, probeBusyCmd, 3*time.Second)
			if res.Output == "" {
				return
			}
			bMu.Lock()
			for _, ln := range strings.Split(res.Output, "\n") {
				if p, err := strconv.Atoi(strings.TrimSpace(ln)); err == nil && p >= 21200 && p <= 30999 {
					busy[p] = true
				}
			}
			bMu.Unlock()
		}
		go probeNode(iranSrv)
		go probeNode(forSrv)
		bwg.Wait()

		pickIn := func(lo, span int) int {
			for attempt := 0; attempt < 64; attempt++ {
				var rb [2]byte
				_, _ = rand.Read(rb[:])
				cand := lo + ((int(rb[0])<<8)|int(rb[1]))%span
				if !busy[cand] {
					busy[cand] = true
					return cand
				}
			}
			for p := lo; p < lo+span; p++ {
				if !busy[p] {
					busy[p] = true
					return p
				}
			}
			return lo
		}
		return pickIn(21200, 4800), pickIn(26200, 4800)
	}

	testID := int64(9500 + ((id*7 + seq) % 390))
	ctrlPort, dataPort := pickFreeTestPortPair()
	testSub := fmt.Sprintf("10.250.%d", 10+int(seq%200))
	testUnit := fmt.Sprintf("mcontrol-tun-%d", testID)
	testIf := fmt.Sprintf("mctun%d", testID)
	testSit := fmt.Sprintf("sit_%s", testIf)
	testTag := fmt.Sprintf("mc_tun_%d", testID)
	ptTag := fmt.Sprintf("mc_pt_%d", testID)
	sinkPidFile := fmt.Sprintf("/tmp/mc-ptsink-%d-%d.pid", testID, seq)
	baseT, _ := splitTransportIPMode(trans)
	isMPKernel := eng == "mpulse" && mpulseIsKernelTransport(baseT)
	isBPIface := eng == "backpack" && normalizeBackPackTransport(baseT).HasIface
	isEZTun := eng == "eztunnel" && normalizeEZTunnelTransport(baseT).IsTun
	testTok := "mctest" + randTunnelToken()[:10]
	mpIface := ""
	if isMPKernel {
		mpIface = mpulseIfaceName(testTok, testID, baseT)
		testIf = mpIface
	} else if isBPIface {
		testIf = backpackIfaceName(testID, baseT)
	} else if isEZTun {
		testIf = eztunnelIfaceName(testID, baseT)
	}

	cleanupSide := fmt.Sprintf(`if [ -f %s ]; then
  _spid=$(cat %s 2>/dev/null | tr -dc '0-9')
  if [ -n "$_spid" ] && [ "$_spid" -gt 1 ] && tr '\0' ' ' < "/proc/$_spid/cmdline" 2>/dev/null | grep -qi python; then
    kill -9 "$_spid" 2>/dev/null || true
  fi
  rm -f %s
fi
systemctl stop %s.service 2>/dev/null || true
systemctl kill -s SIGKILL %s.service 2>/dev/null || true
[ -x /etc/mcontrol/tunnels/%s-stop.sh ] && /etc/mcontrol/tunnels/%s-stop.sh 2>/dev/null || true
rm -f /etc/systemd/system/%s.service /etc/mcontrol/tunnels/%s[._-]* /run/backpack/%s.bp.sock /run/mcontrol-ez-%d.sock 2>/dev/null || true
systemctl reset-failed %s.service 2>/dev/null || true
ip link del %s 2>/dev/null || true
ip tunnel del %s 2>/dev/null || true
ip link del %s 2>/dev/null || true
ip tunnel del %s 2>/dev/null || true
ip link del mcvip%d 2>/dev/null || true
ip -6 tunnel del %s 2>/dev/null || true
(
  flock -w 3 200 2>/dev/null || true
  for tbl in nat raw mangle filter; do
    for ipt in iptables ip6tables; do
      command -v "$ipt" >/dev/null 2>&1 || continue
      if "$ipt"-save -t "$tbl" 2>/dev/null | grep -qE "(%s|%s)([^0-9]|$)"; then
        "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE "(%s|%s)([^0-9]|$)" | "$ipt"-restore -c -w 2 -T "$tbl" 2>/dev/null || "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE "(%s|%s)([^0-9]|$)" | "$ipt"-restore -c -w 2 2>/dev/null || true
      fi
      if [ -n "%s" ] && "$ipt"-save -t "$tbl" 2>/dev/null | grep -q "mpulse_%s"; then
        "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -v "mpulse_%s" | "$ipt"-restore -c -w 2 -T "$tbl" 2>/dev/null || "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -v "mpulse_%s" | "$ipt"-restore -c -w 2 2>/dev/null || true
      fi
    done
  done
) 200>/run/mc-pt-ipt.lock`,
		sinkPidFile, sinkPidFile, sinkPidFile, testUnit, testUnit, testUnit, testUnit, testUnit, testUnit, testUnit, testID, testUnit, testIf, testIf, testSit, testSit, testID, testIf, testTag, ptTag, testTag, ptTag, testTag, ptTag, mpIface, mpIface, mpIface, mpIface)

	cleanupNow := func() {
		go func() {
			var cwg sync.WaitGroup
			cwg.Add(2)
			go func() { defer cwg.Done(); _ = h.runOnServer(iranSrv, cleanupSide, 25*time.Second) }()
			go func() { defer cwg.Done(); _ = h.runOnServer(forSrv, cleanupSide, 25*time.Second) }()
			cwg.Wait()
		}()
	}

	testExtra := ""
	if strings.TrimSpace(req.IranIPOverride) != "" || strings.TrimSpace(req.ForeignIPOverride) != "" {
		if eb, merr := json.Marshal(backhaulExtraOpts{
			IranIPOverride:    strings.TrimSpace(req.IranIPOverride),
			ForeignIPOverride: strings.TrimSpace(req.ForeignIPOverride),
		}); merr == nil {
			testExtra = string(eb)
		}
	}

	isKernel := eng == "gre" || eng == "ip6gre" || eng == "ipip" || eng == "vxlan" || isMPKernel || isBPIface || isEZTun
	isUDPOnly := (eng == "backhaul" && baseT == "udp") ||
		(eng == "backpack" && backpackIsUDPOnly(baseT)) ||
		(eng == "mpulse" && (mpulseIsUDPOnly(baseT) || normalizeMPulseTransport(baseT).Transport == "udp-game" || normalizeMPulseTransport(baseT).Transport == "pulse-udp" || normalizeMPulseTransport(baseT).Transport == "pulse-kcp" || normalizeMPulseTransport(baseT).Transport == "pulse-kcpmux"))

	preStopTestUnit := fmt.Sprintf("systemctl stop %s.service 2>/dev/null || true\nsystemctl kill -s SIGKILL %s.service 2>/dev/null || true\n", testUnit, testUnit)

	buildAndDeploy := func() (sshclient.Result, sshclient.Result) {
		testTun := &db.Tunnel{
			ID:              testID,
			Name:            "proto-test-" + eng,
			Engine:          eng,
			Transport:       trans,
			IranServerID:    effIranID,
			ForeignServerID: effForID,
			TunnelPort:      ctrlPort,
			Token:           testTok,
			Ports:           strconv.Itoa(dataPort),
			Forwarder:       "iptables",
			Subnet:          testSub,
			LBMode:          "none",
			ExtraJSON:       testExtra,
		}

		iranCmd, forCmd := buildTunnelDeployScripts(testTun, iranSrv, forSrv, []int{dataPort}, h.panelInstanceID())
		// Speed up ephemeral test deploy: skip `systemctl enable`, redundant sysctl/mangle rewrite, shorten sleep, and isolate lock from production /run/mc-ipt.lock
		fastEphemDeploy := func(s string) string {
			s = strings.ReplaceAll(s, "systemctl enable "+testUnit+".service", "true")
			s = strings.ReplaceAll(s, tunnelKernelSysctlTuning, "true")
			s = strings.ReplaceAll(s, "sleep 1.4", "sleep 0.45")
			s = strings.ReplaceAll(s, "sleep 1.6", "sleep 0.6")
			s = strings.ReplaceAll(s, "flock -w 10 200", "flock -w 3 200")
			s = strings.ReplaceAll(s, "200>/run/mc-ipt.lock", "200>/run/mc-pt-ipt.lock")
			return preStopTestUnit + s
		}
		iranCmd = fastEphemDeploy(iranCmd)
		forCmd = fastEphemDeploy(forCmd)

		openTestPort := fmt.Sprintf(`for _p in %d %d; do
  iptables -w 2 -I INPUT -p tcp --dport "$_p" -m comment --comment %s -j ACCEPT 2>/dev/null || true
  iptables -w 2 -I INPUT -p udp --dport "$_p" -m comment --comment %s -j ACCEPT 2>/dev/null || true
  ip6tables -w 2 -I INPUT -p tcp --dport "$_p" -m comment --comment %s -j ACCEPT 2>/dev/null || true
  ip6tables -w 2 -I INPUT -p udp --dport "$_p" -m comment --comment %s -j ACCEPT 2>/dev/null || true
done
`, ctrlPort, dataPort, sshclient.ShQuote(ptTag), sshclient.ShQuote(ptTag), sshclient.ShQuote(ptTag), sshclient.ShQuote(ptTag))

		// Embed the detached Foreign dual-stack sink directly inside forCmd (single-quoted Python, all 3 FDs closed).
		// Supports 'P' (fast ping), 'D' (1.8s Foreign -> Iran download speed stream), and 'S' (legacy upload sink).
		var sinkLaunch string
		if isUDPOnly {
			sinkLaunch = fmt.Sprintf(`
if command -v python3 >/dev/null 2>&1; then
  setsid python3 -c '
import socket, time
try:
  s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
  s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind(("::", %d))
except Exception:
  s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind(("0.0.0.0", %d))
s.settimeout(1.0)
end = time.time() + 65.0
rx = 0
while time.time() < end:
  try:
    d, addr = s.recvfrom(2048)
    if d == b"PING":
      s.sendto(b"OK", addr)
    elif d == b"DONE":
      s.sendto("RX={}".format(rx).encode(), addr)
      break
    elif d:
      rx += len(d)
  except socket.timeout:
    continue
  except Exception:
    break
s.close()
' </dev/null >/dev/null 2>&1 &
  echo $! > %s
fi`, dataPort, dataPort, sinkPidFile)
		} else {
			sinkLaunch = fmt.Sprintf(`
if command -v python3 >/dev/null 2>&1; then
  setsid python3 -c '
import socket, threading, time
try:
  s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
  s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind(("::", %d))
except Exception:
  s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind(("0.0.0.0", %d))
s.listen(64)
s.settimeout(1.0)
end = time.time() + 65.0
buf = b"M" * 65536
def handle_c(c):
  try:
    c.settimeout(6.0)
    try:
      c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
      c.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1048576)
    except Exception:
      pass
    cmd = c.recv(1)
    if cmd == b"P":
      c.sendall(b"OK")
    elif cmd == b"D":
      t0 = time.time()
      while time.time() - t0 < 4.8:
        try:
          c.sendall(buf)
        except Exception:
          break
    elif cmd == b"S":
      while c.recv(262144):
        pass
  except Exception:
    pass
  finally:
    try: c.close()
    except Exception: pass
while time.time() < end:
  try:
    c, _ = s.accept()
    threading.Thread(target=handle_c, args=(c,), daemon=True).start()
  except socket.timeout:
    continue
  except Exception:
    continue
s.close()
' </dev/null >/dev/null 2>&1 &
  echo $! > %s
fi`, dataPort, dataPort, sinkPidFile)
		}

		iranCmd = openTestPort + iranCmd
		forCmd = openTestPort + sinkLaunch + "\n" + forCmd

		var rI, rF sshclient.Result
		if tunnelBaseNeedsForeignFirst(eng, trans) {
			// Direct Iran -> Foreign tunnels: start Foreign listener FIRST to avoid handshake race
			rF = h.runOnServer(forSrv, forCmd, 16*time.Second)
			if rF.Err == nil {
				rI = h.runOnServer(iranSrv, iranCmd, 16*time.Second)
			}
		} else if tunnelBaseNeedsIranFirst(eng, trans) {
			// Reverse userspace tunnels: start Iran listener FIRST so Foreign dialer connects cleanly on first try
			rI = h.runOnServer(iranSrv, iranCmd, 16*time.Second)
			if rI.Err == nil {
				rF = h.runOnServer(forSrv, forCmd, 16*time.Second)
			}
		} else {
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); rI = h.runOnServer(iranSrv, iranCmd, 16*time.Second) }()
			go func() { defer wg.Done(); rF = h.runOnServer(forSrv, forCmd, 16*time.Second) }()
			wg.Wait()
		}
		return rI, rF
	}

	rI, rF := buildAndDeploy()
	// Transparent 1-time retry on rare port bind race ("address already in use") with a fresh free port pair.
	if rI.Err != nil || rF.Err != nil {
		combErr := strings.ToLower(rI.Output + " " + rF.Output)
		if rI.Err != nil {
			combErr += " " + strings.ToLower(rI.Err.Error())
		}
		if rF.Err != nil {
			combErr += " " + strings.ToLower(rF.Err.Error())
		}
		if strings.Contains(combErr, "address already in use") {
			var rwg sync.WaitGroup
			rwg.Add(2)
			go func() { defer rwg.Done(); _ = h.runOnServer(iranSrv, cleanupSide, 15*time.Second) }()
			go func() { defer rwg.Done(); _ = h.runOnServer(forSrv, cleanupSide, 15*time.Second) }()
			rwg.Wait()
			ctrlPort, dataPort = pickFreeTestPortPair(ctrlPort, dataPort)
			rI, rF = buildAndDeploy()
		}
	}

	if rI.Err != nil || rF.Err != nil {
		cleanupNow()
		var errs []string
		if rI.Err != nil {
			errs = append(errs, formatTunnelSideErr("Iran", rI))
		}
		if rF.Err != nil {
			errs = append(errs, formatTunnelSideErr("Foreign", rF))
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "stage": "deploy", "error": strings.Join(errs, " | ")})
		return
	}

	mpDiagErr := func(fallback string) string {
		if eng != "mpulse" {
			return fallback
		}
		sp := mpulseStatsPort(testID)
		uSvc := testUnit + ".service"
		var stIr, stFr, jIr, jFr sshclient.Result
		var dwg sync.WaitGroup
		dwg.Add(2)
		go func() {
			defer dwg.Done()
			stIr = h.runOnServer(iranSrv, fmt.Sprintf("curl -fsS --max-time 1.5 http://127.0.0.1:%d/stats 2>/dev/null || true", sp), 3*time.Second)
			jIr = h.runOnServer(iranSrv, fmt.Sprintf("journalctl -u %s -n 6 --no-pager -o cat 2>/dev/null || true", uSvc), 3*time.Second)
		}()
		go func() {
			defer dwg.Done()
			stFr = h.runOnServer(forSrv, fmt.Sprintf("curl -fsS --max-time 1.5 http://127.0.0.1:%d/stats 2>/dev/null || true", sp), 3*time.Second)
			jFr = h.runOnServer(forSrv, fmt.Sprintf("journalctl -u %s -n 6 --no-pager -o cat 2>/dev/null || true", uSvc), 3*time.Second)
		}()
		dwg.Wait()
		getLE := func(raw string) string {
			var m struct {
				LastError string `json:"last_error"`
			}
			if json.Unmarshal([]byte(strings.TrimSpace(raw)), &m) == nil {
				return strings.TrimSpace(m.LastError)
			}
			return ""
		}
		hasErr := func(s string) bool {
			l := strings.ToLower(s)
			return strings.Contains(l, "error") || strings.Contains(l, "failed") || strings.Contains(l, "refused") || strings.Contains(l, "denied") || strings.Contains(l, "unauthorized") || strings.Contains(l, "invalid") || strings.Contains(l, "panic") || strings.Contains(l, "timeout")
		}
		if le := getLE(stFr.Output); le != "" {
			return "Foreign MPulse: " + le
		}
		if le := getLE(stIr.Output); le != "" {
			return "Iran MPulse: " + le
		}
		if dFr := cleanSmartSideErr("Foreign", jFr); hasErr(dFr) {
			return dFr
		}
		if dIr := cleanSmartSideErr("Iran", jIr); hasErr(dIr) {
			return dIr
		}
		if strings.Contains(stIr.Output, `"active_lanes":0`) {
			return fmt.Sprintf("MPulse started on both nodes, but peer did not connect on port %d (check firewall/ACL, guard key match, or clock skew)", ctrlPort)
		}
		return fallback
	}

	avgStr, okHost, peerIP := "", "", testSub+".2"
	if isMPKernel {
		peerIP = mpulseFirstExitVIP(testTok, testID)
	} else if isBPIface {
		_, peerIP = backpackTunnelIPs(testID, normalizeBackPackTransport(baseT).Mode)
	} else if isEZTun {
		_, peerIP = eztunnelTunIPs(testID)
	}
	if isKernel {
		time.Sleep(350 * time.Millisecond)
		pingCmd := fmt.Sprintf(`RES=$(ping -4 -c 2 -i 0.15 -W 1 %s 2>&1 || true)
AVG=$(printf '%%s\n' "$RES" | awk -F'/' '/min\/avg\/max/{print $5; exit}')
[ -z "$AVG" ] && AVG=$(printf '%%s\n' "$RES" | sed -n 's/.*time=\([0-9.]*\).*/\1/p' | head -n1)
if [ -z "$AVG" ]; then
  RES=$(ping -4 -I %s -c 2 -i 0.15 -W 1 %s 2>&1 || true)
  AVG=$(printf '%%s\n' "$RES" | awk -F'/' '/min\/avg\/max/{print $5; exit}')
  [ -z "$AVG" ] && AVG=$(printf '%%s\n' "$RES" | sed -n 's/.*time=\([0-9.]*\).*/\1/p' | head -n1)
fi
echo "AVG=${AVG:-FAIL}"`, sshclient.ShQuote(peerIP), testIf, sshclient.ShQuote(peerIP))
		pRes := h.runOnServer(iranSrv, pingCmd, 7*time.Second)
		for _, ln := range strings.Split(pRes.Output, "\n") {
			if strings.HasPrefix(strings.TrimSpace(ln), "AVG=") {
				avgStr = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ln), "AVG="))
			}
		}
		if avgStr == "" || avgStr == "FAIL" {
			cleanupNow()
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":    false,
				"stage": "ping",
				"error": fmt.Sprintf("Kernel tunnel (%s) started, but ping to peer %s failed (blocked or firewall drop).", strings.ToUpper(eng), peerIP),
			})
			return
		}
	} else if isUDPOnly {
		time.Sleep(450 * time.Millisecond)
		udpPing := fmt.Sprintf(`python3 -c '
import socket, time
rtts = []
ok_h = ""
for h, fam in (("127.0.0.1", socket.AF_INET), ("::1", socket.AF_INET6)):
  if rtts:
    break
  for _ in range(2):
    try:
      s = socket.socket(fam, socket.SOCK_DGRAM)
      s.settimeout(1.5)
      t0 = time.time()
      s.sendto(b"PING", (h, %d))
      d, _ = s.recvfrom(64)
      dt = (time.time() - t0) * 1000.0
      s.close()
      if d:
        rtts.append(dt)
        ok_h = h
    except Exception:
      pass
    time.sleep(0.08)
print("AVG={:.1f}|HOST={}".format(sum(rtts)/len(rtts), ok_h) if rtts else "AVG=FAIL")
' 2>&1`, dataPort)
		pRes := h.runOnServer(iranSrv, udpPing, 7*time.Second)
		for _, ln := range strings.Split(pRes.Output, "\n") {
			ln = strings.TrimSpace(ln)
			if strings.HasPrefix(ln, "AVG=") {
				ps := strings.Split(ln, "|")
				avgStr = strings.TrimSpace(strings.TrimPrefix(ps[0], "AVG="))
				if len(ps) > 1 && strings.HasPrefix(ps[1], "HOST=") {
					okHost = strings.TrimSpace(strings.TrimPrefix(ps[1], "HOST="))
				}
			}
		}
		if avgStr == "" || avgStr == "FAIL" {
			diag := mpDiagErr(fmt.Sprintf("Protocol %s (%s) failed fast UDP ping check.", strings.ToUpper(eng), strings.ToUpper(baseT)))
			cleanupNow()
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "stage": "ping", "error": diag})
			return
		}
	} else {
		time.Sleep(450 * time.Millisecond)
		primaryHost, fallbackHost := "127.0.0.1", "::1"
		if ipMode == "v6" || ipMode == "v64" || ipMode == "6to6" {
			primaryHost, fallbackHost = "::1", "127.0.0.1"
		}
		pingCmd := fmt.Sprintf(`if command -v python3 >/dev/null 2>&1; then
  python3 -c '
import socket, time
rtts = []
ok_h = ""
for h in ("%s", "%s"):
  if ok_h:
    break
  for att in range(3):
    try:
      t0 = time.time()
      s = socket.create_connection((h, %d), 1.2)
      s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
      s.settimeout(1.2)
      s.sendall(b"P")
      d = s.recv(4)
      dt = (time.time() - t0) * 1000.0
      s.close()
      if d:
        rtts.append(dt)
        ok_h = h
        break
    except Exception:
      if att < 2:
        time.sleep(0.25)
if ok_h:
  for _ in range(2):
    try:
      t0 = time.time()
      s = socket.create_connection((ok_h, %d), 1.8)
      s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
      s.settimeout(1.8)
      s.sendall(b"P")
      d = s.recv(4)
      dt = (time.time() - t0) * 1000.0
      s.close()
      if d:
        rtts.append(dt)
    except Exception:
      pass
print("AVG={:.1f}|HOST={}".format(sum(rtts)/len(rtts), ok_h) if rtts else "AVG=FAIL")
' 2>&1
else
  EST=$(ss -Htn state established "( sport = :%d or dport = :%d )" 2>/dev/null | wc -l | tr -d '[:space:]')
  if [ "${EST:-0}" -gt 0 ] 2>/dev/null; then
    RTT=$(ss -Hti state established "( sport = :%d or dport = :%d )" 2>/dev/null | sed -nE 's/.*rtt:([0-9.]+).*/\1/p' | head -n1)
    echo "AVG=${RTT:-10.0}|HOST=%s"
  else
    echo "AVG=FAIL"
  fi
fi`, primaryHost, fallbackHost, dataPort, dataPort, ctrlPort, ctrlPort, ctrlPort, ctrlPort, primaryHost)
		pRes := h.runOnServer(iranSrv, pingCmd, 12*time.Second)
		for _, ln := range strings.Split(pRes.Output, "\n") {
			ln = strings.TrimSpace(ln)
			if strings.HasPrefix(ln, "AVG=") {
				ps := strings.Split(ln, "|")
				avgStr = strings.TrimSpace(strings.TrimPrefix(ps[0], "AVG="))
				if len(ps) > 1 && strings.HasPrefix(ps[1], "HOST=") {
					okHost = strings.TrimSpace(strings.TrimPrefix(ps[1], "HOST="))
				}
			}
		}
		if (avgStr == "" || avgStr == "FAIL") && eng != "paqet" && eng != "mpulse" && eng != "wattun" && eng != "backpack" && eng != "eztunnel" {
			estCheck := fmt.Sprintf(`EST=$(ss -Htn state established "( sport = :%d or dport = :%d )" 2>/dev/null | wc -l | tr -d '[:space:]')
RTT=$(ss -Hti state established "( sport = :%d or dport = :%d )" 2>/dev/null | sed -nE 's/.*rtt:([0-9.]+).*/\1/p' | head -n1)
echo "EST=${EST:-0}|RTT=${RTT:-}"`, ctrlPort, ctrlPort, ctrlPort, ctrlPort)
			er := h.runOnServer(iranSrv, estCheck, 4*time.Second)
			for _, ln := range strings.Split(er.Output, "\n") {
				if strings.HasPrefix(ln, "EST=") {
					ps := strings.Split(ln, "|")
					estN, _ := strconv.Atoi(strings.TrimPrefix(ps[0], "EST="))
					if estN > 0 {
						rttS := ""
						if len(ps) > 1 {
							rttS = strings.TrimSpace(strings.TrimPrefix(ps[1], "RTT="))
						}
						if rttS != "" {
							avgStr = rttS
						} else {
							avgStr = "OK"
						}
						okHost = primaryHost
					}
				}
			}
		}
		if avgStr == "" || avgStr == "FAIL" {
			diag := mpDiagErr(fmt.Sprintf("Protocol %s (%s) failed fast ping check (handshake failed or test port blocked).", strings.ToUpper(eng), strings.ToUpper(trans)))
			cleanupNow()
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":    false,
				"stage": "ping",
				"error": diag,
			})
			return
		}
	}

	msLbl := fmtPing(avgStr)
	// If caller requested 2-phase mode (phase == "ping"), save warm session with 25s auto-cleanup and return Ping IMMEDIATELY!
	if phase == "ping" {
		sid := fmt.Sprintf("pt-%d-%d", id, time.Now().UnixNano())
		sess := &protoTestSession{
			iranSrv:     iranSrv,
			forSrv:      forSrv,
			eng:         eng,
			baseT:       baseT,
			isKernel:    isKernel,
			dataPort:    dataPort,
			okHost:      okHost,
			peerIP:      peerIP,
			cleanupSide: cleanupSide,
		}
		sess.timer = time.AfterFunc(25*time.Second, func() { h.cleanupProtoSession(sid, sess) })
		h.protoTestMu.Lock()
		if h.protoTestSess == nil {
			h.protoTestSess = map[string]*protoTestSession{}
		}
		h.protoTestSess[sid] = sess
		h.protoTestMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"stage":      "ping",
			"ping_ms":    msLbl,
			"session_id": sid,
		})
		return
	}

	// Legacy single-request mode fallback
	cleanupNow()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"stage":   "ping",
		"ping_ms": msLbl,
	})
}

// handleTunnelTrafficReset resets the displayed transferred traffic counter for a tunnel
// by persisting the current RX/TX byte baseline in extra_json (zero downtime, survives restarts).
func (h *Handler) handleTunnelTrafficReset(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	tun, err := h.store.GetTunnel(id)
	if err != nil {
		fail(w, http.StatusNotFound, "tunnel not found")
		return
	}
	h.tunTrafficMu.Lock()
	smp, has := h.tunTrafficCache[id]
	if has && time.Since(smp.at) > 45*time.Second {
		has = false
	}
	h.tunTrafficMu.Unlock()
	if !has {
		if tt, okTT := h.store.GetTunnelTraffic(id); okTT && tt.UpdatedAt > 0 {
			smp = tunTrafficSample{rx: tt.LastRawRx, tx: tt.LastRawTx, at: time.Unix(tt.UpdatedAt, 0), source: tt.Source}
			has = true
		}
	}

	if !has && tun.IranServerID > 0 {
		if iranSrv, e1 := h.store.GetServerWithSecret(tun.IranServerID); e1 == nil && iranSrv != nil {
			isKernel := tun.Engine == "gre" || tun.Engine == "ip6gre" || tun.Engine == "ipip" || tun.Engine == "vxlan"
			isMPK := tun.Engine == "mpulse" && mpulseIsKernelTransport(tun.Transport)
			var qCmd string
			if isKernel || isMPK {
				ifName := fmt.Sprintf("mctun%d", tun.ID)
				if isMPK {
					ifName = mpulseIfaceName(tun.Token, tun.ID, tun.Transport)
				}
				qCmd = fmt.Sprintf(`DEV=%s; RX=0; TX=0
if [ -r "/sys/class/net/$DEV/statistics/rx_bytes" ]; then
  RX=$(cat "/sys/class/net/$DEV/statistics/rx_bytes" 2>/dev/null || echo 0)
  TX=$(cat "/sys/class/net/$DEV/statistics/tx_bytes" 2>/dev/null || echo 0)
fi
echo "CUR|${RX:-0}|${TX:-0}|nic:${DEV}"`, sshclient.ShQuote(ifName))
			} else {
				tcPref := 20000 + int(tun.ID%40000)
				qCmd = fmt.Sprintf(`NIC=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
RX=0; TX=0; SRC=""
if [ -n "$NIC" ] && command -v tc >/dev/null 2>&1; then
  RX=$(tc -s filter show dev "$NIC" ingress pref %d 2>/dev/null | awk '/Sent [0-9]+ bytes/{for(i=1;i<=NF;i++) if($i=="Sent"){s+=$(i+1)+0;f=1;break}} END{if(f) printf "%%.0f",s+0; else print "-1"}')
  TX=$(tc -s filter show dev "$NIC" egress pref %d 2>/dev/null | awk '/Sent [0-9]+ bytes/{for(i=1;i<=NF;i++) if($i=="Sent"){s+=$(i+1)+0;f=1;break}} END{if(f) printf "%%.0f",s+0; else print "-1"}')
  if [ "$RX" != "-1" ] && [ "$TX" != "-1" ]; then SRC="nic:${NIC}"; else RX=0; TX=0; fi
fi
echo "CUR|${RX:-0}|${TX:-0}|${SRC}"`, tcPref, tcPref)
			}
			qRes := h.runOnServer(iranSrv, qCmd, 8*time.Second)
			for _, ln := range strings.Split(qRes.Output, "\n") {
				ln = strings.TrimSpace(ln)
				if strings.HasPrefix(ln, "CUR|") {
					ps := strings.Split(ln, "|")
					if len(ps) >= 3 {
						rxV, _ := strconv.ParseUint(strings.TrimSpace(ps[1]), 10, 64)
						txV, _ := strconv.ParseUint(strings.TrimSpace(ps[2]), 10, 64)
						srcV := ""
						if len(ps) >= 4 {
							srcV = strings.TrimSpace(ps[3])
						}
						smp = tunTrafficSample{rx: rxV, tx: txV, at: time.Now(), source: srcV}
						has = true
						h.tunTrafficMu.Lock()
						h.tunTrafficCache[id] = smp
						h.tunTrafficMu.Unlock()
					}
				}
			}
		}
	}

	// Reset persistent monotonic accumulator to 0 anchored at current raw NIC counters (zero cliff-drop!)
	_ = h.store.UpsertTunnelTraffic(db.TunnelTraffic{
		TunnelID:  id,
		AccRx:     0,
		AccTx:     0,
		LastRawRx: smp.rx,
		LastRawTx: smp.tx,
		Source:    smp.source,
		UpdatedAt: time.Now().Unix(),
	})

	// Clear legacy TrafficRxBase/TrafficTxBase without stripping non-Backhaul keys from extra_json
	if strings.TrimSpace(tun.ExtraJSON) != "" {
		rawMap := map[string]any{}
		if json.Unmarshal([]byte(tun.ExtraJSON), &rawMap) == nil {
			delete(rawMap, "traffic_rx_base")
			delete(rawMap, "traffic_tx_base")
			if b, mErr := json.Marshal(rawMap); mErr == nil {
				tun.ExtraJSON = string(b)
				_ = h.store.UpdateTunnelFull(tun)
			}
		}
	}

	// Immediately reflect 0 B in tunLiveCache so ?cached=1 never flashes stale pre-reset bytes
	h.tunLiveCacheMu.Lock()
	if cur, okC := h.tunLiveCache[id]; okC {
		cur.RxTotal = "0 B"
		cur.TxTotal = "0 B"
		cur.TotalTraffic = "0 B"
		cur.RxRate = "0 B/s"
		cur.TxRate = "0 B/s"
		cur.RxBps = 0
		cur.TxBps = 0
		h.tunLiveCache[id] = cur
	}
	h.tunLiveCacheMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"rx_total":      "0 B",
		"tx_total":      "0 B",
		"total_traffic": "0 B",
		"message":       "Tunnel traffic counter reset to 0 B",
	})
}

func (h *Handler) handleListTunnels(w http.ResponseWriter, r *http.Request) {
	list, err := h.store.ListTunnels()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	for i := range list {
		eng := list[i].Engine
		if (eng == "gre" || eng == "ip6gre" || eng == "ipip" || eng == "vxlan") && strings.TrimSpace(list[i].Subnet) == "" {
			list[i].Subnet = fmt.Sprintf("10.10.%d", (list[i].ID%240)+10)
		}
	}
	if isRestrictedRole(r.Header.Get("X-MC-User")) {
		for i := range list {
			list[i].Token = ""
			list[i].ExtraJSON = scrubJSON(list[i].ExtraJSON)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "tunnels": list})
}

// probeServerGlobalIPv6 enables IPv6 + dual-stack (bindv6only=0) and ALWAYS verifies a live routable global IPv6 address (never trusting stale DB cache).
// It only returns a STABLE global-unicast address: temporary/privacy, deprecated, tentative,
// ULA (fc00::/7) and link-local addresses are rejected - a peer can not reliably dial those
// (they change/expire or are not routable), which showed up as "connection refused"/timeouts on IPv6.
func (h *Handler) probeServerGlobalIPv6(srv *db.Server) string {
	if srv == nil {
		return ""
	}
	cmd := `sysctl -w net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv6.conf.all.forwarding=1 net.ipv6.bindv6only=0 >/dev/null 2>&1 || true
bad_v6() {
  case "$1" in
    ""|[Ff][CcDd]*|[Ff][Ee]80*|::1) return 0 ;;
  esac
  ip -6 -o addr show 2>/dev/null | grep -F "$1/" | grep -qE 'temporary|deprecated|tentative|dadfailed' && return 0
  return 1
}
V6=$(ip -6 route get 2606:4700:4700::1111 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}')
if bad_v6 "$V6"; then V6=""; fi
if [ -z "$V6" ] && ip -6 route show default 2>/dev/null | grep -q .; then
  for a in $(ip -6 -o addr show scope global 2>/dev/null | grep -vE 'temporary|deprecated|tentative|dadfailed' | awk '{split($4,x,"/"); print x[1]}'); do
    if ! bad_v6 "$a"; then V6="$a"; break; fi
  done
fi
echo "$V6"`
	res := h.runOnServer(srv, cmd, 10*time.Second)
	for _, ln := range strings.Split(res.Output, "\n") {
		cand := strings.TrimSpace(ln)
		if cand != "" && strings.Contains(cand, ":") && !strings.HasPrefix(strings.ToLower(cand), "fe80:") && cand != "::1" && net.ParseIP(cand) != nil {
			return cand
		}
	}
	return ""
}

// checkReservedManagementPorts blocks tunnel control or forwarded ports that collide
// with SSH or MControl Peer Agent ports on either the Iran or Foreign server.
func checkReservedManagementPorts(iranSrv, forSrv *db.Server, tunnelPort int, portList []int) string {
	var hits []string
	checkOne := func(side string, srv *db.Server) {
		if srv == nil {
			return
		}
		sshP := srv.Port
		if sshP <= 0 {
			sshP = 22
		}
		agentP := srv.AgentPort
		if srv.AuthMode == "peer" && agentP <= 0 {
			agentP = 2054
		}
		seen := map[int]bool{}
		if tunnelPort > 0 {
			if tunnelPort == sshP {
				hits = append(hits, fmt.Sprintf("tunnel port %d conflicts with %s SSH port", tunnelPort, side))
			} else if agentP > 0 && tunnelPort == agentP {
				hits = append(hits, fmt.Sprintf("tunnel port %d conflicts with %s MControl Peer Agent port", tunnelPort, side))
			}
		}
		for _, p := range portList {
			if seen[p] {
				continue
			}
			seen[p] = true
			if p == sshP {
				hits = append(hits, fmt.Sprintf("port %d conflicts with %s SSH port", p, side))
			} else if agentP > 0 && p == agentP {
				hits = append(hits, fmt.Sprintf("port %d conflicts with %s MControl Peer Agent port", p, side))
			}
		}
	}
	checkOne("Iran", iranSrv)
	checkOne("Foreign", forSrv)
	if len(hits) > 0 {
		return "Protected management port conflict: " + strings.Join(hits, ", ")
	}
	return ""
}

func (h *Handler) handleCreateTunnel(w http.ResponseWriter, r *http.Request) {
	if h.isLicenseTunnelsCut() {
		fail(w, http.StatusPaymentRequired, "tunnels are currently cut by license administrator")
		return
	}
	if err := h.checkLicenseQuota("tunnels"); err != nil {
		fail(w, http.StatusPaymentRequired, err.Error())
		return
	}
	var req struct {
		Name            string `json:"name"`
		Engine          string `json:"engine"`
		Transport       string `json:"transport"`
		IranServerID    int64  `json:"iran_server_id"`
		ForeignServerID int64  `json:"foreign_server_id"`
		TunnelPort      int    `json:"tunnel_port"`
		Token           string `json:"token"`
		Ports           string `json:"ports"`
		Forwarder       string `json:"forwarder"`
		IPMode           string `json:"ip_mode"` // v4 | v6 | 6to4 | 6to6
		IranIPVer        string `json:"iran_ip_ver"`
		ForeignIPVer     string `json:"foreign_ip_ver"`
		Underlay         string `json:"underlay"`           // "" | "ip" | "gre" | "vxlan"
		UnderlayTunnelID int64  `json:"underlay_tunnel_id"` // 0 = auto-create, >0 = existing GRE/VXLAN tunnel ID
		Subnet           string `json:"subnet"`
		VIPTargets        string            `json:"vip_targets"`
		VIPPortMap        map[string]string `json:"vip_port_map"`
		IranIPOverride    string            `json:"iran_ip_override"`
		ForeignIPOverride string            `json:"foreign_ip_override"`
		LBMode           string            `json:"lb_mode"` // none | port_split | roundrobin | random | lowest_ping | lightest | least_traffic
		// Backhaul v0.9.3 advanced tuning & Anti-DPI options
		Preset          string `json:"preset"`           // balanced | many_users | gaming | streaming | max_capacity
		SNI             string `json:"sni"`
		UTLSFingerprint string `json:"utls_fingerprint"`
		EdgeIP          string `json:"edge_ip"`
		TLSFragment     *bool  `json:"tls_fragment"`
		AggressivePool  bool   `json:"aggressive_pool"`
		FallbackAddr    string `json:"fallback_addr"`
		XHTTPPath       string `json:"xhttp_path"`
		XHTTPHost       string `json:"xhttp_host"`
		XHTTPMode       string `json:"xhttp_mode"`
		KCPMode         string `json:"kcp_mode"`
		KCPCrypt        string `json:"kcp_crypt"`
		KCPNoFEC        bool   `json:"kcp_nofec"`
		ObfsPadMax         int    `json:"obfs_pad_max"`
		RealityDest        string `json:"reality_dest"`
		RealityShortID     string `json:"reality_short_id"`
		RealitySecret      string `json:"reality_secret"`
		RealityServerNames string `json:"reality_server_names"`
		GRPCServiceName    string `json:"grpc_service_name"`
		GRPCAuthority      string `json:"grpc_authority"`
		ProxyProtocol      bool   `json:"proxy_protocol"`
		WSPath             string `json:"ws_path"`
		WSPlainHTTP        bool   `json:"ws_plain_http"`
		DNSDomain          string `json:"dns_domain"`
		KernelEncap   string `json:"kernel_encap"`    // "" | "fou"
		KernelIPsec   string `json:"kernel_ipsec"`    // "" | "aes-gcm-128" | "aes-gcm-256" | "chacha20"
		KernelEncrypt *bool  `json:"kernel_encrypt"`  // MPulse optional IPsec ESP for kernel modes (nil = false; opt-in only)
		ForwardMode   string `json:"forward_mode"`    // "nat" | "transparent"
		MTU           int    `json:"mtu"`             // 0 = auto (1420), or explicit 1280..1500
		RateLimitMbps int    `json:"rate_limit_mbps"` // 0 = unlimited, >0 = tc CAKE/TBF cap
		// Phase 3 Backhaul v1.0.0 options (Multi-Transport Failover, Game Mode)
		FailoverTransports string `json:"failover_transports"`
		FailoverRestoreSec int    `json:"failover_restore_sec"`
		GameMode           bool   `json:"game_mode"`
		GameCopies         int    `json:"game_copies"`
		GamePorts          string `json:"game_ports"`
		PortHopRange       string `json:"port_hop_range"`
		PortHopInterval    int    `json:"port_hop_interval"`
		WatReverse         bool   `json:"wat_reverse"`
		WatFakeSNI         string `json:"wat_fake_sni"`
		WatECH             string `json:"wat_ech"`
		WatFEC             string `json:"wat_fec"`
		WatUDPHop          int    `json:"wat_udp_hop"`
		WatBondMode        string `json:"wat_bond_mode"`
		// Paqet full engine options (behzadea12/Paqet-Tunnel-Manager v3.12.9 + hanselime/paqet compatible)
		PaqetMode         string `json:"paqet_mode"`
		PaqetBlock        string `json:"paqet_block"`
		PaqetConn         int    `json:"paqet_conn"`
		PaqetTCPBuf       int    `json:"paqet_tcpbuf"`
		PaqetUDPBuf       int    `json:"paqet_udpbuf"`
		PaqetLocalFlag    string `json:"paqet_local_flag"`
		PaqetRemoteFlag   string `json:"paqet_remote_flag"`
		PaqetFwdProto     string `json:"paqet_fwd_proto"`
		PaqetMTU          int    `json:"paqet_mtu"`
		PaqetRcvwnd       int    `json:"paqet_rcvwnd"`
		PaqetSndwnd       int    `json:"paqet_sndwnd"`
		PaqetDshard       int    `json:"paqet_dshard"`
		PaqetPshard       int    `json:"paqet_pshard"`
		PaqetSockbuf      int    `json:"paqet_sockbuf"`
		PaqetSmuxbuf      int    `json:"paqet_smuxbuf"`
		PaqetStreambuf    int    `json:"paqet_streambuf"`
		PaqetSmuxkalive   int    `json:"paqet_smuxkalive"`
		PaqetSmuxktimeout int    `json:"paqet_smuxktimeout"`
		PaqetNoDelay      *int   `json:"paqet_nodelay"`
		PaqetInterval     int    `json:"paqet_interval"`
		PaqetResend       *int   `json:"paqet_resend"`
		PaqetNoCongestion *int   `json:"paqet_nocongestion"`
		PaqetWDelay       *bool  `json:"paqet_wdelay"`
		PaqetAckNoDelay   *bool  `json:"paqet_acknodelay"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	var defPreset string
	req.Engine, defPreset = normalizeTunnelEngineAlias(req.Engine)
	if defPreset != "" && strings.TrimSpace(req.Preset) == "" {
		req.Preset = defPreset
	}
	req.Transport = strings.ToLower(strings.TrimSpace(req.Transport))
	if req.Engine == "backhaul" {
		if req.Transport == "reality" || req.Transport == "realitymux" || req.Transport == "quic" || req.Transport == "quicmux" || req.Transport == "obfs" || req.Transport == "obfsmux" || req.Transport == "grpc" || req.Transport == "grpcmux" || req.Transport == "failover" {
			if err := h.checkLicenseFeature("backhaul_pro"); err != nil {
				fail(w, http.StatusPaymentRequired, err.Error())
				return
			}
		}
	}
	if req.Name == "" {
		fail(w, http.StatusBadRequest, "tunnel name is required")
		return
	}
	if !safeLegacyName.MatchString(req.Name) {
		fail(w, http.StatusBadRequest, "tunnel name must be 1-64 chars: letters, numbers, dot, underscore, hyphen only")
		return
	}
	if req.IranServerID <= 0 || req.ForeignServerID <= 0 || req.IranServerID == req.ForeignServerID {
		fail(w, http.StatusBadRequest, "select two distinct servers (Iran & Foreign)")
		return
	}
	switch req.Engine {
	case "mpulse", "backpack", "eztunnel", "wattun", "backhaul", "rathole", "paqet", "gost", "gre", "ip6gre", "vxlan":
	default:
		fail(w, http.StatusBadRequest, "unsupported engine (mpulse, backpack, eztunnel, wattun, backhaul, rathole, paqet)")
		return
	}
	if req.TunnelPort <= 0 || req.TunnelPort > 65535 {
		req.TunnelPort = 3080
	}
	if req.Token == "" {
		req.Token = randTunnelToken()
	} else if !safeLegacyName.MatchString(req.Token) {
		fail(w, http.StatusBadRequest, "tunnel token must contain only letters, numbers, dot, underscore, hyphen")
		return
	}
	if req.Transport == "" {
		switch req.Engine {
		case "gost":
			req.Transport = "tls"
		case "wattun":
			req.Transport = "tcp"
		case "mpulse":
			req.Transport = "pulse-reality"
		case "backpack":
			req.Transport = "stealth"
		case "eztunnel":
			req.Transport = "reality"
		case "paqet":
			req.Transport = "fast"
		case "gre", "ip6gre", "ipip", "vxlan":
			req.Transport = "raw"
		default:
			req.Transport = "tcp"
		}
	}
	if req.IPMode == "dual" {
		req.IPMode = "v4"
	}
	if req.Engine == "mpulse" || req.Engine == "backpack" || req.Engine == "eztunnel" || req.Engine == "wattun" || req.Engine == "backhaul" || req.Engine == "rathole" || req.Engine == "paqet" || req.Engine == "gost" {
		irV6 := strings.EqualFold(strings.TrimSpace(req.IranIPVer), "v6")
		frV6 := strings.EqualFold(strings.TrimSpace(req.ForeignIPVer), "v6")
		if req.IPMode == "v64" {
			irV6, frV6 = true, false
		} else if req.IPMode == "v46" {
			irV6, frV6 = false, true
		} else if req.IPMode == "v6" && req.IranIPVer == "" && req.ForeignIPVer == "" {
			irV6, frV6 = true, true
		}
		switch {
		case irV6 && frV6:
			req.IPMode = "v6"
		case irV6 && !frV6:
			req.IPMode = "v64"
		case !irV6 && frV6:
			req.IPMode = "v46"
		default:
			req.IPMode = "v4"
		}
	}
	normPorts, portList, err := normalizePorts(req.Ports)
	if err != nil || len(portList) == 0 {
		fail(w, http.StatusBadRequest, "at least one valid forward port (1-65535) is required")
		return
	}
	if req.Engine == "gre" || req.Engine == "ip6gre" || req.Engine == "ipip" || req.Engine == "vxlan" {
		if req.Forwarder != "realm" {
			req.Forwarder = "iptables"
		}
	} else {
		req.Forwarder = "internal"
	}

	iranSrv, err := h.store.GetServerWithSecret(req.IranServerID)
	if err != nil {
		fail(w, http.StatusNotFound, "Iran server not found")
		return
	}
	forSrv, err := h.store.GetServerWithSecret(req.ForeignServerID)
	if err != nil {
		fail(w, http.StatusNotFound, "Foreign server not found")
		return
	}

	// Direct IP only (Over GRE / Over VXLAN carrier layering removed)
	req.Underlay = "ip"

	// Probe live global IPv6 if IPv6 or mixed 6<->4 mode is requested, and adapt gracefully when only one node has IPv6
	if req.IPMode == "dual" || req.IPMode == "v6" || req.IPMode == "v64" || req.IPMode == "v46" || req.IPMode == "6to6" || req.Engine == "ip6gre" {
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
		if req.Engine == "mpulse" || req.Engine == "backpack" || req.Engine == "eztunnel" || req.Engine == "wattun" || req.Engine == "backhaul" || req.Engine == "rathole" || req.Engine == "paqet" || req.Engine == "gost" {
			irHasV4 := isValidIPv4Addr(iranSrv.Host) || isPublicIPv4Addr(iranSrv.IPv4)
			frHasV4 := isValidIPv4Addr(forSrv.Host) || isPublicIPv4Addr(forSrv.IPv4)
			switch req.IPMode {
			case "v6":
				if v6I != "" && v6F == "" {
					if !irHasV4 || !frHasV4 {
						fail(w, http.StatusBadRequest, "IPv6-only Iran server cannot directly connect to an IPv4-only Foreign server (both need a shared IPv4 or IPv6 stack)")
						return
					}
					req.IPMode = "v64"
				} else if v6I == "" && v6F != "" {
					if !irHasV4 || !frHasV4 {
						fail(w, http.StatusBadRequest, "IPv4-only Iran server cannot directly connect to an IPv6-only Foreign server (both need a shared IPv4 or IPv6 stack)")
						return
					}
					req.IPMode = "v46"
				} else if v6I == "" && v6F == "" {
					fail(w, http.StatusBadRequest, "Neither Iran nor Foreign server has a global IPv6 address")
					return
				}
			case "v64":
				if !irHasV4 || !frHasV4 {
					fail(w, http.StatusBadRequest, "Iran IPv6 <-> Foreign IPv4 requires both servers to have IPv4 for the tunnel carrier (an IPv6-only node cannot reach an IPv4-only node directly)")
					return
				}
				if v6I == "" {
					req.IPMode = "v4"
				}
			case "v46":
				if !irHasV4 || !frHasV4 {
					fail(w, http.StatusBadRequest, "Iran IPv4 <-> Foreign IPv6 requires both servers to have IPv4 for the tunnel carrier (an IPv4-only node cannot reach an IPv6-only node directly)")
					return
				}
				if v6F == "" {
					req.IPMode = "v4"
				}
			}
		}
	}
	if req.Engine == "mpulse" {
		if mpSp := normalizeMPulseTransport(req.Transport); mpSp.Force6to4 {
			req.Transport = "pulse-l3"
			req.IPMode = "6to4"
		}
	}
	if req.IPMode == "dual" || req.IPMode == "v6" || req.IPMode == "v64" || req.IPMode == "v46" || req.IPMode == "6to4" || req.IPMode == "6to6" {
		if !strings.Contains(req.Transport, "@") {
			req.Transport = req.Transport + "@" + req.IPMode
		}
	}

	if req.Engine == "backhaul" {
		baseT, suffix := splitTransportIPMode(req.Transport)
		if baseT == "tcp+tls" {
			baseT = "tls"
			if suffix != "" {
				req.Transport = baseT + "@" + suffix
			} else {
				req.Transport = baseT
			}
		}
	}
	extraObj := backhaulExtraOpts{
		Preset:            strings.TrimSpace(req.Preset),
		IranIPOverride:    strings.TrimSpace(req.IranIPOverride),
		ForeignIPOverride: strings.TrimSpace(req.ForeignIPOverride),
		SNI:             strings.TrimSpace(req.SNI),
		UTLSFingerprint: strings.TrimSpace(req.UTLSFingerprint),
		EdgeIP:          strings.TrimSpace(req.EdgeIP),
		TLSFragment:     req.TLSFragment,
		AggressivePool:  req.AggressivePool,
		FallbackAddr:    strings.TrimSpace(req.FallbackAddr),
		XHTTPPath:       strings.TrimSpace(req.XHTTPPath),
		XHTTPHost:       strings.TrimSpace(req.XHTTPHost),
		XHTTPMode:       strings.TrimSpace(req.XHTTPMode),
		KCPMode:         strings.TrimSpace(req.KCPMode),
		KCPCrypt:        strings.TrimSpace(req.KCPCrypt),
		KCPNoFEC:        req.KCPNoFEC,
		ObfsPadMax:         req.ObfsPadMax,
		RealityDest:        strings.TrimSpace(req.RealityDest),
		RealityShortID:     strings.TrimSpace(req.RealityShortID),
		RealitySecret:      strings.TrimSpace(req.RealitySecret),
		RealityServerNames: strings.TrimSpace(req.RealityServerNames),
		GRPCServiceName:    strings.TrimSpace(req.GRPCServiceName),
		GRPCAuthority:      strings.TrimSpace(req.GRPCAuthority),
		ProxyProtocol:      req.ProxyProtocol,
		WSPath:             strings.TrimSpace(req.WSPath),
		WSPlainHTTP:        req.WSPlainHTTP,
		DNSDomain:          strings.TrimSpace(req.DNSDomain),
		KernelEncap:     strings.TrimSpace(req.KernelEncap),
		KernelIPsec:     strings.TrimSpace(req.KernelIPsec),
		KernelEncrypt:   req.KernelEncrypt,
		ForwardMode:     strings.TrimSpace(req.ForwardMode),
		MTU:             req.MTU,
		RateLimitMbps:      req.RateLimitMbps,
		FailoverTransports: strings.TrimSpace(req.FailoverTransports),
		FailoverRestoreSec: req.FailoverRestoreSec,
		GameMode:           req.GameMode,
		GameCopies:         req.GameCopies,
		GamePorts:          strings.TrimSpace(req.GamePorts),
		PortHopRange:       strings.TrimSpace(req.PortHopRange),
		PortHopInterval:    req.PortHopInterval,
		VIPPortMap:         sanitizeVIPPortMap(req.VIPPortMap),
		WatReverse:         req.WatReverse,
		WatFakeSNI:         strings.TrimSpace(req.WatFakeSNI),
		WatECH:             strings.TrimSpace(req.WatECH),
		WatFEC:             strings.TrimSpace(req.WatFEC),
		WatUDPHop:          req.WatUDPHop,
		WatBondMode:        strings.TrimSpace(req.WatBondMode),
		PaqetMode:          strings.TrimSpace(req.PaqetMode),
		PaqetBlock:         strings.TrimSpace(req.PaqetBlock),
		PaqetConn:          req.PaqetConn,
		PaqetTCPBuf:        req.PaqetTCPBuf,
		PaqetUDPBuf:        req.PaqetUDPBuf,
		PaqetLocalFlag:     strings.TrimSpace(req.PaqetLocalFlag),
		PaqetRemoteFlag:    strings.TrimSpace(req.PaqetRemoteFlag),
		PaqetFwdProto:      strings.TrimSpace(req.PaqetFwdProto),
		PaqetMTU:           req.PaqetMTU,
		PaqetRcvwnd:        req.PaqetRcvwnd,
		PaqetSndwnd:        req.PaqetSndwnd,
		PaqetDshard:        req.PaqetDshard,
		PaqetPshard:        req.PaqetPshard,
		PaqetSockbuf:       req.PaqetSockbuf,
		PaqetSmuxbuf:       req.PaqetSmuxbuf,
		PaqetStreambuf:     req.PaqetStreambuf,
		PaqetSmuxkalive:    req.PaqetSmuxkalive,
		PaqetSmuxktimeout:  req.PaqetSmuxktimeout,
		PaqetNoDelay:       req.PaqetNoDelay,
		PaqetInterval:      req.PaqetInterval,
		PaqetResend:        req.PaqetResend,
		PaqetNoCongestion:  req.PaqetNoCongestion,
		PaqetWDelay:        req.PaqetWDelay,
		PaqetAckNoDelay:    req.PaqetAckNoDelay,
	}
	extraBytes, _ := json.Marshal(extraObj)

	// Always guard SSH & MControl Peer Agent ports on both servers so deploying a tunnel never hijacks management access
	if rMsg := checkReservedManagementPorts(iranSrv, forSrv, req.TunnelPort, portList); rMsg != "" {
		fail(w, http.StatusConflict, rMsg)
		return
	}

	// Check port conflicts against OTHER active tunnels on the same Iran server AND live listening ports on Iran
	// (Exact duplicate Iran+Foreign route is still allowed to save as "stopped" below without touching the first tunnel.)
	if existingList, lerr := h.store.ListTunnels(); lerr == nil {
		newPortSet := map[int]bool{}
		for _, p := range portList {
			newPortSet[p] = true
		}
		isDupSamePair := false
		for _, ex := range existingList {
			if ex.Status != "active" && ex.Status != "deploying" {
				continue
			}
			if ex.IranServerID == req.IranServerID && ex.ForeignServerID == req.ForeignServerID {
				sameEng := strings.EqualFold(ex.Engine, req.Engine) && strings.EqualFold(ex.Transport, req.Transport)
				sameCP := ex.TunnelPort > 0 && ex.TunnelPort == req.TunnelPort
				ov := false
				if _, epList, perr := normalizePorts(ex.Ports); perr == nil {
					for _, ep := range epList {
						if newPortSet[ep] {
							ov = true
							break
						}
					}
				}
				if sameEng || sameCP || ov {
					isDupSamePair = true
					break
				}
			}
		}
		if !isDupSamePair {
			var conflicts []string
			for _, ex := range existingList {
				if ex.Status != "active" && ex.Status != "deploying" {
					continue
				}
				if ex.IranServerID == req.IranServerID {
					if _, epList, perr := normalizePorts(ex.Ports); perr == nil {
						for _, ep := range epList {
							if newPortSet[ep] {
								conflicts = append(conflicts, fmt.Sprintf("port %d (used by active tunnel %q)", ep, ex.Name))
							}
						}
					}
					if ex.TunnelPort > 0 && ex.TunnelPort == req.TunnelPort && tunnelHasIranControlPort(req.Engine, req.Transport) {
						conflicts = append(conflicts, fmt.Sprintf("control port %d (used by active tunnel %q)", req.TunnelPort, ex.Name))
					}
				}
			}
			if len(conflicts) > 0 {
				fail(w, http.StatusConflict, "Port conflict on Iran server: "+strings.Join(conflicts, ", "))
				return
			}
			// Live listening-port check on Iran server via ss -tulnp
			checkPorts := append([]int{}, portList...)
			if tunnelHasIranControlPort(req.Engine, req.Transport) && req.TunnelPort > 0 {
				checkPorts = append(checkPorts, req.TunnelPort)
			}
			if liveBusy := h.probeBusyListeningPorts(iranSrv, checkPorts); len(liveBusy) > 0 {
				var lcon []string
				for _, cp := range checkPorts {
					if proc, ok := liveBusy[cp]; ok {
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
	}

	normLB := strings.TrimSpace(req.LBMode)
	if normLB == "round_robin" {
		normLB = "roundrobin"
	}
	switch normLB {
	case "port_split", "roundrobin", "random", "lowest_ping", "lightest", "least_traffic":
	default:
		normLB = "none"
	}

	tun := &db.Tunnel{
		Name:            req.Name,
		Engine:          req.Engine,
		Transport:       req.Transport,
		ExtraJSON:       string(extraBytes),
		IranServerID:    req.IranServerID,
		ForeignServerID: req.ForeignServerID,
		TunnelPort:      req.TunnelPort,
		Token:           req.Token,
		Ports:           normPorts,
		Forwarder:       req.Forwarder,
		Subnet:          normalizeSubnet3(req.Subnet),
		VIPTargets:      strings.TrimSpace(req.VIPTargets),
		LBMode:          normLB,
		Status:          "deploying",
	}
	id, err := h.store.AddTunnel(tun)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	tun.ID = id
	if tun.Subnet == "" {
		tun.Subnet = fmt.Sprintf("10.10.%d", (id%240)+10)
		_ = h.store.UpdateTunnelSubnet(id, tun.Subnet)
	}

	// Prevent duplicate tunnel collisions from breaking an existing tunnel:
	// keep the first (existing) tunnel working/active and mark the new duplicate as "stopped".
	if existingList, lerr := h.store.ListTunnels(); lerr == nil {
		newPortSet := map[int]bool{}
		for _, p := range portList {
			newPortSet[p] = true
		}
		var firstDup *db.Tunnel
		for _, ex := range existingList {
			if ex.ID == tun.ID || (ex.Status != "active" && ex.Status != "deploying") {
				continue
			}
			if ex.IranServerID != req.IranServerID || ex.ForeignServerID != req.ForeignServerID {
				continue
			}
			sameEngine := strings.EqualFold(ex.Engine, req.Engine) && strings.EqualFold(ex.Transport, req.Transport)
			sameCtrlPort := ex.TunnelPort > 0 && ex.TunnelPort == req.TunnelPort
			overlapPort := false
			if _, exPorts, perr := normalizePorts(ex.Ports); perr == nil {
				for _, ep := range exPorts {
					if newPortSet[ep] {
						overlapPort = true
						break
					}
				}
			}
			if sameEngine || sameCtrlPort || overlapPort {
				firstDup = &ex
				break
			}
		}
		if firstDup != nil {
			dupMsg := fmt.Sprintf("duplicate of active tunnel #%d (%s) — kept first tunnel active", firstDup.ID, firstDup.Name)
			_ = h.store.UpdateTunnelStatus(id, "stopped", dupMsg)
			writeJSON(w, http.StatusOK, map[string]any{
				"ok": true,
				"id": id,
				"duplicate": true,
				"status": "stopped",
				"kept_tunnel_id": firstDup.ID,
				"warning": dupMsg,
			})
			return
		}
	}

	iranCmd, forCmd := buildTunnelDeployScripts(tun, iranSrv, forSrv, portList, h.panelInstanceID())

	var resIran, resFor sshclient.Result
	if tunnelNeedsForeignFirst(tun) {
		resFor = h.runOnServer(forSrv, forCmd, 60*time.Second)
		if resFor.Err == nil {
			resIran = h.runOnServer(iranSrv, iranCmd, 60*time.Second)
		}
	} else if tunnelNeedsIranFirst(tun) {
		resIran = h.runOnServer(iranSrv, iranCmd, 60*time.Second)
		if resIran.Err == nil {
			resFor = h.runOnServer(forSrv, forCmd, 60*time.Second)
		}
	} else {
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			resIran = h.runOnServer(iranSrv, iranCmd, 60*time.Second)
		}()
		go func() {
			defer wg.Done()
			resFor = h.runOnServer(forSrv, forCmd, 60*time.Second)
		}()
		wg.Wait()
	}

	var errs []string
	if resIran.Err != nil {
		errs = append(errs, formatTunnelSideErr("Iran", resIran))
	}
	if resFor.Err != nil {
		errs = append(errs, formatTunnelSideErr("Foreign", resFor))
	}
	if len(errs) > 0 {
		errMsg := strings.Join(errs, " | ")
		_ = h.store.UpdateTunnelStatus(id, "error", errMsg)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": false, "id": id, "error": errMsg,
			"output": "=== IRAN ===\n" + resIran.Output + "\n\n=== FOREIGN ===\n" + resFor.Output,
		})
		return
	}
	_ = h.store.UpdateTunnelStatus(id, "active", "")
	log.Printf("tunnel #%d (%s / %s) deployed Iran(%d)<->Foreign(%d)", id, tun.Name, tun.Engine, iranSrv.ID, forSrv.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "id": id,
		"output":            "=== IRAN ===\n" + resIran.Output + "\n\n=== FOREIGN ===\n" + resFor.Output,
	})
}


func formatTunnelSideErr(side string, res sshclient.Result) string {
	if res.Err == nil {
		return ""
	}
	base := side + ": " + res.Err.Error()
	raw := strings.TrimSpace(res.Output)
	if raw == "" {
		return base
	}
	lines := strings.Split(raw, "\n")
	var kept []string
	for _, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln != "" {
			kept = append(kept, ln)
		}
	}
	if len(kept) > 4 {
		kept = kept[len(kept)-4:]
	}
	snippet := strings.Join(kept, " ; ")
	if len(snippet) > 360 {
		snippet = snippet[len(snippet)-360:]
	}
	if snippet != "" && !strings.Contains(base, snippet) {
		return base + " — " + snippet
	}
	return base
}

func splitTransportIPMode(raw string) (transport, ipMode string) {
	parts := strings.SplitN(raw, "@", 2)
	transport = parts[0]
	if len(parts) == 2 {
		ipMode = parts[1]
	} else {
		ipMode = "v4"
	}
	return
}

func hostForMode(s *db.Server, ipMode string) string {
	if (ipMode == "v6" || ipMode == "6to6") && s.IPv6 != "" && s.IPv6 != "N/A" {
		return s.IPv6
	}
	return s.Host
}

func formatHostPort(host string, port int) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return fmt.Sprintf("[%s]:%d", host, port)
	}
	return fmt.Sprintf("%s:%d", host, port)
}

func isValidIPv4Addr(s string) bool {
	ip := net.ParseIP(strings.TrimSpace(s))
	return ip != nil && ip.To4() != nil
}

func isPublicIPv4Addr(s string) bool {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return !v4.IsPrivate() && !v4.IsLoopback() && !v4.IsLinkLocalUnicast() &&
		!v4.IsLinkLocalMulticast() && !v4.IsUnspecified() && !v4.IsMulticast() && !cgnatNet.Contains(v4)
}

// pickServerPublicIPv4 avoids displaying or storing internal/NAT/RFC1918/CGNAT NIC IPs (e.g. 10.10.0.185)
// whenever the server's Host or previously known IPv4 is a valid public IPv4 address.
func pickServerPublicIPv4(probed, host, existing string) string {
	p := strings.TrimSpace(probed)
	h := strings.TrimSpace(host)
	e := strings.TrimSpace(existing)
	if isPublicIPv4Addr(p) {
		return p
	}
	if isPublicIPv4Addr(h) {
		return h
	}
	if isPublicIPv4Addr(e) {
		return e
	}
	if isValidIPv4Addr(p) {
		return p
	}
	if isValidIPv4Addr(h) {
		return h
	}
	if isValidIPv4Addr(e) {
		return e
	}
	if p != "" && p != "N/A" {
		return p
	}
	if e != "" && e != "N/A" {
		return e
	}
	return p
}

func effectiveServerIPv4(s *db.Server) string {
	if s == nil {
		return ""
	}
	v := pickServerPublicIPv4(s.IPv4, s.Host, "")
	if isValidIPv4Addr(v) {
		return v
	}
	return strings.TrimSpace(s.Host)
}

func vipSubnetPrefix(ip string) string {
	parts := strings.Split(strings.TrimSpace(ip), ".")
	if len(parts) != 4 {
		return ""
	}
	return parts[0] + "." + parts[1] + "." + parts[2]
}

func normalizeSubnet3(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if i := strings.Index(s, "/"); i > 0 {
		s = s[:i]
	}
	s = strings.TrimRight(s, ".")
	parts := strings.Split(s, ".")
	if len(parts) == 4 {
		parts = parts[:3]
	}
	if len(parts) != 3 {
		return ""
	}
	for _, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 || v > 255 {
			return ""
		}
	}
	return strings.Join(parts, ".")
}

func sanitizeVIPPortMap(raw map[string]string) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	out := map[string]string{}
	for k, v := range raw {
		ip := strings.TrimSpace(k)
		if !isValidIPv4Addr(ip) {
			continue
		}
		norm, list, err := normalizePorts(v)
		if err == nil && len(list) > 0 {
			out[ip] = norm
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func sanitizeSystemdDesc(s string) string {
	return strings.TrimSpace(strings.NewReplacer("\r", " ", "\n", " ", "$", "", "`", "", "\"", "", "\\", "").Replace(s))
}

func stampPanelIDInScript(s, panelID string) string {
	if panelID == "" || s == "" {
		return s
	}
	return strings.ReplaceAll(s, "[Unit]\nDescription=MControl ", "[Unit]\n# MControl-Panel-ID: "+panelID+"\nDescription=MControl ")
}

func buildTunnelDeployScripts(t *db.Tunnel, iran, foreign *db.Server, ports []int, panelID ...string) (string, string) {
	pid := ""
	if len(panelID) > 0 {
		pid = strings.TrimSpace(panelID[0])
		rememberMPulsePanelID(pid)
	}
	irS, frS := buildTunnelDeployScriptsCore(t, iran, foreign, ports, pid)
	if pid != "" {
		irS = stampPanelIDInScript(irS, pid)
		frS = stampPanelIDInScript(frS, pid)
	}
	return irS, frS
}

// Clean, non-destructive kernel network setup (v1.0.8.9):
// - Removes legacy aggressive sysctls (tcp_mtu_probing=2, tcp_orphan_retries=2, tcp_no_metrics_save=1, short conntrack timeouts)
//   and global POSTROUTING MSS clamping that caused periodic 5-15s stalls and throughput drops.
// - Persists ONLY clean fq + BBR congestion control and restores safe Linux TCP defaults.
const tunnelKernelSysctlTuning = `rm -f /etc/sysctl.d/99-mcontrol-tunnel.conf /etc/sysctl.d/99-mcontrol-opt.conf 2>/dev/null || true
for ipt in iptables ip6tables; do
  command -v "$ipt" >/dev/null 2>&1 || continue
  if "$ipt"-save -t mangle 2>/dev/null | grep -q 'mc_global_mss'; then
    "$ipt"-save -c -t mangle 2>/dev/null | grep -v 'mc_global_mss' | "$ipt"-restore -c -w 5 -T mangle 2>/dev/null || true
  fi
done
modprobe tcp_bbr 2>/dev/null || true
mkdir -p /etc/sysctl.d
cat <<'MC_BBR_EOF' > /etc/sysctl.d/99-mcontrol-bbr.conf 2>/dev/null || true
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
MC_BBR_EOF
sysctl -w net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr >/dev/null 2>&1 || true
sysctl -w net.ipv4.tcp_mtu_probing=0 net.ipv4.tcp_orphan_retries=0 net.ipv4.tcp_no_metrics_save=0 net.ipv4.tcp_fin_timeout=60 net.ipv4.tcp_keepalive_time=7200 net.ipv4.tcp_keepalive_intvl=75 net.ipv4.tcp_keepalive_probes=9 >/dev/null 2>&1 || true
sysctl -w net.netfilter.nf_conntrack_tcp_timeout_established=432000 >/dev/null 2>&1 || true`

// buildMangleCounterPrep installs zero-overhead iptables/ip6tables mangle accounting rules for a tunnel's control port.
func buildMangleCounterPrep(tag, proto string, port int, isServerSide bool) string {
	if port <= 0 {
		return ""
	}
	if proto != "udp" && proto != "both" {
		proto = "tcp"
	}
	inFlag, outFlag := "--dport", "--sport"
	if !isServerSide {
		inFlag, outFlag = "--sport", "--dport"
	}
	protos := proto
	if proto == "both" {
		protos = "tcp udp"
	}
	return fmt.Sprintf(`(
  flock -w 10 200 2>/dev/null || true
  for ipt in iptables ip6tables; do
    command -v "$ipt" >/dev/null 2>&1 || continue
    if "$ipt"-save -c -t mangle 2>/dev/null | grep -qE "%[1]s_(rx|tx)([^0-9a-zA-Z]|$)"; then
      "$ipt"-save -c -t mangle 2>/dev/null | grep -vE "%[1]s_(rx|tx)([^0-9a-zA-Z]|$)" | "$ipt"-restore -c -w 5 -T mangle 2>/dev/null || "$ipt"-save -c -t mangle 2>/dev/null | grep -vE "%[1]s_(rx|tx)([^0-9a-zA-Z]|$)" | "$ipt"-restore -c -w 5 2>/dev/null || true
    fi
    for _pr in %[2]s; do
      "$ipt" -w 5 -t mangle -A INPUT -p "$_pr" %[3]s %[5]d -m comment --comment %[1]s_rx 2>/dev/null || true
      "$ipt" -w 5 -t mangle -A OUTPUT -p "$_pr" %[4]s %[5]d -m comment --comment %[1]s_tx 2>/dev/null || true
    done
  done
) 200>/run/mc-ipt.lock
`, tag, protos, inFlag, outFlag, port)
}

func buildTunnelDeployScriptsCore(t *db.Tunnel, iran, foreign *db.Server, ports []int, panelID string) (string, string) {
	unit := fmt.Sprintf("mcontrol-tun-%d", t.ID)
	cfgDir := "/etc/mcontrol/tunnels"
	baseTrans, ipMode := splitTransportIPMode(t.Transport)
	if strings.TrimSpace(t.ExtraJSON) != "" {
		var epEx backhaulExtraOpts
		if json.Unmarshal([]byte(t.ExtraJSON), &epEx) == nil {
			if ovI := strings.TrimSpace(epEx.IranIPOverride); ovI != "" && iran != nil {
				c := *iran
				if strings.Contains(ovI, ":") {
					c.IPv6 = ovI
				} else {
					c.Host = ovI
					c.IPv4 = ovI
				}
				iran = &c
			}
			if ovF := strings.TrimSpace(epEx.ForeignIPOverride); ovF != "" && foreign != nil {
				c := *foreign
				if strings.Contains(ovF, ":") {
					c.IPv6 = ovF
				} else {
					c.Host = ovF
					c.IPv4 = ovF
				}
				foreign = &c
			}
		}
	}
	iranHasV6 := iran != nil && strings.Contains(iran.IPv6, ":") && iran.IPv6 != "N/A"
	forHasV6 := foreign != nil && strings.Contains(foreign.IPv6, ":") && foreign.IPv6 != "N/A"
	iranV4 := strings.TrimSpace(iran.Host)
	if !isValidIPv4Addr(iranV4) && isPublicIPv4Addr(iran.IPv4) {
		iranV4 = strings.TrimSpace(iran.IPv4)
	}
	forV4 := strings.TrimSpace(foreign.Host)
	if !isValidIPv4Addr(forV4) && isPublicIPv4Addr(foreign.IPv4) {
		forV4 = strings.TrimSpace(foreign.IPv4)
	}
	iranAddr := iranV4
	forAddr := forV4
	bindWild := "0.0.0.0"
	dualStackPrep := ""
	switch ipMode {
	case "dual":
		// True Dual-Stack: bind [::] with bindv6only=0 when Iran has IPv6 (falls back safely to 0.0.0.0 on IPv4-only kernels)
		if iranHasV6 {
			bindWild = "[::]"
		}
		dualStackPrep = "sysctl -w net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv6.bindv6only=0 >/dev/null 2>&1 || true\n"
		if iranHasV6 && forHasV6 && (t.Engine == "mpulse" || t.Engine == "backpack" || t.Engine == "eztunnel" || t.Engine == "wattun" || t.Engine == "backhaul" || t.Engine == "rathole" || t.Engine == "gost") {
			iranAddr = iran.IPv6
			forAddr = foreign.IPv6
		} else {
			iranAddr = iranV4
			forAddr = forV4
		}
	case "v6", "6to6":
		if iranHasV6 {
			bindWild = "[::]"
			dualStackPrep = "sysctl -w net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv6.bindv6only=0 >/dev/null 2>&1 || true\n"
		}
		if iranHasV6 && forHasV6 {
			iranAddr = iran.IPv6
			forAddr = foreign.IPv6
		} else if t.Engine == "gre" || t.Engine == "ip6gre" || t.Engine == "ipip" || t.Engine == "vxlan" {
			iranAddr = hostForMode(iran, ipMode)
			forAddr = hostForMode(foreign, ipMode)
		}
	case "v64":
		// Control carrier MUST bind 0.0.0.0 (IPv4) so Foreign dialing iranV4 never hits IPV6_V6ONLY;
		// forwarded service ports on Iran bind [::] (IPv6 + IPv4 with bindv6only=0) -> Foreign 127.0.0.1
		bindWild = "0.0.0.0"
		dualStackPrep = "sysctl -w net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv6.bindv6only=0 >/dev/null 2>&1 || true\n"
		iranAddr = iranV4
		forAddr = forV4
	case "v46":
		// Control carrier binds 0.0.0.0 (IPv4) <-> iranV4; Iran listens on IPv4 and Foreign forwards to IPv6 [::1]
		bindWild = "0.0.0.0"
		dualStackPrep = "sysctl -w net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv6.bindv6only=0 >/dev/null 2>&1 || true\n"
		iranAddr = iranV4
		forAddr = forV4
	case "gre", "vxlan":
		if t.Subnet != "" {
			iranAddr = t.Subnet + ".1"
			bindWild = t.Subnet + ".1"
		}
	}

	switch t.Engine {
	case "backhaul":
		if baseTrans == "tcp+tls" {
			baseTrans = "tls"
		}
		var ex backhaulExtraOpts
		if strings.TrimSpace(t.ExtraJSON) != "" {
			_ = json.Unmarshal([]byte(t.ExtraJSON), &ex)
		}
		// Clean, HoL-free smux/pool presets (64KB-256KB per-stream buffer, steady heartbeat/keepalive, right-sized socket buffers)
		connPool, muxCon, muxVer, chSize, hbSec, kaSec, retrySec, dialSec := 8, 8, 1, 4096, 40, 75, 3, 10
		rcvBuf, strBuf, muxFrame, sockBuf := 4194304, 65536, 32768, 4194304
		switch ex.Preset {
		case "eco":
			connPool, muxCon, muxVer, chSize, hbSec, kaSec, retrySec, dialSec = 2, 2, 1, 1024, 60, 90, 5, 10
			rcvBuf, strBuf, muxFrame, sockBuf = 2097152, 32768, 16384, 2097152
		case "balanced":
			connPool, muxCon, muxVer, chSize, hbSec, kaSec, retrySec, dialSec = 8, 8, 1, 4096, 40, 75, 3, 10
			rcvBuf, strBuf, muxFrame, sockBuf = 4194304, 65536, 32768, 4194304
		case "many_users":
			connPool, muxCon, muxVer, chSize, hbSec, kaSec, retrySec, dialSec = 12, 12, 2, 8192, 25, 45, 2, 10
			rcvBuf, strBuf, muxFrame, sockBuf = 8388608, 131072, 32768, 8388608
		case "gaming", "low_latency":
			connPool, muxCon, muxVer, chSize, hbSec, kaSec, retrySec, dialSec = 8, 4, 2, 4096, 15, 25, 1, 5
			rcvBuf, strBuf, muxFrame, sockBuf = 4194304, 65536, 16384, 4194304
		case "streaming", "max_capacity", "max_speed":
			connPool, muxCon, muxVer, chSize, hbSec, kaSec, retrySec, dialSec = 16, 16, 2, 8192, 25, 45, 2, 8
			rcvBuf, strBuf, muxFrame, sockBuf = 16777216, 262144, 65535, 16777216
		}

		var portLines []string
		for _, p := range ports {
			switch ipMode {
			case "v64":
				if iranHasV6 {
					portLines = append(portLines, fmt.Sprintf(`"[::]:%d=127.0.0.1:%d"`, p, p))
				} else {
					portLines = append(portLines, fmt.Sprintf(`"%d=%d"`, p, p))
				}
			case "v46":
				portLines = append(portLines, fmt.Sprintf(`"0.0.0.0:%d=[::1]:%d"`, p, p))
			default:
				portLines = append(portLines, fmt.Sprintf(`"%d=%d"`, p, p))
			}
		}
		isWS := baseTrans == "ws" || baseTrans == "wsmux"
		if isWS {
			// WebSocket transport frames cannot safely exceed 32KB smux frame size or aggressive pool floods
			if muxFrame > 32768 {
				muxFrame = 32768
			}
			if rcvBuf > 8388608 {
				rcvBuf = 8388608
			}
			if strBuf > 4194304 {
				strBuf = 4194304
			}
			if muxCon > 8 {
				muxCon = 8
			}
			if connPool > 8 {
				connPool = 8
			}
		}
		var srvExtra, cliExtra strings.Builder
		if strings.HasSuffix(baseTrans, "mux") {
			fmt.Fprintf(&srvExtra, "mux_con = %d\nmux_version = %d\nmux_framesize = %d\nmux_recievebuffer = %d\nmux_streambuffer = %d\n", muxCon, muxVer, muxFrame, rcvBuf, strBuf)
			fmt.Fprintf(&cliExtra, "mux_version = %d\nmux_framesize = %d\nmux_recievebuffer = %d\nmux_streambuffer = %d\n", muxVer, muxFrame, rcvBuf, strBuf)
		}
		if baseTrans == "tcp" || baseTrans == "tcpmux" || baseTrans == "tls" || baseTrans == "tlsmux" {
			mssVal := 1360
			if ex.MTU >= 1200 && ex.MTU <= 1500 {
				mssVal = ex.MTU - 60
			}
			fmt.Fprintf(&srvExtra, "mss = %d\nso_rcvbuf = %d\nso_sndbuf = %d\n", mssVal, sockBuf, sockBuf)
			fmt.Fprintf(&cliExtra, "mss = %d\nso_rcvbuf = %d\nso_sndbuf = %d\n", mssVal, sockBuf, sockBuf)
		} else if baseTrans == "kcp" || baseTrans == "kcpmux" {
			fmt.Fprintf(&srvExtra, "so_rcvbuf = %d\nso_sndbuf = %d\n", sockBuf, sockBuf)
			fmt.Fprintf(&cliExtra, "so_rcvbuf = %d\nso_sndbuf = %d\n", sockBuf, sockBuf)
		}
		defaultSNI := pickCleanAntiDPISNI(fmt.Sprintf("%d:%s", t.ID, t.Token))
		// Never force tls_fragment unless explicitly enabled (prevents handshake stalls & middlebox drops)
		useTLSFrag := ex.TLSFragment != nil && *ex.TLSFragment
		isTLS := baseTrans == "tls" || baseTrans == "tlsmux" || baseTrans == "wss" || baseTrans == "wssmux" || baseTrans == "xhttps" || baseTrans == "xhttpsmux" || baseTrans == "reality" || baseTrans == "realitymux" || baseTrans == "grpc" || baseTrans == "grpcmux" || baseTrans == "quic" || baseTrans == "quicmux"
		if isTLS {
			sni := strings.TrimSpace(ex.SNI)
			if sni == "" {
				sni = defaultSNI
			}
			fp := ex.UTLSFingerprint
			if fp == "" {
				fp = "chrome"
			}
			fmt.Fprintf(&srvExtra, "sni = %q\n", sni)
			fmt.Fprintf(&cliExtra, "sni = %q\nutls_fingerprint = %q\n", sni, fp)
			if useTLSFrag && baseTrans != "quic" && baseTrans != "quicmux" {
				cliExtra.WriteString("tls_fragment = true\n")
			}
		}
		if ex.EdgeIP != "" {
			fmt.Fprintf(&cliExtra, "edge_ip = %q\n", ex.EdgeIP)
		}
		isXHTTP := strings.HasPrefix(baseTrans, "xhttp")
		if isXHTTP {
			xp := strings.TrimSpace(ex.XHTTPPath)
			if xp == "" {
				xp = "/api/v1/stream"
			}
			if !strings.HasPrefix(xp, "/") {
				xp = "/" + xp
			}
			xm := strings.TrimSpace(ex.XHTTPMode)
			if xm == "" || xm == "auto" {
				if strings.TrimSpace(ex.EdgeIP) != "" {
					xm = "packet-up"
				} else {
					xm = "stream-up"
				}
			}
			fmt.Fprintf(&srvExtra, "xhttp_path = %q\nxhttp_mode = %q\n", xp, xm)
			fmt.Fprintf(&cliExtra, "xhttp_path = %q\nxhttp_mode = %q\n", xp, xm)
			if xh := strings.TrimSpace(ex.XHTTPHost); xh != "" {
				fmt.Fprintf(&srvExtra, "xhttp_host = %q\n", xh)
				fmt.Fprintf(&cliExtra, "xhttp_host = %q\n", xh)
			}
			if ex.FallbackAddr != "" {
				fmt.Fprintf(&srvExtra, "fallback_addr = %q\n", ex.FallbackAddr)
			}
			if strings.HasSuffix(baseTrans, "mux") {
				connPool = 2
			} else if connPool > 4 {
				connPool = 4
			}
		}
		if baseTrans == "kcp" || baseTrans == "kcpmux" {
			km := ex.KCPMode
			if km == "" {
				if ex.Preset == "gaming" {
					km = "fast3"
				} else {
					km = "fast2"
				}
			}
			kc := ex.KCPCrypt
			if kc == "" {
				kc = "aes"
			}
			fmt.Fprintf(&srvExtra, "kcp_mode = %q\nkcp_crypt = %q\nkcp_nofec = %v\n", km, kc, ex.KCPNoFEC)
			fmt.Fprintf(&cliExtra, "kcp_mode = %q\nkcp_crypt = %q\nkcp_nofec = %v\n", km, kc, ex.KCPNoFEC)
		}
		if baseTrans == "obfs" || baseTrans == "obfsmux" {
			pad := ex.ObfsPadMax
			if pad <= 0 {
				pad = 48
			}
			fmt.Fprintf(&srvExtra, "obfs_pad_max = %d\n", pad)
			fmt.Fprintf(&cliExtra, "obfs_pad_max = %d\n", pad)
		}
		if baseTrans == "reality" || baseTrans == "realitymux" {
			sniDef := strings.TrimSpace(ex.SNI)
			if sniDef == "" {
				sniDef = defaultSNI
			}
			rDest := strings.TrimSpace(ex.RealityDest)
			if rDest == "" {
				rDest = sniDef + ":443"
			}
			rSec := strings.TrimSpace(ex.RealitySecret)
			if rSec == "" {
				rSec = t.Token
			}
			fmt.Fprintf(&srvExtra, "reality_dest = %q\nreality_secret = %q\n", rDest, rSec)
			fmt.Fprintf(&cliExtra, "reality_secret = %q\n", rSec)
			if sid := strings.TrimSpace(ex.RealityShortID); sid != "" {
				fmt.Fprintf(&srvExtra, "reality_short_id = %q\n", sid)
				fmt.Fprintf(&cliExtra, "reality_short_id = %q\n", sid)
			}
			if rawNames := strings.TrimSpace(ex.RealityServerNames); rawNames != "" {
				var qn []string
				for _, nm := range strings.Split(rawNames, ",") {
					nm = strings.TrimSpace(nm)
					if nm != "" {
						qn = append(qn, fmt.Sprintf("%q", nm))
					}
				}
				if len(qn) > 0 {
					fmt.Fprintf(&srvExtra, "reality_server_names = [%s]\n", strings.Join(qn, ", "))
				}
			}
		}
		if baseTrans == "grpc" || baseTrans == "grpcmux" {
			gs := strings.TrimSpace(ex.GRPCServiceName)
			if gs == "" {
				gs = "backhaul.v1.Tunnel"
			}
			fmt.Fprintf(&srvExtra, "grpc_service_name = %q\n", gs)
			fmt.Fprintf(&cliExtra, "grpc_service_name = %q\n", gs)
			if ga := strings.TrimSpace(ex.GRPCAuthority); ga != "" {
				fmt.Fprintf(&srvExtra, "grpc_authority = %q\n", ga)
				fmt.Fprintf(&cliExtra, "grpc_authority = %q\n", ga)
			}
		}
		if baseTrans == "failover" {
			rawList := ex.FailoverTransports
			if rawList == "" {
				rawList = "tlsmux,xhttpsmux"
			}
			var qItems []string
			for _, p := range strings.Split(rawList, ",") {
				v := strings.ToLower(strings.TrimSpace(p))
				if v != "" && v != "failover" {
					qItems = append(qItems, fmt.Sprintf("%q", v))
				}
			}
			if len(qItems) < 2 {
				qItems = []string{`"tlsmux"`, `"xhttpsmux"`}
			}
			restoreSec := ex.FailoverRestoreSec
			if restoreSec < 30 {
				restoreSec = 300
			}
			fmt.Fprintf(&srvExtra, "failover_transports = [%s]\nfailover_probe_sec = 15\nfailover_restore_sec = %d\n", strings.Join(qItems, ", "), restoreSec)
			fmt.Fprintf(&cliExtra, "failover_transports = [%s]\n", strings.Join(qItems, ", "))
			// Also include TLS/uTLS & XHTTP defaults so sub-carriers in failover work out of the box
			sni := strings.TrimSpace(ex.SNI)
			if sni == "" {
				sni = defaultSNI
			}
			fp := ex.UTLSFingerprint
			if fp == "" {
				fp = "chrome"
			}
			fmt.Fprintf(&srvExtra, "sni = %q\nxhttp_path = \"/api/v1/stream\"\nxhttp_mode = \"stream-up\"\n", sni)
			fmt.Fprintf(&cliExtra, "sni = %q\nutls_fingerprint = %q\nxhttp_path = \"/api/v1/stream\"\nxhttp_mode = \"stream-up\"\n", sni, fp)
			if useTLSFrag {
				cliExtra.WriteString("tls_fragment = true\n")
			}
		}
		if ex.GameMode {
			copies := ex.GameCopies
			if copies < 1 || copies > 4 {
				copies = 3
			}
			gBase := t.TunnelPort + 10
			var gPorts []string
			srcGP := ex.GamePorts
			if srcGP == "" {
				srcGP = t.Ports
			}
			for _, raw := range strings.Split(srcGP, ",") {
				raw = strings.TrimSpace(raw)
				if raw != "" {
					if strings.Contains(raw, "=") {
						gPorts = append(gPorts, fmt.Sprintf("%q", raw))
					} else {
						gPorts = append(gPorts, fmt.Sprintf(`"%s=%s"`, raw, raw))
					}
				}
			}
			if len(gPorts) > 0 {
				fmt.Fprintf(&srvExtra, "game_mode = true\ngame_copies = %d\ngame_base_port = %d\ngame_ports = [%s]\n", copies, gBase, strings.Join(gPorts, ", "))
				fmt.Fprintf(&cliExtra, "game_mode = true\ngame_copies = %d\ngame_base_port = %d\n", copies, gBase)
			}
		}

		if ex.RateLimitMbps > 0 {
			fmt.Fprintf(&srvExtra, "rate_limit_mbps = %d\n", ex.RateLimitMbps)
			fmt.Fprintf(&cliExtra, "rate_limit_mbps = %d\n", ex.RateLimitMbps)
		}
		if (baseTrans == "kcp" || baseTrans == "kcpmux" || baseTrans == "quic" || baseTrans == "quicmux") && strings.TrimSpace(ex.PortHopRange) != "" {
			hi := ex.PortHopInterval
			if hi <= 0 {
				hi = 30
			}
			fmt.Fprintf(&srvExtra, "port_hop_range = %q\nport_hop_interval = %d\n", strings.TrimSpace(ex.PortHopRange), hi)
			fmt.Fprintf(&cliExtra, "port_hop_range = %q\nport_hop_interval = %d\n", strings.TrimSpace(ex.PortHopRange), hi)
		}
		bhTag := fmt.Sprintf("mc_tun_%d", t.ID)
		bhProto := "tcp"
		if baseTrans == "udp" || baseTrans == "kcp" || baseTrans == "kcpmux" || baseTrans == "quic" || baseTrans == "quicmux" {
			bhProto = "udp"
		}
		hbJitterLine := ""
		if ex.HeartbeatJitter > 0 {
			hbJitterLine = fmt.Sprintf("heartbeat_jitter = %d\n", ex.HeartbeatJitter)
		}
		kaLine := ""
		if baseTrans != "udp" {
			kaLine = fmt.Sprintf("keepalive_period = %d\n", kaSec)
		}

		iranToml := fmt.Sprintf(`[server]
bind_addr = "%s:%d"
transport = "%s"
token = "%s"
log_level = "info"
sniffer = false
web_port = 0
nodelay = true
channel_size = %d
heartbeat = %d
%s%s%sports = [%s]
`, bindWild, t.TunnelPort, baseTrans, t.Token, chSize, hbSec, hbJitterLine, kaLine, srvExtra.String(), strings.Join(portLines, ", "))

		aggrPool := ex.AggressivePool && !isXHTTP && !isWS
		cliDialBlock := ""
		if baseTrans != "udp" {
			cliDialBlock = fmt.Sprintf("dial_timeout = %d\naggressive_pool = %v\nkeepalive_period = %d\n", dialSec, aggrPool, kaSec)
		}
		forToml := fmt.Sprintf(`[client]
remote_addr = "%s"
transport = "%s"
token = "%s"
log_level = "info"
sniffer = false
web_port = 0
nodelay = true
connection_pool = %d
retry_interval = %d
%s%s`, formatHostPort(iranAddr, t.TunnelPort), baseTrans, t.Token, connPool, retrySec, cliDialBlock, cliExtra.String())

		iranCounterPrep := fmt.Sprintf(`for ipt in iptables ip6tables; do
  command -v "$ipt" >/dev/null 2>&1 || continue
  if "$ipt"-save -t filter 2>/dev/null | grep -qE "%[1]s([^0-9]|$)"; then
    "$ipt"-save -c -t filter 2>/dev/null | grep -vE "%[1]s([^0-9]|$)" | "$ipt"-restore -c -w 5 -T filter 2>/dev/null || true
  fi
done
`, bhTag) + buildMangleCounterPrep(bhTag, bhProto, t.TunnelPort, true)

		makeBH := func(toml, extraPrep string) string {
			prepPath := fmt.Sprintf("%s/%s-prep.sh", cfgDir, unit)
			prepWrite := ""
			prepUnitLine := ""
			if strings.TrimSpace(extraPrep) != "" {
				prepWrite = fmt.Sprintf("cat <<'MC_PREPEOF' > %s\n#!/usr/bin/env bash\n%sMC_PREPEOF\nchmod 755 %s\n", prepPath, extraPrep, prepPath)
				prepUnitLine = "ExecStartPre=" + prepPath + "\n"
			}
			return fmt.Sprintf(`set -e
BIN=$(command -v bh 2>/dev/null || command -v backhaul 2>/dev/null || true)
[ -z "$BIN" ] && [ -x /usr/local/bin/bh ] && BIN="/usr/local/bin/bh"
[ -z "$BIN" ] && [ -x /usr/local/bin/backhaul ] && BIN="/usr/local/bin/backhaul"
[ -n "$BIN" ] || { echo "Backhaul binary (bh) not installed! Run Setup -> Install Static Bundle first." >&2; exit 1; }
%s
%smkdir -p %s
%scat <<'EOF' > %s/%s.toml
%sEOF
if "$BIN" -h 2>&1 | grep -q -- '-check'; then
  "$BIN" -check -c %s/%s.toml
fi
cat <<EOF > /etc/systemd/system/%s.service
[Unit]
Description=MControl Backhaul Tunnel %d (%s)
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=root
OOMScoreAdjust=-500
TasksMax=infinity
IPAccounting=yes
%sExecStart=$BIN -c %s/%s.toml
ExecReload=/bin/kill -HUP \$MAINPID
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable %s.service
systemctl restart %s.service
sleep 1.4
if ! systemctl is-active --quiet %s.service; then
  journalctl -u %s.service -n 15 --no-pager -o cat >&2 || true
  exit 1
fi
echo "active"
`, tunnelKernelSysctlTuning, dualStackPrep, cfgDir, prepWrite, cfgDir, unit, toml, cfgDir, unit, unit, t.ID, sanitizeSystemdDesc(t.Name), prepUnitLine, cfgDir, unit, unit, unit, unit, unit)
		}
		return makeBH(iranToml, iranCounterPrep), makeBH(forToml, "")

	case "rathole":
		// Resilient Rathole configuration:
		// - Always keep application-layer heartbeat + TCP transport keepalive enabled (never 0/0, prevents silent per-port NAT/DPI drops)
		// - Support real TCP, WebSocket, Noise (X25519 NK), TLS, and WSS transports
		// - Right-size kernel TCP buffers (128KB/8MB instead of 1MB/32MB) + fast socket/conntrack cleanup to prevent multi-hour tcp_mem throttling
		var exRh backhaulExtraOpts
		if strings.TrimSpace(t.ExtraJSON) != "" {
			_ = json.Unmarshal([]byte(t.ExtraJSON), &exRh)
		}
		rhHB, rhTO, rhRetry := 20, 60, 1
		rhNodelay := true
		switch strings.ToLower(strings.TrimSpace(exRh.Preset)) {
		case "many_users", "high_conn":
			rhHB, rhTO, rhRetry = 20, 60, 1
		case "eco":
			rhHB, rhTO, rhRetry = 40, 120, 5
			rhNodelay = false
		case "low_latency", "gaming":
			rhHB, rhTO, rhRetry = 15, 45, 1
		case "streaming", "max_capacity", "max_speed":
			rhHB, rhTO, rhRetry = 20, 60, 1
		}
		svcType := "tcp"
		if baseTrans == "udp" {
			svcType = "udp"
		}
		var srvSvcs, cliSvcs strings.Builder
		svcBind := bindWild
		if ipMode == "v64" && iranHasV6 {
			svcBind = "[::]"
		}
		cliTarget := "127.0.0.1"
		if ipMode == "v46" {
			cliTarget = "[::1]"
		}
		for _, p := range ports {
			srvSvcs.WriteString(fmt.Sprintf("\n[server.services.%s_%d]\ntype = %q\nbind_addr = \"%s:%d\"\n", svcType, p, svcType, svcBind, p))
			cliSvcs.WriteString(fmt.Sprintf("\n[client.services.%s_%d]\ntype = %q\nlocal_addr = \"%s:%d\"\n", svcType, p, svcType, cliTarget, p))
		}
		rhTransType := "tcp"
		rhExtraSecSrv := ""
		rhExtraSecCli := ""
		srvTlsPrep := ""
		cliTlsPrep := ""
		if baseTrans == "websocket" || baseTrans == "ws" {
			rhTransType = "websocket"
			rhExtraSecSrv = "\n[server.transport.websocket]\ntls = false\n"
			rhExtraSecCli = "\n[client.transport.websocket]\ntls = false\n"
		} else if baseTrans == "noise" {
			if privB64, pubB64 := ratholeNoiseKeypair(t.Token); privB64 != "" && pubB64 != "" {
				rhTransType = "noise"
				rhExtraSecSrv = fmt.Sprintf("\n[server.transport.noise]\npattern = \"Noise_NK_25519_ChaChaPoly_BLAKE2s\"\nlocal_private_key = %q\n", privB64)
				rhExtraSecCli = fmt.Sprintf("\n[client.transport.noise]\npattern = \"Noise_NK_25519_ChaChaPoly_BLAKE2s\"\nremote_public_key = %q\n", pubB64)
			}
		} else if baseTrans == "tls" || baseTrans == "wss" {
			sniClean := strings.TrimSpace(exRh.SNI)
			sniClean = strings.NewReplacer("\"", "", "'", "", "\n", "", "\r", "", " ", "").Replace(sniClean)
			if sniClean == "" {
				sniClean = pickCleanAntiDPISNI(fmt.Sprintf("%d:%s", t.ID, t.Token))
			}
			if certPEM, keyPEM, tlsErr := ratholeSelfSignedTLS(sniClean); tlsErr == nil {
				pfxHash := sha256.Sum256([]byte("mc-rh-pfx:" + t.Token))
				pfxPass := hex.EncodeToString(pfxHash[:8])
				pfxPath := fmt.Sprintf("%s/%s-tls.pfx", cfgDir, unit)
				srvCrtPath := fmt.Sprintf("%s/%s-tls.crt", cfgDir, unit)
				srvKeyPath := fmt.Sprintf("%s/%s-tls.key", cfgDir, unit)
				cliCaPath := fmt.Sprintf("%s/%s-ca.crt", cfgDir, unit)
				srvTlsPrep = fmt.Sprintf(`cat <<'MC_TLSEOF' > %s
%sMC_TLSEOF
cat <<'MC_TLSEOF' > %s
%sMC_TLSEOF
openssl pkcs12 -export -out %s -inkey %s -in %s -passout pass:%s -legacy 2>/dev/null \
  || openssl pkcs12 -export -out %s -inkey %s -in %s -passout pass:%s
chmod 600 %s
rm -f %s
`, srvCrtPath, certPEM, srvKeyPath, keyPEM, pfxPath, srvKeyPath, srvCrtPath, pfxPass, pfxPath, srvKeyPath, srvCrtPath, pfxPass, pfxPath, srvKeyPath)
				cliTlsPrep = fmt.Sprintf(`cat <<'MC_TLSEOF' > %s
%sMC_TLSEOF
chmod 600 %s
`, cliCaPath, certPEM, cliCaPath)
				if baseTrans == "wss" {
					rhTransType = "websocket"
					rhExtraSecSrv = fmt.Sprintf("\n[server.transport.websocket]\ntls = true\n\n[server.transport.tls]\npkcs12 = %q\npkcs12_password = %q\n", pfxPath, pfxPass)
					rhExtraSecCli = fmt.Sprintf("\n[client.transport.websocket]\ntls = true\n\n[client.transport.tls]\ntrusted_root = %q\nhostname = %q\n", cliCaPath, sniClean)
				} else {
					rhTransType = "tls"
					rhExtraSecSrv = fmt.Sprintf("\n[server.transport.tls]\npkcs12 = %q\npkcs12_password = %q\n", pfxPath, pfxPass)
					rhExtraSecCli = fmt.Sprintf("\n[client.transport.tls]\ntrusted_root = %q\nhostname = %q\n", cliCaPath, sniClean)
				}
			}
		}
		iranToml := fmt.Sprintf(`[server]
bind_addr = "%s:%d"
default_token = "%s"
heartbeat_interval = %d

[server.transport]
type = %q

[server.transport.tcp]
nodelay = %v
keepalive_secs = 20
keepalive_interval = 8
%s%s`, bindWild, t.TunnelPort, t.Token, rhHB, rhTransType, rhNodelay, rhExtraSecSrv, srvSvcs.String())

		forToml := fmt.Sprintf(`[client]
remote_addr = "%s"
default_token = "%s"
heartbeat_timeout = %d
retry_interval = %d

[client.transport]
type = %q

[client.transport.tcp]
nodelay = %v
keepalive_secs = 20
keepalive_interval = 8
%s%s`, formatHostPort(iranAddr, t.TunnelPort), t.Token, rhTO, rhRetry, rhTransType, rhNodelay, rhExtraSecCli, cliSvcs.String())

		rhTag := fmt.Sprintf("mc_tun_%d", t.ID)
		rhCounterPrep := buildMangleCounterPrep(rhTag, "both", t.TunnelPort, true)

		makeRH := func(toml, extraPrep, unitPrep string) string {
			prepPath := fmt.Sprintf("%s/%s-prep.sh", cfgDir, unit)
			prepWrite := ""
			prepUnitLine := ""
			if strings.TrimSpace(unitPrep) != "" {
				prepWrite = fmt.Sprintf("cat <<'MC_PREPEOF' > %s\n#!/usr/bin/env bash\n%sMC_PREPEOF\nchmod 755 %s\n", prepPath, unitPrep, prepPath)
				prepUnitLine = "ExecStartPre=" + prepPath + "\n"
			}
			return fmt.Sprintf(`set -e
BIN=$(command -v rathole 2>/dev/null || true)
[ -z "$BIN" ] && [ -x /usr/local/bin/rathole ] && BIN="/usr/local/bin/rathole"
[ -n "$BIN" ] || { echo "Rathole binary not installed! Run Setup -> Install Static Bundle first." >&2; exit 1; }
%smkdir -p %s
%s%s%s
cat <<'EOF' > %s/%s.toml
%s
EOF
cat <<EOF > /etc/systemd/system/%s.service
[Unit]
Description=MControl Rathole Tunnel %d (%s)
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
Environment=RUST_LOG=warn
OOMScoreAdjust=-500
TasksMax=infinity
IPAccounting=yes
%sExecStart=$BIN %s/%s.toml
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable %s.service
systemctl restart %s.service
sleep 1.4
if ! systemctl is-active --quiet %s.service; then
  journalctl -u %s.service -n 15 --no-pager -o cat >&2 || true
  exit 1
fi
echo "active"
`, dualStackPrep, cfgDir, extraPrep, prepWrite, tunnelKernelSysctlTuning, cfgDir, unit, toml, unit, t.ID, sanitizeSystemdDesc(t.Name), prepUnitLine, cfgDir, unit, unit, unit, unit, unit)
		}
		return makeRH(iranToml, srvTlsPrep, rhCounterPrep), makeRH(forToml, cliTlsPrep, "")

	case "gost":
		// GOST v3 Direct Encrypted Tunnel (Iran Entry Forwarder -> Foreign Exit Relay Listener)
		// Supports high-speed parallel & obfuscated transports: tls, wss, mtls, mwss, grpc, quic
		// + Full Virtual IP Architecture (multi-range dummy interface mcvip<id> on Foreign + Port Split / Round-Robin / Random forwarder selector)
		trType := strings.ToLower(strings.TrimSpace(baseTrans))
		switch trType {
		case "tls", "wss", "mtls", "mwss", "grpc", "quic":
		default:
			trType = "tls"
		}
		var exGost backhaulExtraOpts
		if strings.TrimSpace(t.ExtraJSON) != "" {
			_ = json.Unmarshal([]byte(t.ExtraJSON), &exGost)
		}
		sniClean := strings.TrimSpace(exGost.SNI)
		sniClean = strings.NewReplacer("\"", "", "'", "", "\n", "", "\r", "", " ", "").Replace(sniClean)
		if sniClean == "" {
			sniClean = pickCleanAntiDPISNI(fmt.Sprintf("%d:%s", t.ID, t.Token))
		}

		tag := fmt.Sprintf("mc_tun_%d", t.ID)
		vipIface := fmt.Sprintf("mcvip%d", t.ID)
		yamlPath := fmt.Sprintf("%s/%s.yaml", cfgDir, unit)

		// Collect validated multi-range Virtual IPs & per-port VIP bindings
		var vipTargets []string
		seenVIP := map[string]bool{}
		addVIP := func(raw string) {
			ip := strings.TrimSpace(raw)
			if isValidIPv4Addr(ip) && !seenVIP[ip] {
				seenVIP[ip] = true
				vipTargets = append(vipTargets, ip)
			}
		}
		if strings.TrimSpace(t.VIPTargets) != "" {
			for _, raw := range strings.Split(t.VIPTargets, ",") {
				addVIP(raw)
			}
		}
		portPinnedVIP := map[int]string{}
		if len(exGost.VIPPortMap) > 0 {
			for vip, pStr := range exGost.VIPPortMap {
				if !isValidIPv4Addr(vip) {
					continue
				}
				addVIP(vip)
				if _, pList, perr := normalizePorts(pStr); perr == nil {
					for _, pp := range pList {
						portPinnedVIP[pp] = vip
					}
				}
			}
		}

		// Foreign exit default target host when no Virtual IPs are configured (matches Backhaul/Rathole: [::1] only for v46!)
		cliTarget := "127.0.0.1"
		if ipMode == "v46" {
			cliTarget = "[::1]"
		}
		// Iran entry bind prefix: empty (":<port>") binds dual-stack IPv4+IPv6 with bindv6only=0
		irBindPrefix := ""
		if ipMode == "v46" {
			irBindPrefix = "0.0.0.0"
		}

		var dialerExtra strings.Builder
		if sniClean != "" {
			fmt.Fprintf(&dialerExtra, "              tls:\n                serverName: %q\n", sniClean)
		}
		var listenerMeta string
		switch trType {
		case "tls", "wss":
			// Parallel non-mux TLS/WSS: every stream gets its own BBR TCP connection (zero smux cap, zero HoL blocking)
			dialerExtra.WriteString("              metadata:\n                keepAlive: true\n                ttl: 120s\n                nodelay: true\n                readBufferSize: 65536\n                writeBufferSize: 65536\n")
			listenerMeta = "      metadata:\n        keepAlive: true\n        ttl: 120s\n        nodelay: true\n        readBufferSize: 65536\n        writeBufferSize: 65536\n"
		case "mwss", "mtls":
			// Clean HoL-free smux buffers (256KB stream / 4MB receive / 32KB frame)
			dialerExtra.WriteString("              metadata:\n                keepAlive: true\n                ttl: 120s\n                nodelay: true\n                mux.version: 2\n                mux.keepaliveInterval: 30s\n                mux.keepaliveTimeout: 90s\n                mux.maxFrameSize: 32768\n                mux.maxReceiveBuffer: 4194304\n                mux.maxStreamBuffer: 262144\n")
			listenerMeta = "      metadata:\n        keepAlive: true\n        ttl: 120s\n        nodelay: true\n        mux.version: 2\n        mux.keepaliveInterval: 30s\n        mux.keepaliveTimeout: 90s\n        mux.maxFrameSize: 32768\n        mux.maxReceiveBuffer: 4194304\n        mux.maxStreamBuffer: 262144\n"
		case "quic":
			dialerExtra.WriteString("              metadata:\n                keepAlive: true\n                keepAlivePeriod: 25s\n                maxIdleTimeout: 60s\n")
			listenerMeta = "      metadata:\n        keepAlive: true\n        keepAlivePeriod: 25s\n        maxIdleTimeout: 60s\n"
		case "grpc":
			dialerExtra.WriteString("              metadata:\n                keepAlive: true\n                keepAlivePeriod: 25s\n")
			listenerMeta = "      metadata:\n        keepAlive: true\n        keepAlivePeriod: 25s\n"
		}

		lbStrategy := "round"
		if t.LBMode == "random" {
			lbStrategy = "random"
		}

		var irSvcs strings.Builder
		for idxP, p := range ports {
			var fwdTargetBlock strings.Builder
			if pinned, ok := portPinnedVIP[p]; ok {
				fmt.Fprintf(&fwdTargetBlock, "      nodes:\n        - name: vip-pin-%d\n          addr: \"%s:%d\"\n", p, pinned, p)
			} else if len(vipTargets) == 0 {
				fmt.Fprintf(&fwdTargetBlock, "      nodes:\n        - name: target-%d\n          addr: \"%s:%d\"\n", p, cliTarget, p)
			} else if len(vipTargets) == 1 || t.LBMode == "" || t.LBMode == "none" {
				fmt.Fprintf(&fwdTargetBlock, "      nodes:\n        - name: vip-0-%d\n          addr: \"%s:%d\"\n", p, vipTargets[0], p)
			} else if t.LBMode == "port_split" {
				dst := vipTargets[idxP%len(vipTargets)]
				fmt.Fprintf(&fwdTargetBlock, "      nodes:\n        - name: vip-split-%d\n          addr: \"%s:%d\"\n", p, dst, p)
			} else {
				fmt.Fprintf(&fwdTargetBlock, "      selector:\n        strategy: %s\n        maxFails: 1\n        failTimeout: 10s\n      nodes:\n", lbStrategy)
				for vi, dst := range vipTargets {
					fmt.Fprintf(&fwdTargetBlock, "        - name: vip-%d-%d\n          addr: \"%s:%d\"\n", vi, p, dst, p)
				}
			}
			tgtStr := fwdTargetBlock.String()
			fmt.Fprintf(&irSvcs, `  - name: fwd-tcp-%d
    addr: "%s:%d"
    handler:
      type: tcp
      chain: mc-chain
      metadata:
        readTimeout: 600s
        bufferSize: 65536
        nodelay: true
    listener:
      type: tcp
      metadata:
        readTimeout: 600s
        bufferSize: 65536
        nodelay: true
    forwarder:
%s  - name: fwd-udp-%d
    addr: "%s:%d"
    handler:
      type: udp
      chain: mc-chain
      metadata:
        ttl: 60s
        readBufferSize: 65536
    listener:
      type: udp
      metadata:
        ttl: 60s
        readBufferSize: 65536
    forwarder:
%s`, p, irBindPrefix, p, tgtStr, p, irBindPrefix, p, tgtStr)
		}

		iranYaml := fmt.Sprintf(`log:
  level: error
chains:
  - name: mc-chain
    hops:
      - name: hop-0
        nodes:
          - name: exit-0
            addr: %q
            connector:
              type: relay
              auth:
                username: "mcontrol"
                password: %q
            dialer:
              type: %s
%sservices:
%s`, formatHostPort(forAddr, t.TunnelPort), t.Token, trType, dialerExtra.String(), irSvcs.String())

		forYaml := fmt.Sprintf(`log:
  level: error
services:
  - name: mc-relay
    addr: ":%d"
    handler:
      type: relay
      auth:
        username: "mcontrol"
        password: %q
      metadata:
        readTimeout: 600s
        nodelay: true
    listener:
      type: %s
%s`, t.TunnelPort, t.Token, trType, listenerMeta)

		cleanGostIpt := fmt.Sprintf(`for ipt in iptables ip6tables; do
  command -v "$ipt" >/dev/null 2>&1 || continue
  if "$ipt"-save -t filter 2>/dev/null | grep -qE "%s([^0-9]|$)"; then
    "$ipt"-save -c -t filter 2>/dev/null | grep -vE "%s([^0-9]|$)" | "$ipt"-restore -c -w 5 -T filter 2>/dev/null || true
  fi
done
`, tag, tag)

		// Mount dedicated dummy Virtual IP interface mcvip<id> on Foreign when Virtual IPs are configured
		var forVipPrep strings.Builder
		fmt.Fprintf(&forVipPrep, "ip link del %s 2>/dev/null || true\n", vipIface)
		if len(vipTargets) > 0 {
			forVipPrep.WriteString("modprobe dummy 2>/dev/null || true\n")
			fmt.Fprintf(&forVipPrep, "ip link add %s type dummy 2>/dev/null || true\nip link set %s up 2>/dev/null || true\n", vipIface, vipIface)
			forVipPrep.WriteString("sysctl -w net.ipv4.conf.all.route_localnet=1 >/dev/null 2>&1 || true\n")
			for _, vip := range vipTargets {
				fmt.Fprintf(&forVipPrep, "ip addr replace %s/32 dev %s 2>/dev/null || ip addr replace %s/32 dev lo 2>/dev/null || true\n", vip, vipIface, vip)
			}
		}

		openForPort := fmt.Sprintf(`%s%siptables -w 2 -I INPUT -p tcp --dport %d -m comment --comment %s -j ACCEPT 2>/dev/null || true
iptables -w 2 -I INPUT -p udp --dport %d -m comment --comment %s -j ACCEPT 2>/dev/null || true
ip6tables -w 2 -I INPUT -p tcp --dport %d -m comment --comment %s -j ACCEPT 2>/dev/null || true
ip6tables -w 2 -I INPUT -p udp --dport %d -m comment --comment %s -j ACCEPT 2>/dev/null || true
`, cleanGostIpt, forVipPrep.String(), t.TunnelPort, sshclient.ShQuote(tag), t.TunnelPort, sshclient.ShQuote(tag), t.TunnelPort, sshclient.ShQuote(tag), t.TunnelPort, sshclient.ShQuote(tag))

		makeGost := func(yml, extraPrep string) string {
			prepPath := fmt.Sprintf("%s/%s-prep.sh", cfgDir, unit)
			prepUnitLine := ""
			stopVipLine := ""
			prepWrite := ""
			if strings.TrimSpace(extraPrep) != "" {
				prepWrite = fmt.Sprintf("cat <<'MC_PREPEOF' > %s\n#!/usr/bin/env bash\n%sMC_PREPEOF\nchmod 755 %s\n", prepPath, extraPrep, prepPath)
				prepUnitLine = "ExecStartPre=" + prepPath + "\n"
				stopVipLine = fmt.Sprintf("ExecStopPost=-/bin/sh -c 'ip link del %s 2>/dev/null || true'\n", vipIface)
			}
			return fmt.Sprintf(`set -e
BIN=$(command -v gost 2>/dev/null || true)
[ -z "$BIN" ] && [ -x /usr/local/bin/gost ] && BIN="/usr/local/bin/gost"
[ -n "$BIN" ] || { echo "GOST v3 binary not installed! Run Setup -> Install Static Bundle (or install GOST) first." >&2; exit 1; }
sysctl -w net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv6.bindv6only=0 >/dev/null 2>&1 || true
%s
%smkdir -p %s
%scat <<'EOF' > %s
%s
EOF
cat <<EOF > /etc/systemd/system/%s.service
[Unit]
Description=MControl GOST v3 Tunnel #%d (%s)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
OOMScoreAdjust=-500
TasksMax=infinity
IPAccounting=yes
%sExecStart=$BIN -C %s
%sRestart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable %s.service
systemctl restart %s.service
sleep 1.4
if ! systemctl is-active --quiet %s.service; then
  journalctl -u %s.service -n 15 --no-pager -o cat >&2 || true
  exit 1
fi
echo "active"
`, tunnelKernelSysctlTuning, dualStackPrep, cfgDir, prepWrite, yamlPath, yml, unit, t.ID, sanitizeSystemdDesc(t.Name), prepUnitLine, yamlPath, stopVipLine, unit, unit, unit, unit)
		}
		gostProto := "tcp"
		if trType == "quic" {
			gostProto = "udp"
		}
		return makeGost(iranYaml, buildMangleCounterPrep(tag, gostProto, t.TunnelPort, false)), makeGost(forYaml, openForPort)

	case "mpulse":
		return buildMPulseDeployScripts(t, iran, foreign, ports, unit, cfgDir, baseTrans, ipMode, iranV4, forV4, iranAddr, forAddr, bindWild, dualStackPrep, iranHasV6, forHasV6, panelID)

	case "backpack":
		return buildBackPackDeployScripts(t, iran, foreign, ports, unit, cfgDir, baseTrans, ipMode, iranV4, forV4, iranAddr, forAddr, bindWild, dualStackPrep, iranHasV6, forHasV6)

	case "eztunnel":
		return buildEZTunnelDeployScripts(t, iran, foreign, ports, unit, cfgDir, baseTrans, ipMode, iranV4, forV4, iranAddr, forAddr, bindWild, dualStackPrep, iranHasV6, forHasV6)

	case "wattun":
		// WatTunnel v4.7.0+ Encrypted Anti-DPI Tunnel (Iran client <-> Foreign server)
		var exWat backhaulExtraOpts
		if strings.TrimSpace(t.ExtraJSON) != "" {
			_ = json.Unmarshal([]byte(t.ExtraJSON), &exWat)
		}
		wtCarrier, wtRev, wtUDPDNS, wtUDPHop := normalizeWattunTransport(baseTrans)
		if exWat.WatReverse {
			wtRev = true
		}
		if exWat.WatUDPHop > 0 {
			wtUDPHop = exWat.WatUDPHop
		}
		isBareIP := wattunIsBareIPCarrier(wtCarrier)
		isPool := wtCarrier == "tcp" || wtCarrier == "tls" || wtCarrier == "ws" || wtCarrier == "wss" || wtCarrier == "h2" || wtCarrier == "h2c" || wtCarrier == "grpc" || strings.Contains(wtCarrier, "+")
		isTLS := wtCarrier == "tls" || wtCarrier == "wss" || wtCarrier == "h2" || wtCarrier == "grpc" || strings.Contains(wtCarrier, "tls") || strings.Contains(wtCarrier, "wss")
		isHTTP := wtCarrier == "ws" || wtCarrier == "wss" || wtCarrier == "h2" || wtCarrier == "h2c" || wtCarrier == "grpc"

		wtTag := fmt.Sprintf("mc_tun_%d", t.ID)
		ymlPath := fmt.Sprintf("%s/%s.yml", cfgDir, unit)
		metricsPort := 19000 + int(t.ID%1000)

		wtKey := strings.TrimSpace(t.Token)
		if len(wtKey) < 16 {
			kh := sha256.Sum256([]byte("mc-wattun-key:" + wtKey + ":" + strconv.FormatInt(t.ID, 10)))
			wtKey = hex.EncodeToString(kh[:16])
		}

		sniClean := strings.TrimSpace(exWat.SNI)
		if sniClean == "" && isTLS {
			sniClean = pickCleanAntiDPISNI(fmt.Sprintf("%d:%s", t.ID, t.Token))
		}
		fp := strings.TrimSpace(exWat.UTLSFingerprint)
		if fp == "" {
			fp = "chrome"
		}
		wtPath := strings.TrimSpace(exWat.XHTTPPath)
		if wtPath == "" {
			wtPath = "/wat"
		}
		if !strings.HasPrefix(wtPath, "/") {
			wtPath = "/" + wtPath
		}

		irBind := "0.0.0.0"
		if ipMode == "v6" || ipMode == "6to6" || ipMode == "v64" || ipMode == "dual" {
			if iranHasV6 {
				irBind = "::"
			}
		}

		var portsYml strings.Builder
		portsYml.WriteString("ports:\n")
		for _, p := range ports {
			fmt.Fprintf(&portsYml, "  - %d\n", p)
		}

		var irYml, frYml strings.Builder
		irYml.WriteString("mode: client\n")
		fmt.Fprintf(&irYml, "key: %q\n", wtKey)
		fmt.Fprintf(&irYml, "carrier: %q\n", wtCarrier)
		fmt.Fprintf(&irYml, "bind: %q\n", irBind)
		if t.ID < 9000 {
			fmt.Fprintf(&irYml, "metrics: \"127.0.0.1:%d\"\n", metricsPort)
		}

		frYml.WriteString("mode: server\n")
		fmt.Fprintf(&frYml, "key: %q\n", wtKey)
		fmt.Fprintf(&frYml, "carrier: %q\n", wtCarrier)

		if wtRev {
			irYml.WriteString("reverse: true\n")
			frYml.WriteString("reverse: true\n")
			if isBareIP {
				fmt.Fprintf(&frYml, "peer: %q\n", iranAddr)
			} else {
				fmt.Fprintf(&irYml, "listen: \":%d\"\n", t.TunnelPort)
				fmt.Fprintf(&frYml, "peer: %q\n", formatHostPort(iranAddr, t.TunnelPort))
			}
		} else {
			if isBareIP {
				fmt.Fprintf(&irYml, "peer: %q\n", forAddr)
			} else {
				fmt.Fprintf(&irYml, "peer: %q\n", formatHostPort(forAddr, t.TunnelPort))
				fmt.Fprintf(&frYml, "listen: \":%d\"\n", t.TunnelPort)
			}
		}

		if wtUDPDNS {
			irYml.WriteString("udp-dns: true\nudp-dns-edns: true\n")
			frYml.WriteString("udp-dns: true\nudp-dns-edns: true\n")
		}
		if wtUDPHop > 0 && wtCarrier == "udp" && !wtRev {
			fmt.Fprintf(&irYml, "udp-hop: %d\n", wtUDPHop)
		}
		if isTLS {
			if wtRev {
				if sniClean != "" {
					fmt.Fprintf(&frYml, "sni: %q\n", sniClean)
				}
				fmt.Fprintf(&frYml, "fp: %q\n", fp)
			} else {
				if sniClean != "" {
					fmt.Fprintf(&irYml, "sni: %q\n", sniClean)
				}
				fmt.Fprintf(&irYml, "fp: %q\n", fp)
			}
			if exWat.TLSFragment != nil && *exWat.TLSFragment {
				if wtRev {
					frYml.WriteString("tls-frag: -1\n")
				} else {
					irYml.WriteString("tls-frag: -1\n")
				}
			}
			if ech := strings.TrimSpace(exWat.WatECH); ech != "" && ech != "off" {
				if wtRev {
					fmt.Fprintf(&frYml, "ech: %q\n", ech)
				} else {
					fmt.Fprintf(&irYml, "ech: %q\n", ech)
				}
			}
		}
		if isHTTP {
			fmt.Fprintf(&irYml, "path: %q\n", wtPath)
			fmt.Fprintf(&frYml, "path: %q\n", wtPath)
			if xh := strings.TrimSpace(exWat.XHTTPHost); xh != "" {
				fmt.Fprintf(&irYml, "host: %q\n", xh)
			}
		}
		if fsni := strings.TrimSpace(exWat.WatFakeSNI); fsni != "" && (isPool || wtCarrier == "ptcp") {
			if wtRev {
				fmt.Fprintf(&frYml, "fake-sni: %q\n", fsni)
			} else {
				fmt.Fprintf(&irYml, "fake-sni: %q\n", fsni)
			}
		}
		if fec := strings.TrimSpace(exWat.WatFEC); fec == "auto" {
			irYml.WriteString("fec: \"auto\"\n")
			frYml.WriteString("fec: \"auto\"\n")
		}
		if bm := strings.TrimSpace(exWat.WatBondMode); bm != "" && strings.Contains(wtCarrier, "+") {
			fmt.Fprintf(&irYml, "bond-mode: %q\n", bm)
			fmt.Fprintf(&frYml, "bond-mode: %q\n", bm)
		}
		if exWat.MTU >= 512 && exWat.MTU <= 1400 {
			fmt.Fprintf(&irYml, "mtu: %d\n", exWat.MTU)
			fmt.Fprintf(&frYml, "mtu: %d\n", exWat.MTU)
		}
		if exWat.RateLimitMbps > 0 {
			mbPerSec := float64(exWat.RateLimitMbps) / 8.0
			if mbPerSec < 0.5 {
				mbPerSec = 0.5
			}
			fmt.Fprintf(&irYml, "max-mbps: %.2f\n", mbPerSec)
			fmt.Fprintf(&frYml, "max-mbps: %.2f\n", mbPerSec)
		}
		irYml.WriteString(portsYml.String())
		frYml.WriteString(portsYml.String())

		wtProto := "tcp"
		if wattunIsUDPBased(wtCarrier) {
			wtProto = "udp"
		}
		var irPrep, frPrep string
		if !isBareIP && t.TunnelPort > 0 {
			irPrep = buildMangleCounterPrep(wtTag, wtProto, t.TunnelPort, wtRev)
			openPort := fmt.Sprintf(`for ipt in iptables ip6tables; do
  command -v "$ipt" >/dev/null 2>&1 || continue
  "$ipt" -w 2 -C INPUT -p %[1]s --dport %[2]d -m comment --comment %[3]s -j ACCEPT 2>/dev/null || "$ipt" -w 2 -I INPUT -p %[1]s --dport %[2]d -m comment --comment %[3]s -j ACCEPT 2>/dev/null || true
done
`, wtProto, t.TunnelPort, wtTag)
			if strings.Contains(wtCarrier, "+") && strings.Contains(wtCarrier, "udp") && wtProto != "udp" {
				openPort += fmt.Sprintf(`for ipt in iptables ip6tables; do
  command -v "$ipt" >/dev/null 2>&1 || continue
  "$ipt" -w 2 -C INPUT -p udp --dport %[1]d -m comment --comment %[2]s -j ACCEPT 2>/dev/null || "$ipt" -w 2 -I INPUT -p udp --dport %[1]d -m comment --comment %[2]s -j ACCEPT 2>/dev/null || true
done
`, t.TunnelPort, wtTag)
			}
			if wtRev {
				irPrep = openPort + irPrep
			} else {
				frPrep = openPort
			}
		}

		makeWat := func(yml, extraPrep, sideRole string) string {
			prepPath := fmt.Sprintf("%s/%s-prep.sh", cfgDir, unit)
			prepWrite := ""
			prepUnitLine := ""
			if strings.TrimSpace(extraPrep) != "" {
				prepWrite = fmt.Sprintf("cat <<'MC_PREPEOF' > %s\n#!/usr/bin/env bash\n%sMC_PREPEOF\nchmod 755 %s\n", prepPath, extraPrep, prepPath)
				prepUnitLine = "ExecStartPre=" + prepPath + "\n"
			}
			return fmt.Sprintf(`set -e
BIN=$(command -v wattun 2>/dev/null || true)
[ -z "$BIN" ] && [ -x /usr/local/bin/wattun ] && BIN="/usr/local/bin/wattun"
[ -n "$BIN" ] || { echo "WatTunnel binary (wattun) not installed! Run Setup -> Install Static Bundle (or install WatTunnel) first." >&2; exit 1; }
%s
%smkdir -p %s
%scat <<'EOF' > %s
%sEOF
chmod 600 %s
cat <<EOF > /etc/systemd/system/%s.service
[Unit]
Description=MControl WatTunnel %s #%d (%s)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=root
OOMScoreAdjust=-500
TasksMax=infinity
IPAccounting=yes
%sExecStart=$BIN -config %s
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable %s.service
systemctl restart %s.service
sleep 1.4
if ! systemctl is-active --quiet %s.service; then
  journalctl -u %s.service -n 15 --no-pager -o cat >&2 || true
  exit 1
fi
echo "active"
`, tunnelKernelSysctlTuning, dualStackPrep, cfgDir, prepWrite, ymlPath, yml, ymlPath, unit, sideRole, t.ID, sanitizeSystemdDesc(t.Name), prepUnitLine, ymlPath, unit, unit, unit, unit)
		}
		return makeWat(irYml.String(), irPrep, "Client"), makeWat(frYml.String(), frPrep, "Server")

	case "paqet":
		// Official hanselime/paqet (https://github.com/hanselime/paqet) YAML schema:
		// - Key MUST live under `transport.key` (NOT under `transport.kcp`)!
		// - Supports IPv4 and IPv6 raw pcap/packet crafting with NOTRACK + mangle RST DROP.
		// - Exposes full KCP modes (normal/fast/fast2/fast3/manual), TCP flags, conn, windows, FEC, SMUX & forward protocol.
		var exPq backhaulExtraOpts
		if strings.TrimSpace(t.ExtraJSON) != "" {
			_ = json.Unmarshal([]byte(t.ExtraJSON), &exPq)
		}
		tag := fmt.Sprintf("mc_tun_%d", t.ID)
		yamlPath := fmt.Sprintf("%s/%s.yaml", cfgDir, unit)

		// Preset resolution from t.Transport (fast/fast2/fast3/normal/syn/fec/manual/kcp) overridden by explicit ExtraJSON fields
		pqTr := strings.ToLower(strings.TrimSpace(baseTrans))
		pqMode := strings.ToLower(strings.TrimSpace(exPq.PaqetMode))
		if pqMode == "" {
			switch pqTr {
			case "fast2", "fast3", "normal", "manual":
				pqMode = pqTr
			default:
				pqMode = "fast"
			}
		}
		switch pqMode {
		case "normal", "fast", "fast2", "fast3", "manual":
		default:
			pqMode = "fast"
		}
		pqConn := exPq.PaqetConn
		if pqConn < 1 || pqConn > 256 {
			pqConn = 3
		}
		pqBlock := strings.ToLower(strings.TrimSpace(exPq.PaqetBlock))
		switch pqBlock {
		case "aes-128-gcm", "aes", "aes-128", "aes-192", "salsa20", "sm4", "blowfish", "twofish", "xor", "none", "null":
		default:
			pqBlock = "aes-128-gcm"
		}
		pqTCPBuf := exPq.PaqetTCPBuf
		if pqTCPBuf < 4096 || pqTCPBuf > 64*1024*1024 {
			pqTCPBuf = 32768
		}
		pqUDPBuf := exPq.PaqetUDPBuf
		if pqUDPBuf < 4096 || pqUDPBuf > 64*1024*1024 {
			pqUDPBuf = 16384
		}
		pqLocalFlag := strings.TrimSpace(exPq.PaqetLocalFlag)
		pqRemoteFlag := strings.TrimSpace(exPq.PaqetRemoteFlag)
		if pqLocalFlag == "" {
			if pqTr == "syn" {
				pqLocalFlag = "S"
			} else {
				pqLocalFlag = "PA"
			}
		}
		if pqRemoteFlag == "" {
			if pqTr == "syn" {
				pqRemoteFlag = "SA"
			} else {
				pqRemoteFlag = "PA"
			}
		}
		formatTCPFlagsYAML := func(raw, def string) string {
			var list []string
			for _, part := range strings.Split(raw, ",") {
				tok := strings.ToUpper(strings.TrimSpace(part))
				clean := ""
				for _, ch := range tok {
					if strings.ContainsRune("FSRPAUECN", ch) {
						clean += string(ch)
					}
				}
				if clean != "" {
					list = append(list, `"`+clean+`"`)
				}
			}
			if len(list) == 0 {
				list = []string{`"` + def + `"`}
			}
			return "[" + strings.Join(list, ", ") + "]"
		}
		cliLocalFlagYAML := formatTCPFlagsYAML(pqLocalFlag, "PA")
		cliRemoteFlagYAML := formatTCPFlagsYAML(pqRemoteFlag, "PA")
		// Server local_flag replies using what client expects as remote_flag (e.g. SA when client sends S/expects SA)
		srvLocalFlagYAML := cliRemoteFlagYAML
		srvRemoteFlagYAML := cliLocalFlagYAML

		pqMTU := exPq.PaqetMTU
		if pqMTU == 0 && exPq.MTU >= 576 && exPq.MTU <= 1500 {
			pqMTU = exPq.MTU
		}
		if pqMTU < 576 || pqMTU > 1500 {
			pqMTU = 1350
		}
		srvRcvwnd, srvSndwnd := exPq.PaqetRcvwnd, exPq.PaqetSndwnd
		cliRcvwnd, cliSndwnd := exPq.PaqetRcvwnd, exPq.PaqetSndwnd
		if srvRcvwnd < 1 || srvRcvwnd > 32768 {
			srvRcvwnd = 1024
		}
		if srvSndwnd < 1 || srvSndwnd > 32768 {
			srvSndwnd = 1024
		}
		if cliRcvwnd < 1 || cliRcvwnd > 32768 {
			cliRcvwnd = 512
		}
		if cliSndwnd < 1 || cliSndwnd > 32768 {
			cliSndwnd = 128
		}
		pqDshard, pqPshard := exPq.PaqetDshard, exPq.PaqetPshard
		if pqDshard == 0 && pqPshard == 0 && pqTr == "fec" {
			pqDshard, pqPshard = 10, 3
		}
		srvSockbuf := exPq.PaqetSockbuf
		cliSockbuf := exPq.PaqetSockbuf
		if srvSockbuf < 1024 || srvSockbuf > 100*1024*1024 {
			srvSockbuf = 8388608
		}
		if cliSockbuf < 1024 || cliSockbuf > 100*1024*1024 {
			cliSockbuf = 4194304
		}
		pqSmuxbuf := exPq.PaqetSmuxbuf
		if pqSmuxbuf < 1024 {
			pqSmuxbuf = 4194304
		}
		pqStreambuf := exPq.PaqetStreambuf
		if pqStreambuf < 1024 {
			pqStreambuf = 2097152
		}
		pqKalive := exPq.PaqetSmuxkalive
		if pqKalive < 1 {
			pqKalive = 2
		}
		pqKtimeout := exPq.PaqetSmuxktimeout
		if pqKtimeout < 2 {
			pqKtimeout = 8
		}
		buildKCPYAML := func(rcvwnd, sndwnd int) string {
			var kb strings.Builder
			// Include key + block inside kcp (required by behzadea12 v3.12.9 optimized core) alongside transport.key (for hanselime fallback).
			kb.WriteString(fmt.Sprintf("    block: %q\n    key: \"${PAQ_TOK}\"\n", pqBlock))
			kb.WriteString(fmt.Sprintf("    mode: %q\n", pqMode))
			if pqMode == "manual" {
				nd := 1
				if exPq.PaqetNoDelay != nil {
					nd = *exPq.PaqetNoDelay
				}
				iv := exPq.PaqetInterval
				if iv < 10 || iv > 5000 {
					iv = 10
				}
				rs := 2
				if exPq.PaqetResend != nil {
					rs = *exPq.PaqetResend
				}
				nc := 1
				if exPq.PaqetNoCongestion != nil {
					nc = *exPq.PaqetNoCongestion
				}
				wd := false
				if exPq.PaqetWDelay != nil {
					wd = *exPq.PaqetWDelay
				}
				an := true
				if exPq.PaqetAckNoDelay != nil {
					an = *exPq.PaqetAckNoDelay
				}
				kb.WriteString(fmt.Sprintf("    nodelay: %d\n    interval: %d\n    resend: %d\n    nocongestion: %d\n    wdelay: %v\n    acknodelay: %v\n", nd, iv, rs, nc, wd, an))
			}
			kb.WriteString(fmt.Sprintf("    mtu: %d\n    rcvwnd: %d\n    sndwnd: %d\n", pqMTU, rcvwnd, sndwnd))
			if pqDshard > 0 && pqPshard > 0 {
				kb.WriteString(fmt.Sprintf("    dshard: %d\n    pshard: %d\n", pqDshard, pqPshard))
			}
			kb.WriteString(fmt.Sprintf("    smuxbuf: %d\n    streambuf: %d\n    smuxkalive: %d\n    smuxktimeout: %d\n", pqSmuxbuf, pqStreambuf, pqKalive, pqKtimeout))
			return kb.String()
		}

		fwdProto := strings.ToLower(strings.TrimSpace(exPq.PaqetFwdProto))
		var fwdYaml strings.Builder
		for _, p := range ports {
			if p == t.TunnelPort {
				continue
			}
			switch fwdProto {
			case "tcp":
				fwdYaml.WriteString(fmt.Sprintf("  - listen: \"0.0.0.0:%d\"\n    target: \"127.0.0.1:%d\"\n    protocol: \"tcp\"\n", p, p))
			case "udp":
				fwdYaml.WriteString(fmt.Sprintf("  - listen: \"0.0.0.0:%d\"\n    target: \"127.0.0.1:%d\"\n    protocol: \"udp\"\n", p, p))
			case "datagram":
				fwdYaml.WriteString(fmt.Sprintf("  - listen: \"0.0.0.0:%d\"\n    target: \"127.0.0.1:%d\"\n    protocol: \"datagram\"\n", p, p))
			default: // "both" (TCP + UDP over KCP)
				fwdYaml.WriteString(fmt.Sprintf("  - listen: \"0.0.0.0:%d\"\n    target: \"127.0.0.1:%d\"\n    protocol: \"tcp\"\n", p, p))
				fwdYaml.WriteString(fmt.Sprintf("  - listen: \"0.0.0.0:%d\"\n    target: \"127.0.0.1:%d\"\n    protocol: \"udp\"\n", p, p))
			}
		}

		useV6Paqet := (ipMode == "v6" || ipMode == "6to6") && iranHasV6 && forHasV6
		paqetServerHost := forAddr
		if useV6Paqet {
			paqetServerHost = strings.Trim(strings.TrimSpace(foreign.IPv6), "[]")
		} else {
			paqetServerHost = strings.Trim(strings.TrimSpace(forV4), "[]")
		}
		if (ipMode == "gre" || ipMode == "vxlan") && t.Subnet != "" {
			paqetServerHost = t.Subnet + ".2"
			useV6Paqet = false
		}
		iptBin := "iptables"
		iptSave := "iptables-save"
		iptRestore := "iptables-restore"
		if useV6Paqet {
			iptBin = "ip6tables"
			iptSave = "ip6tables-save"
			iptRestore = "ip6tables-restore"
		}
		cleanPaqetIpt := fmt.Sprintf(`for tbl in raw mangle; do
  if %s -t "$tbl" 2>/dev/null | grep -qE "%s([^0-9]|$)"; then
    %s -c -t "$tbl" 2>/dev/null | grep -vE "%s([^0-9]|$)" | %s -c -w 5 -T "$tbl" 2>/dev/null || %s -c -t "$tbl" 2>/dev/null | grep -vE "%s([^0-9]|$)" | %s -c -w 5 2>/dev/null || true
  fi
done
`, iptSave, tag, iptSave, tag, iptRestore, iptSave, tag, iptRestore)

		paqLibpcapCheck := `if ! "$BIN" version >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive timeout 25 apt-get -o Acquire::ForceIPv4=true -qq update >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive timeout 35 apt-get -o Acquire::ForceIPv4=true -qq install -y libpcap0.8 >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive timeout 35 apt-get -o Acquire::ForceIPv4=true -qq install -y libpcap0.8t64 >/dev/null 2>&1 || true
  elif command -v dnf >/dev/null 2>&1; then
    timeout 30 dnf install -y libpcap >/dev/null 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then
    timeout 30 yum install -y libpcap >/dev/null 2>&1 || true
  elif command -v apk >/dev/null 2>&1; then
    timeout 20 apk add --no-cache libpcap >/dev/null 2>&1 || true
  fi
  if ! ldconfig -p 2>/dev/null | grep -q 'libpcap\.so\.0\.8'; then
    for _ld in /usr/lib64 /usr/lib /lib64 /lib /usr/lib/x86_64-linux-gnu /usr/lib/aarch64-linux-gnu; do
      [ -e "$_ld/libpcap.so.1" ] && [ ! -e "$_ld/libpcap.so.0.8" ] && ln -sf libpcap.so.1 "$_ld/libpcap.so.0.8" 2>/dev/null || true
    done
  fi
  ldconfig >/dev/null 2>&1 || true
fi`

		paqTokClean := strings.NewReplacer("\r", "", "\n", "", "\"", "", "\\", "").Replace(t.Token)

		// Network block generator (IPv4 or IPv6)
		srvNetDetect := `IFACE=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1);exit}}')
LIP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1);exit}}')
GW=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="via"){print $(i+1);exit}}')
[ -n "$GW" ] && ping -c 1 -W 1 "$GW" >/dev/null 2>&1 || true
MAC=$(ip -4 neigh show "$GW" dev "$IFACE" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="lladdr"){print $(i+1);exit}}')
[ -n "$MAC" ] || MAC=$(ip neigh show dev "$IFACE" 2>/dev/null | awk '/lladdr/{print $5; exit}')`
		srvNetYAML := fmt.Sprintf("  ipv4:\n    addr: \"${LIP}:%d\"\n    router_mac: \"${MAC}\"", t.TunnelPort)

		cliNetDetect := `if ! [[ "$PAQ_SRV" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  PAQ_SRV=$(getent ahostsv4 "$PAQ_SRV" 2>/dev/null | awk '{print $1; exit}' || echo "$PAQ_SRV")
fi
IFACE=$(ip -4 route get "$PAQ_SRV" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1);exit}}')
LIP=$(ip -4 route get "$PAQ_SRV" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1);exit}}')
GW=$(ip -4 route get "$PAQ_SRV" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="via"){print $(i+1);exit}}')
[ -n "$GW" ] && ping -c 1 -W 1 "$GW" >/dev/null 2>&1 || true
MAC=$(ip -4 neigh show "$GW" dev "$IFACE" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="lladdr"){print $(i+1);exit}}')
[ -n "$MAC" ] || MAC=$(ip neigh show dev "$IFACE" 2>/dev/null | awk '/lladdr/{print $5; exit}')`
		cliNetYAML := "  ipv4:\n    addr: \"${LIP}:0\"\n    router_mac: \"${MAC}\""
		cliSrvAddrYAML := fmt.Sprintf("\"${PAQ_SRV}:%d\"", t.TunnelPort)

		if useV6Paqet {
			srvNetDetect = `IFACE=$(ip -6 route get 2606:4700:4700::1111 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1);exit}}')
LIP=$(ip -6 route get 2606:4700:4700::1111 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1);exit}}')
GW=$(ip -6 route get 2606:4700:4700::1111 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="via"){print $(i+1);exit}}')
[ -n "$GW" ] && ping -6 -c 1 -W 1 "${GW}%${IFACE}" >/dev/null 2>&1 || true
MAC=$(ip -6 neigh show "$GW" dev "$IFACE" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="lladdr"){print $(i+1);exit}}')
[ -n "$MAC" ] || MAC=$(ip neigh show dev "$IFACE" 2>/dev/null | awk '/lladdr/{print $5; exit}')`
			srvNetYAML = fmt.Sprintf("  ipv6:\n    addr: \"[${LIP}]:%d\"\n    router_mac: \"${MAC}\"", t.TunnelPort)

			cliNetDetect = `IFACE=$(ip -6 route get "$PAQ_SRV" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1);exit}}')
LIP=$(ip -6 route get "$PAQ_SRV" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1);exit}}')
GW=$(ip -6 route get "$PAQ_SRV" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="via"){print $(i+1);exit}}')
[ -n "$GW" ] && ping -6 -c 1 -W 1 "${GW}%${IFACE}" >/dev/null 2>&1 || true
MAC=$(ip -6 neigh show "$GW" dev "$IFACE" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="lladdr"){print $(i+1);exit}}')
[ -n "$MAC" ] || MAC=$(ip neigh show dev "$IFACE" 2>/dev/null | awk '/lladdr/{print $5; exit}')`
			cliNetYAML = "  ipv6:\n    addr: \"[${LIP}]:0\"\n    router_mac: \"${MAC}\""
			cliSrvAddrYAML = fmt.Sprintf("\"[${PAQ_SRV}]:%d\"", t.TunnelPort)
		}

		forCmd := fmt.Sprintf(`set -e
BIN=$(command -v paqet 2>/dev/null || true)
[ -z "$BIN" ] && [ -x /usr/local/bin/paqet ] && BIN="/usr/local/bin/paqet"
[ -n "$BIN" ] || { echo "Paqet binary not installed! Run Setup -> Install Static Bundle first." >&2; exit 1; }
%s
%s
mkdir -p %s
PAQ_TOK=%s
%s
[ -n "$IFACE" ] && [ -n "$LIP" ] && [ -n "$MAC" ] || { echo "Could not detect network interface/IP/gateway MAC for Paqet server" >&2; exit 1; }
cat <<EOF > %s
role: "server"
log:
  level: "info"
listen:
  addr: ":%d"
network:
  interface: "${IFACE}"
%s
  tcp:
    local_flag: %s
    remote_flag: %s
  pcap:
    sockbuf: %d
transport:
  protocol: "kcp"
  conn: %d
  tcpbuf: %d
  udpbuf: %d
  key: "${PAQ_TOK}"
  kcp:
%sEOF
chmod 600 %s
cat <<'MC_PAQ_PREP' > %s/%s-prep.sh
#!/usr/bin/env bash
%s%s -w 5 -t raw -A PREROUTING -p tcp --dport %d -j NOTRACK -m comment --comment %s 2>/dev/null || true
%s -w 5 -t raw -A OUTPUT -p tcp --sport %d -j NOTRACK -m comment --comment %s 2>/dev/null || true
%s -w 5 -t mangle -A OUTPUT -p tcp --sport %d --tcp-flags RST RST -j DROP -m comment --comment %s 2>/dev/null || true
MC_PAQ_PREP
chmod 755 %s/%s-prep.sh
cat <<EOF > /etc/systemd/system/%s.service
[Unit]
Description=MControl Paqet Server %d (%s)
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=root
OOMScoreAdjust=-500
TasksMax=infinity
IPAccounting=yes
ExecStartPre=%s/%s-prep.sh
ExecStart=$BIN run -c %s
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable %s.service
systemctl restart %s.service
sleep 1.4
if ! systemctl is-active --quiet %s.service; then
  journalctl -u %s.service -n 20 --no-pager -o cat >&2 || true
  exit 1
fi
echo "active"
`, paqLibpcapCheck, tunnelKernelSysctlTuning, cfgDir, sshclient.ShQuote(paqTokClean), srvNetDetect,
			yamlPath, t.TunnelPort, srvNetYAML, srvLocalFlagYAML, srvRemoteFlagYAML, srvSockbuf, pqConn, pqTCPBuf, pqUDPBuf, buildKCPYAML(srvRcvwnd, srvSndwnd), yamlPath,
			cfgDir, unit, cleanPaqetIpt,
			iptBin, t.TunnelPort, tag, iptBin, t.TunnelPort, tag, iptBin, t.TunnelPort, tag,
			cfgDir, unit,
			unit, t.ID, sanitizeSystemdDesc(t.Name), cfgDir, unit, yamlPath, unit, unit, unit, unit)

		iranCmd := fmt.Sprintf(`set -e
BIN=$(command -v paqet 2>/dev/null || true)
[ -z "$BIN" ] && [ -x /usr/local/bin/paqet ] && BIN="/usr/local/bin/paqet"
[ -n "$BIN" ] || { echo "Paqet binary not installed! Run Setup -> Install Static Bundle first." >&2; exit 1; }
%s
%s
mkdir -p %s
PAQ_TOK=%s
PAQ_SRV=%s
%s
[ -n "$IFACE" ] && [ -n "$LIP" ] && [ -n "$MAC" ] || { echo "Could not detect network interface/IP/gateway MAC for Paqet client" >&2; exit 1; }
cat <<EOF > %s
role: "client"
log:
  level: "info"
forward:
%snetwork:
  interface: "${IFACE}"
%s
  tcp:
    local_flag: %s
    remote_flag: %s
  pcap:
    sockbuf: %d
server:
  addr: %s
transport:
  protocol: "kcp"
  conn: %d
  tcpbuf: %d
  udpbuf: %d
  key: "${PAQ_TOK}"
  kcp:
%sEOF
chmod 600 %s
cat <<MC_PAQ_PREP > %s/%s-prep.sh
#!/usr/bin/env bash
PAQ_SRV="${PAQ_SRV}"
MC_PAQ_PREP
cat <<'MC_PAQ_BODY' >> %s/%s-prep.sh
%s%s -w 5 -t raw -A PREROUTING -s "$PAQ_SRV" -p tcp --sport %d -j NOTRACK -m comment --comment %s 2>/dev/null || true
%s -w 5 -t raw -A OUTPUT -d "$PAQ_SRV" -p tcp --dport %d -j NOTRACK -m comment --comment %s 2>/dev/null || true
%s -w 5 -t mangle -A OUTPUT -d "$PAQ_SRV" -p tcp --dport %d --tcp-flags RST RST -j DROP -m comment --comment %s 2>/dev/null || true
%s -w 5 -t mangle -A INPUT -s "$PAQ_SRV" -p tcp --sport %d -m comment --comment %s_rx 2>/dev/null || true
%s -w 5 -t mangle -A OUTPUT -d "$PAQ_SRV" -p tcp --dport %d -m comment --comment %s_tx 2>/dev/null || true
MC_PAQ_BODY
chmod 755 %s/%s-prep.sh
cat <<EOF > /etc/systemd/system/%s.service
[Unit]
Description=MControl Paqet Client %d (%s)
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=root
OOMScoreAdjust=-500
TasksMax=infinity
IPAccounting=yes
ExecStartPre=%s/%s-prep.sh
ExecStart=$BIN run -c %s
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable %s.service
systemctl restart %s.service
sleep 1.4
if ! systemctl is-active --quiet %s.service; then
  journalctl -u %s.service -n 20 --no-pager -o cat >&2 || true
  exit 1
fi
echo "active"
`, paqLibpcapCheck, tunnelKernelSysctlTuning, cfgDir, sshclient.ShQuote(paqTokClean), sshclient.ShQuote(paqetServerHost), cliNetDetect,
			yamlPath, fwdYaml.String(), cliNetYAML, cliLocalFlagYAML, cliRemoteFlagYAML, cliSockbuf, cliSrvAddrYAML, pqConn, pqTCPBuf, pqUDPBuf, buildKCPYAML(cliRcvwnd, cliSndwnd), yamlPath,
			cfgDir, unit, cfgDir, unit, cleanPaqetIpt,
			iptBin, t.TunnelPort, tag, iptBin, t.TunnelPort, tag, iptBin, t.TunnelPort, tag, iptBin, t.TunnelPort, tag, iptBin, t.TunnelPort, tag,
			cfgDir, unit,
			unit, t.ID, sanitizeSystemdDesc(t.Name), cfgDir, unit, yamlPath, unit, unit, unit, unit)
		return iranCmd, forCmd

	default:
		var ex backhaulExtraOpts
		if strings.TrimSpace(t.ExtraJSON) != "" {
			_ = json.Unmarshal([]byte(t.ExtraJSON), &ex)
		}
		if strings.TrimSpace(t.Subnet) == "" {
			t.Subnet = fmt.Sprintf("10.10.%d", (t.ID%240)+10)
		}
		ifName := fmt.Sprintf("mctun%d", t.ID)
		sitName := fmt.Sprintf("sit_%s", ifName)
		iranLocal := t.Subnet + ".1/30"
		forLocal := t.Subnet + ".2/30"
		forPeerIP := t.Subnet + ".2"
		tag := fmt.Sprintf("mc_tun_%d", t.ID)
		isV6Outer := (t.Engine == "ip6gre" || ipMode == "6to6" || ipMode == "v6") && ipMode != "6to4"
		mtuVal := ex.MTU
		if mtuVal < 900 || mtuVal > 1500 {
			switch t.Engine {
			case "ipip":
				if isV6Outer {
					mtuVal = 1440
				} else {
					mtuVal = 1480
				}
			case "vxlan":
				if isV6Outer {
					mtuVal = 1430
				} else {
					mtuVal = 1450
				}
			default:
				if ipMode == "6to4" {
					mtuVal = 1420
				} else {
					mtuVal = 1436
				}
			}
			if ex.KernelIPsec != "" {
				mtuVal -= 64
			}
		}
		useFOU := ex.KernelEncap == "fou" && (t.Engine == "gre" || t.Engine == "ipip") && !isV6Outer && ipMode != "6to4"
		fouPort := t.TunnelPort
		if fouPort <= 0 {
			fouPort = 5500 + int(t.ID%500)
		}

		// Runtime IP resolver helper inside bash script:
		// Resolves hostnames to IPv4/IPv6 AND auto-detects actual local NIC IP when behind NAT
		mkAddrResolve := func(cfgLocal, cfgRemote string, v6 bool) string {
			if v6 {
				return fmt.Sprintf(`CFG_L=%s
CFG_R=%s
REMOTE_IP="$CFG_R"
if [[ "$REMOTE_IP" != *:* ]]; then
  REMOTE_IP=$(getent ahostsv6 "$CFG_R" 2>/dev/null | awk '{print $1; exit}' || echo "$CFG_R")
fi
LOCAL_IP="$CFG_L"
if [[ "$LOCAL_IP" != *:* ]] || [ -z "$(ip -6 -o addr show to "$LOCAL_IP" 2>/dev/null)" ]; then
  DET_L=$(ip -6 route get "$REMOTE_IP" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
  [ -z "$DET_L" ] && DET_L=$(ip -6 -o addr show scope global 2>/dev/null | grep -v -E 'temporary|deprecated|tentative' | awk '{split($4,a,"/"); print a[1]; exit}')
  [ -n "$DET_L" ] && LOCAL_IP="$DET_L"
fi
ETH_DEV=$(ip -6 route get "$REMOTE_IP" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
[ -z "$ETH_DEV" ] && ETH_DEV=$(ip -6 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
`, sshclient.ShQuote(cfgLocal), sshclient.ShQuote(cfgRemote))
			}
			return fmt.Sprintf(`CFG_L=%s
CFG_R=%s
REMOTE_IP="$CFG_R"
if ! [[ "$REMOTE_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  REMOTE_IP=$(getent ahostsv4 "$CFG_R" 2>/dev/null | awk '{print $1; exit}' || echo "$CFG_R")
fi
LOCAL_IP="$CFG_L"
if ! [[ "$LOCAL_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || ! ip -4 addr show 2>/dev/null | grep -qF "inet ${LOCAL_IP}/"; then
  DET_L=$(ip -4 route get "$REMOTE_IP" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
  [ -z "$DET_L" ] && DET_L=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
  [ -n "$DET_L" ] && LOCAL_IP="$DET_L"
fi
ETH_DEV=$(ip -4 route get "$REMOTE_IP" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
[ -z "$ETH_DEV" ] && ETH_DEV=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
`, sshclient.ShQuote(cfgLocal), sshclient.ShQuote(cfgRemote))
		}

		var iranLink, forLink, iranPre, forPre, iranPost, forPost string
		iranPre = mkAddrResolve(iranAddr, forAddr, isV6Outer)
		forPre = mkAddrResolve(forAddr, iranAddr, isV6Outer)

		switch t.Engine {
		case "vxlan":
			vni := 100 + t.ID
			udpOpen := fmt.Sprintf("iptables -w 2 -I INPUT -p udp --dport %d -m comment --comment %s -j ACCEPT 2>/dev/null || true\nip6tables -w 2 -I INPUT -p udp --dport %d -m comment --comment %s -j ACCEPT 2>/dev/null || true\n", t.TunnelPort, sshclient.ShQuote(tag), t.TunnelPort, sshclient.ShQuote(tag))
			iranPost += udpOpen
			forPost += udpOpen
			vxCmd := fmt.Sprintf(`VX_ARGS=(type vxlan id %d remote "$REMOTE_IP" local "$LOCAL_IP" dstport %d)
[ -n "$ETH_DEV" ] && VX_ARGS+=(dev "$ETH_DEV")
ip link add %s "${VX_ARGS[@]}" 2>/dev/null || ip link add %s type vxlan id %d remote "$REMOTE_IP" local "$LOCAL_IP" dstport %d`, vni, t.TunnelPort, ifName, ifName, vni, t.TunnelPort)
			iranPost += fmt.Sprintf("ip -4 neigh flush dev %s 2>/dev/null || true\n", ifName)
			forPost += fmt.Sprintf("ip -4 neigh flush dev %s 2>/dev/null || true\n", ifName)
			iranLink = vxCmd
			forLink = vxCmd
		case "ipip":
			if isV6Outer {
				ipip6 := fmt.Sprintf(`modprobe ip6_tunnel 2>/dev/null || true
ip -6 tunnel add %s mode ipip6 remote "$REMOTE_IP" local "$LOCAL_IP" encaplimit none 2>/dev/null || ip -6 tunnel add %s mode ipip6 remote "$REMOTE_IP" local "$LOCAL_IP"`, ifName, ifName)
				iranLink = ipip6
				forLink = ipip6
			} else if useFOU {
				fouSetup := fmt.Sprintf("modprobe fou 2>/dev/null || true\nip fou add port %d ipproto 4 2>/dev/null || true\n", fouPort)
				iranPre += fouSetup
				forPre += fouSetup
				fouLink := fmt.Sprintf(`ip link add %s type ipip remote "$REMOTE_IP" local "$LOCAL_IP" ttl 255 encap fou encap-sport auto encap-dport %d`, ifName, fouPort)
				iranLink = fouLink
				forLink = fouLink
			} else {
				ipip4 := fmt.Sprintf(`ip tunnel add %s mode ipip remote "$REMOTE_IP" local "$LOCAL_IP" ttl 255`, ifName)
				iranLink = ipip4
				forLink = ipip4
			}
		default:
			if ipMode == "6to4" {
				// True 6to4 IP6GRE: SIT IPv6-in-IPv4 outer tunnel + deterministic ULA IPv6 + ip6gre inner tunnel
				h6 := sha256.Sum256([]byte("mc-6to4:" + t.Token + ":" + strconv.FormatInt(t.ID, 10)))
				pfx6 := fmt.Sprintf("fd%02x:%02x%02x:%02x%02x:%02x%02x", h6[0], h6[1], h6[2], h6[3], h6[4], h6[5], h6[6])
				ir6 := pfx6 + "::1"
				fr6 := pfx6 + "::2"
				iranLink = fmt.Sprintf(`modprobe sit 2>/dev/null || true
ip tunnel del %s 2>/dev/null || true
ip link del %s 2>/dev/null || true
ip tunnel add %s mode sit remote "$REMOTE_IP" local "$LOCAL_IP" ttl 255
ip link set dev %s mtu 1480 up
ip -6 addr add %s/64 dev %s nodad 2>/dev/null || ip -6 addr add %s/64 dev %s
ip -6 tunnel add %s mode ip6gre remote %s local %s key %d encaplimit none 2>/dev/null || ip -6 tunnel add %s mode ip6gre remote %s local %s key %d`,
					sitName, sitName, sitName, sitName, ir6, sitName, ir6, sitName, ifName, fr6, ir6, t.ID, ifName, fr6, ir6, t.ID)
				forLink = fmt.Sprintf(`modprobe sit 2>/dev/null || true
ip tunnel del %s 2>/dev/null || true
ip link del %s 2>/dev/null || true
ip tunnel add %s mode sit remote "$REMOTE_IP" local "$LOCAL_IP" ttl 255
ip link set dev %s mtu 1480 up
ip -6 addr add %s/64 dev %s nodad 2>/dev/null || ip -6 addr add %s/64 dev %s
ip -6 tunnel add %s mode ip6gre remote %s local %s key %d encaplimit none 2>/dev/null || ip -6 tunnel add %s mode ip6gre remote %s local %s key %d`,
					sitName, sitName, sitName, sitName, fr6, sitName, fr6, sitName, ifName, ir6, fr6, t.ID, ifName, ir6, fr6, t.ID)
			} else if isV6Outer {
				gre6 := fmt.Sprintf(`ip -6 tunnel add %s mode ip6gre remote "$REMOTE_IP" local "$LOCAL_IP" key %d encaplimit none 2>/dev/null || ip -6 tunnel add %s mode ip6gre remote "$REMOTE_IP" local "$LOCAL_IP" key %d 2>/dev/null || ip link add %s type ip6gre remote "$REMOTE_IP" local "$LOCAL_IP" ikey %d okey %d`,
					ifName, t.ID, ifName, t.ID, ifName, t.ID, t.ID)
				iranLink = gre6
				forLink = gre6
			} else if useFOU {
				fouSetup := fmt.Sprintf("modprobe fou 2>/dev/null || true\nip fou add port %d ipproto 47 2>/dev/null || true\n", fouPort)
				iranPre += fouSetup
				forPre += fouSetup
				fouLink := fmt.Sprintf(`ip link add %s type gre remote "$REMOTE_IP" local "$LOCAL_IP" key %d ttl 255 encap fou encap-sport auto encap-dport %d`, ifName, t.ID, fouPort)
				iranLink = fouLink
				forLink = fouLink
			} else {
				gre4 := fmt.Sprintf(`ip tunnel add %s mode gre remote "$REMOTE_IP" local "$LOCAL_IP" ttl 255 key %d 2>/dev/null || ip link add %s type gre remote "$REMOTE_IP" local "$LOCAL_IP" ttl 255 ikey %d okey %d`,
					ifName, t.ID, ifName, t.ID, t.ID)
				iranLink = gre4
				forLink = gre4
			}
		}

		if ex.KernelIPsec != "" {
			ipsecSetup := func(spiOut, spiIn uint32) string {
				kOut := sha256.Sum256([]byte(fmt.Sprintf("mc-xfrm:%s:%d", t.Token, spiOut)))
				kIn := sha256.Sum256([]byte(fmt.Sprintf("mc-xfrm:%s:%d", t.Token, spiIn)))
				aeadOut, aeadIn := "", ""
				switch ex.KernelIPsec {
				case "aes-gcm-256":
					aeadOut = fmt.Sprintf("aead 'rfc4106(gcm(aes))' 0x%x%08x 128", kOut[:], spiOut)
					aeadIn = fmt.Sprintf("aead 'rfc4106(gcm(aes))' 0x%x%08x 128", kIn[:], spiIn)
				case "chacha20":
					aeadOut = fmt.Sprintf("aead 'rfc7539esp(chacha20,poly1305)' 0x%x%08x 128", kOut[:], spiOut)
					aeadIn = fmt.Sprintf("aead 'rfc7539esp(chacha20,poly1305)' 0x%x%08x 128", kIn[:], spiIn)
				default:
					aeadOut = fmt.Sprintf("aead 'rfc4106(gcm(aes))' 0x%x%08x 128", kOut[:16], spiOut)
					aeadIn = fmt.Sprintf("aead 'rfc4106(gcm(aes))' 0x%x%08x 128", kIn[:16], spiIn)
				}
				xproto := "gre"
				if t.Engine == "ipip" {
					xproto = "ipencap"
				} else if ipMode == "6to4" {
					xproto = "41"
				} else if t.Engine == "vxlan" || useFOU {
					udpPort := t.TunnelPort
					if useFOU && fouPort > 0 {
						udpPort = fouPort
					}
					if udpPort > 0 {
						xproto = fmt.Sprintf("udp dport %d", udpPort)
					} else {
						xproto = "udp"
					}
				}
				return fmt.Sprintf(`modprobe esp4 esp6 xfrm_user 2>/dev/null || true
ip xfrm state delete src "$LOCAL_IP" dst "$REMOTE_IP" proto esp spi 0x%x 2>/dev/null || true
ip xfrm state delete src "$REMOTE_IP" dst "$LOCAL_IP" proto esp spi 0x%x 2>/dev/null || true
ip xfrm policy delete src "$LOCAL_IP" dst "$REMOTE_IP" proto %s dir out 2>/dev/null || true
ip xfrm policy delete src "$REMOTE_IP" dst "$LOCAL_IP" proto %s dir in 2>/dev/null || true
ip xfrm state add src "$LOCAL_IP" dst "$REMOTE_IP" proto esp spi 0x%x reqid %d mode transport %s
ip xfrm state add src "$REMOTE_IP" dst "$LOCAL_IP" proto esp spi 0x%x reqid %d mode transport %s
ip xfrm policy add src "$LOCAL_IP" dst "$REMOTE_IP" proto %s dir out tmpl src "$LOCAL_IP" dst "$REMOTE_IP" proto esp reqid %d mode transport
ip xfrm policy add src "$REMOTE_IP" dst "$LOCAL_IP" proto %s dir in tmpl src "$REMOTE_IP" dst "$LOCAL_IP" proto esp reqid %d mode transport
`, spiOut, spiIn, xproto, xproto, spiOut, t.ID, aeadOut, spiIn, t.ID, aeadIn, xproto, t.ID, xproto, t.ID)
			}
			spiA := uint32(0x10000 + t.ID*2)
			spiB := uint32(0x10000 + t.ID*2 + 1)
			iranPre += ipsecSetup(spiA, spiB)
			forPre += ipsecSetup(spiB, spiA)
		}

		if ex.RateLimitMbps > 0 {
			shapeCmd := fmt.Sprintf(`tc qdisc del dev %s root 2>/dev/null || true
tc qdisc replace dev %s root cake bandwidth %dmbit besteffort nat 2>/dev/null \
  || (tc qdisc replace dev %s root handle 1: tbf rate %dmbit burst 64kbit latency 40ms && tc qdisc replace dev %s parent 1:1 fq_codel) 2>/dev/null || true
`, ifName, ifName, ex.RateLimitMbps, ifName, ex.RateLimitMbps, ifName)
			iranPost += shapeCmd
			forPost += shapeCmd
		}

		// Build validated multi-range Virtual IP pool & mount /30 aliases on BOTH Iran (.1) and Foreign (.2)
		var targets []string
		seenVIP := map[string]bool{}
		addVIP := func(raw string) {
			ip := strings.TrimSpace(raw)
			if isValidIPv4Addr(ip) && !seenVIP[ip] {
				seenVIP[ip] = true
				targets = append(targets, ip)
			}
		}
		if strings.TrimSpace(t.VIPTargets) != "" {
			for _, raw := range strings.Split(t.VIPTargets, ",") {
				addVIP(raw)
			}
		}
		portPinnedVIP := map[int]string{}
		if len(ex.VIPPortMap) > 0 {
			for vip, pStr := range ex.VIPPortMap {
				if !isValidIPv4Addr(vip) {
					continue
				}
				addVIP(vip)
				_, pList, err := normalizePorts(pStr)
				if err == nil {
					for _, pp := range pList {
						portPinnedVIP[pp] = vip
					}
				}
			}
		}
		if len(targets) == 0 {
			targets = []string{forPeerIP}
		}

		// Mount all extra Virtual IP /30 pairs right after interface UP (BEFORE iptables & ping selection!)
		var iranVIPAdd, forVIPAdd strings.Builder
		seenSub := map[string]bool{t.Subnet: true}
		for _, vip := range targets {
			pref := vipSubnetPrefix(vip)
			if pref == "" || seenSub[pref] {
				continue
			}
			seenSub[pref] = true
			irAlias := pref + ".1/30"
			frAlias := pref + ".2/30"
			iranVIPAdd.WriteString(fmt.Sprintf("if ! ip -4 route show match %s 2>/dev/null | grep -v '^default' | grep -qv 'dev %s'; then ip addr replace %s dev %s 2>/dev/null || true; fi\n", pref+".1", ifName, irAlias, ifName))
			forVIPAdd.WriteString(fmt.Sprintf("if ! ip -4 route show match %s 2>/dev/null | grep -v '^default' | grep -qv 'dev %s'; then ip addr replace %s dev %s 2>/dev/null || true; fi\n", pref+".2", ifName, frAlias, ifName))
		}

		var iptRules strings.Builder
		for idxP, p := range ports {
			for _, proto := range []string{"tcp", "udp"} {
				if pinned, ok := portPinnedVIP[p]; ok {
					iptRules.WriteString(fmt.Sprintf("iptables -w 5 -t nat -A PREROUTING ! -i %s -m addrtype --dst-type LOCAL -p %s --dport %d -m comment --comment %s -j DNAT --to-destination %s:%d\n", ifName, proto, p, tag, pinned, p))
					continue
				}
				if len(targets) == 1 || t.LBMode == "" || t.LBMode == "none" {
					iptRules.WriteString(fmt.Sprintf("iptables -w 5 -t nat -A PREROUTING ! -i %s -m addrtype --dst-type LOCAL -p %s --dport %d -m comment --comment %s -j DNAT --to-destination %s:%d\n", ifName, proto, p, tag, targets[0], p))
				} else if t.LBMode == "port_split" {
					dst := targets[idxP%len(targets)]
					iptRules.WriteString(fmt.Sprintf("iptables -w 5 -t nat -A PREROUTING ! -i %s -m addrtype --dst-type LOCAL -p %s --dport %d -m comment --comment %s -j DNAT --to-destination %s:%d\n", ifName, proto, p, tag, dst, p))
				} else {
					n := len(targets)
					for i, dst := range targets {
						rem := n - i
						if rem == 1 {
							iptRules.WriteString(fmt.Sprintf("iptables -w 5 -t nat -A PREROUTING ! -i %s -m addrtype --dst-type LOCAL -p %s --dport %d -m comment --comment %s -j DNAT --to-destination %s:%d\n", ifName, proto, p, tag, dst, p))
						} else if t.LBMode == "random" {
							prob := 1.0 / float64(rem)
							iptRules.WriteString(fmt.Sprintf("iptables -w 5 -t nat -A PREROUTING ! -i %s -m addrtype --dst-type LOCAL -p %s --dport %d -m statistic --mode random --probability %.4f -m comment --comment %s -j DNAT --to-destination %s:%d\n", ifName, proto, p, prob, tag, dst, p))
						} else if t.LBMode == "lowest_ping" || t.LBMode == "lightest" || t.LBMode == "least_traffic" {
							if i == 0 {
								iptRules.WriteString(fmt.Sprintf("iptables -w 5 -t nat -A PREROUTING ! -i %s -m addrtype --dst-type LOCAL -p %s --dport %d -m comment --comment %s -j DNAT --to-destination ${BEST_VIP}:%d\n", ifName, proto, p, tag, p))
							}
							break
						} else {
							iptRules.WriteString(fmt.Sprintf("iptables -w 5 -t nat -A PREROUTING ! -i %s -m addrtype --dst-type LOCAL -p %s --dport %d -m statistic --mode nth --every %d --packet 0 -m comment --comment %s -j DNAT --to-destination %s:%d\n", ifName, proto, p, rem, tag, dst, p))
						}
					}
				}
			}
		}
		if ex.ForwardMode != "transparent" {
			iptRules.WriteString(fmt.Sprintf("iptables -w 5 -t nat -A POSTROUTING -o %s -m comment --comment %s -j MASQUERADE\n", ifName, tag))
		} else {
			markID := int(100 + (t.ID % 200))
			forPost += fmt.Sprintf(`iptables -w 5 -t mangle -A PREROUTING -i %s -m conntrack --ctstate NEW -m comment --comment %s -j CONNMARK --set-mark %d
iptables -w 5 -t mangle -A OUTPUT -m connmark --mark %d -m comment --comment %s -j CONNMARK --restore-mark
iptables -w 5 -t mangle -A PREROUTING -m connmark --mark %d -m comment --comment %s -j CONNMARK --restore-mark
ip rule del fwmark %d table %d 2>/dev/null || true
ip rule add fwmark %d table %d priority %d
ip route replace default via %s dev %s table %d
`, ifName, tag, markID, markID, tag, markID, tag, markID, markID, markID, markID, 7700+markID, t.Subnet+".1", ifName, markID)
		}
		iptRules.WriteString(fmt.Sprintf("iptables -w 5 -C FORWARD -i %s -m comment --comment %s -j ACCEPT 2>/dev/null || iptables -w 5 -A FORWARD -i %s -m comment --comment %s -j ACCEPT\n", ifName, tag, ifName, tag))
		iptRules.WriteString(fmt.Sprintf("iptables -w 5 -C FORWARD -o %s -m comment --comment %s -j ACCEPT 2>/dev/null || iptables -w 5 -A FORWARD -o %s -m comment --comment %s -j ACCEPT\n", ifName, tag, ifName, tag))
		iptRules.WriteString(fmt.Sprintf("iptables -w 5 -t mangle -A FORWARD -o %s -p tcp --tcp-flags SYN,RST SYN -m comment --comment %s -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true\n", ifName, tag))
		iptRules.WriteString(fmt.Sprintf("iptables -w 5 -t mangle -A FORWARD -i %s -p tcp --tcp-flags SYN,RST SYN -m comment --comment %s -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true\n", ifName, tag))
		forPost += fmt.Sprintf("iptables -w 5 -t mangle -A FORWARD -o %s -p tcp --tcp-flags SYN,RST SYN -m comment --comment %s -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true\n", ifName, tag)
		forPost += fmt.Sprintf("iptables -w 5 -t mangle -A FORWARD -i %s -p tcp --tcp-flags SYN,RST SYN -m comment --comment %s -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true\n", ifName, tag)

		if len(targets) > 1 && (t.LBMode == "lowest_ping" || t.LBMode == "lightest" || t.LBMode == "least_traffic") {
			var selector string
			tList := strings.Join(targets, " ")
			switch t.LBMode {
			case "lowest_ping":
				selector = fmt.Sprintf(`BEST_VIP="%s"; BEST_VAL=999999
for vip in %s; do
  ms=$(ping -c 2 -W 1 "$vip" 2>/dev/null | awk -F'/' 'END{print ($5==""?999999:int($5*10))}')
  if [ "${ms:-999999}" -lt "$BEST_VAL" ]; then BEST_VAL="$ms"; BEST_VIP="$vip"; fi
done
`, targets[0], tList)
			case "lightest":
				selector = fmt.Sprintf(`BEST_VIP="%s"; BEST_VAL=999999
for vip in %s; do
  cnt=$(ss -Htan dst "$vip" 2>/dev/null | wc -l)
  if [ "${cnt:-999999}" -lt "$BEST_VAL" ]; then BEST_VAL="$cnt"; BEST_VIP="$vip"; fi
done
`, targets[0], tList)
			case "least_traffic":
				selector = fmt.Sprintf(`BEST_VIP="%s"; BEST_VAL=999999999999
for vip in %s; do
  byt=$(iptables -w 5 -t nat -L PREROUTING -vnx 2>/dev/null | awk -v ip="$vip" '$0 ~ ip {s+=$2} END{print s+0}')
  if [ "${byt:-0}" -lt "$BEST_VAL" ]; then BEST_VAL="$byt"; BEST_VIP="$vip"; fi
done
`, targets[0], tList)
			}
			iptRulesStr := selector + iptRules.String()
			iptRules.Reset()
			iptRules.WriteString(iptRulesStr)
		}

		makeKernel := func(preCmd, linkCmd, cidr, vipCmd, extraRules, postCmd string) string {
			kMarkID := int(100 + (t.ID % 200))
			kOverhead := 28
			switch t.Engine {
			case "vxlan":
				if isV6Outer {
					kOverhead = 70
				} else {
					kOverhead = 50
				}
			case "ipip":
				if isV6Outer {
					kOverhead = 40
				} else {
					kOverhead = 20
				}
			default:
				if isV6Outer || ipMode == "6to4" {
					kOverhead = 48
				}
			}
			if ex.KernelIPsec != "" {
				kOverhead += 64
			}
			mtuAutoBlock := fmt.Sprintf("EFF_MTU=%d\n", mtuVal)
			if ex.MTU < 900 || ex.MTU > 1500 {
				mtuAutoBlock = fmt.Sprintf(`EFF_MTU=%d
if [ -n "$ETH_DEV" ] && [ -r "/sys/class/net/${ETH_DEV}/mtu" ]; then
  _NIC_MTU=$(cat "/sys/class/net/${ETH_DEV}/mtu" 2>/dev/null || echo 1500)
  if [[ "$_NIC_MTU" =~ ^[0-9]+$ ]] && [ "$_NIC_MTU" -gt 1000 ]; then
    _CALC_MTU=$(( _NIC_MTU - %d ))
    [ "$_CALC_MTU" -lt 900 ] && _CALC_MTU=900
    [ "$_CALC_MTU" -lt "$EFF_MTU" ] && EFF_MTU="$_CALC_MTU"
  fi
fi
`, mtuVal, kOverhead)
			}
			return fmt.Sprintf(`set -e
mkdir -p %s
cat <<'EOF' > %s/%s.sh
#!/usr/bin/env bash
set -e
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.all.disable_ipv6=0 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.default.disable_ipv6=0 >/dev/null 2>&1 || true
V6_UP=$(ip -6 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
[ -n "$V6_UP" ] && sysctl -w "net.ipv6.conf.${V6_UP}.accept_ra=2" >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.all.accept_ra=2 net.ipv6.conf.default.accept_ra=2 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true
%s
modprobe ip_gre 2>/dev/null || true
modprobe ip6_gre 2>/dev/null || true
modprobe ipip 2>/dev/null || true
modprobe sit 2>/dev/null || true
modprobe vxlan 2>/dev/null || true
ip link del %s 2>/dev/null || true
ip tunnel del %s 2>/dev/null || true
ip link del %s 2>/dev/null || true
ip tunnel del %s 2>/dev/null || true
%s%s
ip addr replace %s dev %s
%sip link set %s mtu "$EFF_MTU" up
sysctl -w net.ipv4.conf.%s.rp_filter=0 >/dev/null 2>&1 || true
%s(
  flock -w 10 200 2>/dev/null || true
  for tbl in nat raw mangle filter; do
    for ipt in iptables ip6tables; do
      command -v "$ipt" >/dev/null 2>&1 || continue
      if "$ipt"-save -t "$tbl" 2>/dev/null | grep -qE "%s([^0-9]|$)"; then
        "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE "%s([^0-9]|$)" | "$ipt"-restore -c -w 5 -T "$tbl" 2>/dev/null || "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE "%s([^0-9]|$)" | "$ipt"-restore -c -w 5 2>/dev/null || true
      fi
    done
  done
) 200>/run/mc-ipt.lock
%s%s
EOF
chmod 755 %s/%s.sh
cat <<'EOF' > /etc/systemd/system/%s.service
[Unit]
Description=MControl Kernel Tunnel %d (%s)
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=%s/%s.sh
ExecStop=/bin/sh -c 'ip link del %s 2>/dev/null || true; ip link del %s 2>/dev/null || true; ip xfrm state deleteall reqid %d 2>/dev/null || true; ip rule del fwmark %d table %d 2>/dev/null || true; ip route flush table %d 2>/dev/null || true; (flock -w 10 200 2>/dev/null || true; for t in nat raw mangle filter; do for i in iptables ip6tables; do command -v $i >/dev/null 2>&1 && $i-save -t $t 2>/dev/null | grep -qE "%s([^0-9]|$)" && ($i-save -c -t $t 2>/dev/null | grep -vE "%s([^0-9]|$)" | $i-restore -c -w 5 -T $t 2>/dev/null || $i-save -c -t $t 2>/dev/null | grep -vE "%s([^0-9]|$)" | $i-restore -c -w 5 2>/dev/null || true); done; done) 200>/run/mc-ipt.lock'

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable %s.service
if ! systemctl restart %s.service 2>/dev/null; then journalctl -u %s.service -n 12 --no-pager -o cat >&2; exit 1; fi
ip -br addr show %s
`, cfgDir, cfgDir, unit, tunnelKernelSysctlTuning, ifName, ifName, sitName, sitName, preCmd, linkCmd, cidr, ifName, mtuAutoBlock, ifName, ifName, vipCmd, tag, tag, tag, extraRules, postCmd, cfgDir, unit, unit, t.ID, sanitizeSystemdDesc(t.Name), cfgDir, unit, ifName, sitName, t.ID, kMarkID, kMarkID, kMarkID, tag, tag, tag, unit, unit, unit, ifName)
		}
		if ipMode == "dual" {
			v6Ir := fmt.Sprintf("fd10:%x::1/64", t.ID)
			v6Fr := fmt.Sprintf("fd10:%x::2/64", t.ID)
			v6FrIP := fmt.Sprintf("fd10:%x::2", t.ID)
			var ir6, fr6 strings.Builder
			fmt.Fprintf(&ir6, "\nip -6 addr replace %s dev %s 2>/dev/null || true\n", v6Ir, ifName)
			fmt.Fprintf(&fr6, "\nip -6 addr replace %s dev %s 2>/dev/null || true\n", v6Fr, ifName)
			fmt.Fprintf(&ir6, `if command -v ip6tables >/dev/null 2>&1; then
  (
    flock -w 10 200 2>/dev/null || true
    for tbl in nat mangle filter; do
      if ip6tables-save -t "$tbl" 2>/dev/null | grep -qE "%s([^0-9]|$)"; then
        ip6tables-save -c -t "$tbl" 2>/dev/null | grep -vE "%s([^0-9]|$)" | ip6tables-restore -c -w 5 -T "$tbl" 2>/dev/null || ip6tables-save -c -t "$tbl" 2>/dev/null | grep -vE "%s([^0-9]|$)" | ip6tables-restore -c -w 5 2>/dev/null || true
      fi
    done
  ) 200>/run/mc-ipt.lock
`, tag, tag, tag)
			for _, p := range ports {
				fmt.Fprintf(&ir6, "  ip6tables -w 5 -t nat -A PREROUTING ! -i %s -m addrtype --dst-type LOCAL -p tcp --dport %d -m comment --comment %s -j DNAT --to-destination [%s]:%d 2>/dev/null || true\n", ifName, p, tag, v6FrIP, p)
				fmt.Fprintf(&ir6, "  ip6tables -w 5 -t nat -A PREROUTING ! -i %s -m addrtype --dst-type LOCAL -p udp --dport %d -m comment --comment %s -j DNAT --to-destination [%s]:%d 2>/dev/null || true\n", ifName, p, tag, v6FrIP, p)
			}
			fmt.Fprintf(&ir6, "  ip6tables -w 5 -t nat -A POSTROUTING -o %s -m comment --comment %s -j MASQUERADE 2>/dev/null || true\n", ifName, tag)
			fmt.Fprintf(&ir6, "  ip6tables -w 5 -A FORWARD -i %s -m comment --comment %s -j ACCEPT 2>/dev/null || true\n", ifName, tag)
			fmt.Fprintf(&ir6, "  ip6tables -w 5 -A FORWARD -o %s -m comment --comment %s -j ACCEPT 2>/dev/null || true\n", ifName, tag)
			fmt.Fprintf(&ir6, "  ip6tables -w 5 -t mangle -A FORWARD -o %s -p tcp --tcp-flags SYN,RST SYN -m comment --comment %s -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true\n", ifName, tag)
			fmt.Fprintf(&ir6, "  ip6tables -w 5 -t mangle -A FORWARD -i %s -p tcp --tcp-flags SYN,RST SYN -m comment --comment %s -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true\n", ifName, tag)
			ir6.WriteString("fi\n")
			iranPost += ir6.String()
			forPost += fr6.String()
		}
		return makeKernel(iranPre, iranLink, iranLocal, iranVIPAdd.String(), iptRules.String(), iranPost), makeKernel(forPre, forLink, forLocal, forVIPAdd.String(), "", forPost)
	}
}

func (h *Handler) handleTunnelAction(w http.ResponseWriter, r *http.Request) {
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
	tun, err := h.store.GetTunnel(id)
	if err != nil {
		fail(w, http.StatusNotFound, "tunnel not found")
		return
	}
	iranSrv, _ := h.store.GetServerWithSecret(tun.IranServerID)
	forSrv, _ := h.store.GetServerWithSecret(tun.ForeignServerID)
	unit := fmt.Sprintf("mcontrol-tun-%d.service", id)

	var cmd string
	switch req.Action {
	case "start", "stop", "restart":
		if (req.Action == "start" || req.Action == "restart") && h.isLicenseTunnelsCut() {
			fail(w, http.StatusPaymentRequired, "tunnels are currently cut by license administrator")
			return
		}
		if req.Action == "start" && tun.Status != "active" {
			if err := h.checkLicenseActiveTunnelQuota(); err != nil {
				fail(w, http.StatusPaymentRequired, err.Error())
				return
			}
		}
		if req.Action == "start" || req.Action == "restart" {
			// Guard against starting a stopped duplicate while another active tunnel holds the same ports
			if allTuns, lerr := h.store.ListTunnels(); lerr == nil {
				_, myPorts, _ := normalizePorts(tun.Ports)
				mySet := map[int]bool{}
				for _, p := range myPorts {
					mySet[p] = true
				}
				var confs []string
				for _, ex := range allTuns {
					if ex.ID == tun.ID || (ex.Status != "active" && ex.Status != "deploying") {
						continue
					}
					if ex.IranServerID != tun.IranServerID {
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
					fail(w, http.StatusConflict, "Cannot start tunnel due to port conflict on Iran server: "+strings.Join(confs, ", "))
					return
				}
			}
			// If this tunnel was previously saved as stopped (e.g., duplicate) and has no systemd unit yet, deploy it cleanly now
			if req.Action == "start" && iranSrv != nil && forSrv != nil {
				chkUnit := h.runOnServer(iranSrv, fmt.Sprintf("[ -f /etc/systemd/system/%s ] && echo YES || echo NO", unit), 8*time.Second)
				if strings.Contains(chkUnit.Output, "NO") {
					_, portList, _ := normalizePorts(tun.Ports)
					if len(portList) == 0 {
						portList = []int{443}
					}
					iranCmd, forCmd := buildTunnelDeployScripts(tun, iranSrv, forSrv, portList, h.panelInstanceID())
					var dIr, dFr sshclient.Result
					if tunnelNeedsForeignFirst(tun) {
						dFr = h.runOnServer(forSrv, forCmd, 60*time.Second)
						if dFr.Err == nil {
							dIr = h.runOnServer(iranSrv, iranCmd, 60*time.Second)
						}
					} else if tunnelNeedsIranFirst(tun) {
						dIr = h.runOnServer(iranSrv, iranCmd, 60*time.Second)
						if dIr.Err == nil {
							dFr = h.runOnServer(forSrv, forCmd, 60*time.Second)
						}
					} else {
						var dwg sync.WaitGroup
						dwg.Add(2)
						go func() { defer dwg.Done(); dIr = h.runOnServer(iranSrv, iranCmd, 60*time.Second) }()
						go func() { defer dwg.Done(); dFr = h.runOnServer(forSrv, forCmd, 60*time.Second) }()
						dwg.Wait()
					}
					var dErrs []string
					if dIr.Err != nil {
						dErrs = append(dErrs, formatTunnelSideErr("Iran", dIr))
					}
					if dFr.Err != nil {
						dErrs = append(dErrs, formatTunnelSideErr("Foreign", dFr))
					}
					if len(dErrs) > 0 {
						_ = h.store.UpdateTunnelStatus(id, "error", strings.Join(dErrs, " | "))
						writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": strings.Join(dErrs, " | "), "output": dIr.Output + "\n" + dFr.Output})
						return
					}
					_ = h.store.UpdateTunnelStatus(id, "active", "")
					writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": "=== IRAN ===\n" + dIr.Output + "\n\n=== FOREIGN ===\n" + dFr.Output})
					return
				}
			}
		}
		cmd = fmt.Sprintf("systemctl %s %s 2>&1; systemctl is-active %s 2>&1", req.Action, unit, unit)
	case "status":
		cmd = fmt.Sprintf("systemctl status %s --no-pager -l 2>&1 | head -n 22", unit)
	case "logs":
		cmd = fmt.Sprintf("journalctl -u %s -n 45 --no-pager 2>&1", unit)
	default:
		fail(w, http.StatusBadRequest, "invalid action")
		return
	}

	var rIran, rFor sshclient.Result
	if (req.Action == "start" || req.Action == "restart") && tunnelNeedsForeignFirst(tun) {
		if forSrv != nil {
			rFor = h.runOnServer(forSrv, cmd, 25*time.Second)
		}
		if iranSrv != nil {
			rIran = h.runOnServer(iranSrv, cmd, 25*time.Second)
		}
	} else if (req.Action == "start" || req.Action == "restart") && tunnelNeedsIranFirst(tun) {
		if iranSrv != nil {
			rIran = h.runOnServer(iranSrv, cmd, 25*time.Second)
		}
		if forSrv != nil {
			rFor = h.runOnServer(forSrv, cmd, 25*time.Second)
		}
	} else {
		var wg sync.WaitGroup
		if iranSrv != nil {
			wg.Add(1)
			go func() { defer wg.Done(); rIran = h.runOnServer(iranSrv, cmd, 25*time.Second) }()
		}
		if forSrv != nil {
			wg.Add(1)
			go func() { defer wg.Done(); rFor = h.runOnServer(forSrv, cmd, 25*time.Second) }()
		}
		wg.Wait()
	}

	if req.Action == "stop" || req.Action == "start" || req.Action == "restart" {
		h.tunLiveCacheMu.Lock()
		h.tunFailStreak[id] = 0
		if req.Action == "stop" {
			delete(h.tunLiveCache, id)
			delete(h.tunLiveCacheAt, id)
		}
		h.tunLiveCacheMu.Unlock()
	}

	if req.Action == "stop" {
		_ = h.store.UpdateTunnelStatus(id, "stopped", "")
	} else if req.Action == "start" || req.Action == "restart" {
		var aErrs []string
		if iranSrv != nil && (rIran.Err != nil || !strings.Contains(rIran.Output, "active") || strings.Contains(rIran.Output, "inactive") || strings.Contains(rIran.Output, "failed")) {
			msg := formatTunnelSideErr("Iran", rIran)
			if msg == "" {
				msg = "Iran: service is not active — " + strings.TrimSpace(rIran.Output)
			}
			aErrs = append(aErrs, msg)
		}
		if forSrv != nil && (rFor.Err != nil || !strings.Contains(rFor.Output, "active") || strings.Contains(rFor.Output, "inactive") || strings.Contains(rFor.Output, "failed")) {
			msg := formatTunnelSideErr("Foreign", rFor)
			if msg == "" {
				msg = "Foreign: service is not active — " + strings.TrimSpace(rFor.Output)
			}
			aErrs = append(aErrs, msg)
		}
		if len(aErrs) > 0 {
			_ = h.store.UpdateTunnelStatus(id, "error", strings.Join(aErrs, " | "))
		} else {
			_ = h.store.UpdateTunnelStatus(id, "active", "")
		}
	}
	out := fmt.Sprintf("=== IRAN (%s) ===\n%s\n\n=== FOREIGN (%s) ===\n%s", tun.IranName, rIran.Output, tun.ForeignName, rFor.Output)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
}

func buildTunnelCleanupScript(id int64) string {
	unit := fmt.Sprintf("mcontrol-tun-%d", id)
	ifName := fmt.Sprintf("mctun%d", id)
	vipName := fmt.Sprintf("mcvip%d", id)
	sitName := fmt.Sprintf("sit_%s", ifName)
	tag := fmt.Sprintf("mc_tun_%d", id)
	markID := int(100 + (id % 200))
	return fmt.Sprintf(`UNIT="%[1]s"
FOU_P=$(grep -oE 'ip fou add port [0-9]+' "/etc/mcontrol/tunnels/${UNIT}.sh" 2>/dev/null | awk '{print $NF}' | head -n1 || true)
MP_IF=""
if [ -f "/etc/mcontrol/tunnels/${UNIT}.mpulse.json" ]; then
  _MPB=$(command -v mpulse 2>/dev/null || ([ -x /usr/local/bin/mpulse ] && echo /usr/local/bin/mpulse) || true)
  if [ -n "$_MPB" ]; then
    MP_IF=$("$_MPB" -c "/etc/mcontrol/tunnels/${UNIT}.mpulse.json" -check 2>/dev/null | sed -nE 's/.*iface=([a-zA-Z0-9_]+).*/\1/p' | head -n1 || true)
  fi
fi
systemctl stop "${UNIT}.service" 2>/dev/null || true
systemctl disable --now "${UNIT}.service" 2>/dev/null || true
systemctl kill -s SIGKILL "${UNIT}.service" 2>/dev/null || true
[ -x "/etc/mcontrol/tunnels/${UNIT}-stop.sh" ] && "/etc/mcontrol/tunnels/${UNIT}-stop.sh" 2>/dev/null || true
rm -f "/etc/systemd/system/${UNIT}.service" "/etc/systemd/system/multi-user.target.wants/${UNIT}.service" /etc/mcontrol/tunnels/${UNIT}[._-]* "/run/backpack/${UNIT}.bp.sock" "/run/mcontrol-ez-%[7]d.sock" 2>/dev/null || true
systemctl daemon-reload 2>/dev/null || true
systemctl reset-failed "${UNIT}.service" 2>/dev/null || true
# Safely kill any orphan tunnel binary referencing this config (NEVER kill self/parent bash!)
for pid in $(pgrep -f "/etc/mcontrol/tunnels/${UNIT}[._-]" 2>/dev/null || true); do
  [ -z "$pid" ] && continue
  [ "$pid" = "$$" ] || [ "$pid" = "$PPID" ] || [ "$pid" -le 1 ] 2>/dev/null && continue
  comm=$(cat "/proc/$pid/comm" 2>/dev/null || true)
  case "$comm" in
    bash|sh|dash|sshd|mcontrol|mcontrol-agent|systemd) continue ;;
  esac
  kill -9 "$pid" 2>/dev/null || true
done
tc qdisc del dev %[2]s root 2>/dev/null || true
ip link del %[2]s 2>/dev/null || true
ip tunnel del %[2]s 2>/dev/null || true
ip -6 tunnel del %[2]s 2>/dev/null || true
ip link del %[3]s 2>/dev/null || true
ip tunnel del %[3]s 2>/dev/null || true
ip -6 tunnel del %[3]s 2>/dev/null || true
ip link del %[4]s 2>/dev/null || true
for _extra_if in bp%[7]d bpawg%[7]d bpk%[7]d ez%[7]d; do
  ip link del "$_extra_if" 2>/dev/null || true
  ip tunnel del "$_extra_if" 2>/dev/null || true
  ip -6 tunnel del "$_extra_if" 2>/dev/null || true
done
if [ -n "$MP_IF" ]; then
  ip link del "$MP_IF" 2>/dev/null || true
  ip tunnel del "$MP_IF" 2>/dev/null || true
  ip -6 tunnel del "$MP_IF" 2>/dev/null || true
fi
[ -n "$FOU_P" ] && ip fou del port "$FOU_P" 2>/dev/null || true
ip rule del fwmark %[6]d table %[6]d 2>/dev/null || true
ip route flush table %[6]d 2>/dev/null || true
ip xfrm state deleteall reqid %[7]d 2>/dev/null || true
ip xfrm policy list 2>/dev/null | awk '/^src /{line=$0} /reqid %[7]d([^0-9]|$)/{if(line!=""){print line; line=""}}' | while read -r pl; do
  set -- $pl
  src_v=""; dst_v=""; proto_v=""; dir_v=""
  while [ $# -gt 0 ]; do
    case "$1" in
      src) src_v="$2"; shift ;;
      dst) dst_v="$2"; shift ;;
      proto) proto_v="$2"; shift ;;
      dir) dir_v="$2"; shift ;;
    esac
    shift || true
  done
  [ -n "$src_v" ] && [ -n "$dst_v" ] && [ -n "$dir_v" ] && ip xfrm policy delete src "$src_v" dst "$dst_v" ${proto_v:+proto "$proto_v"} dir "$dir_v" 2>/dev/null || true
done
(
  flock -w 10 200 2>/dev/null || true
  for tbl in nat raw mangle filter; do
    for ipt in iptables ip6tables; do
      command -v "$ipt" >/dev/null 2>&1 || continue
      if "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -qE "%[5]s([^0-9]|$)"; then
        "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE "%[5]s([^0-9]|$)" | "$ipt"-restore -c -w 5 -T "$tbl" 2>/dev/null || "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE "%[5]s([^0-9]|$)" | "$ipt"-restore -c -w 5 2>/dev/null || true
      fi
      if [ -n "$MP_IF" ] && "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -q "mpulse_${MP_IF}"; then
        "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -v "mpulse_${MP_IF}" | "$ipt"-restore -c -w 5 -T "$tbl" 2>/dev/null || "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -v "mpulse_${MP_IF}" | "$ipt"-restore -c -w 5 2>/dev/null || true
      fi
    done
  done
) 200>/run/mc-ipt.lock
if command -v tc >/dev/null 2>&1; then
  _MC_PREF=$((20000 + (%[7]d %% 40000)))
  for _nd in /sys/class/net/*; do
    _n="${_nd##*/}"
    [ "$_n" = "lo" ] && continue
    tc filter del dev "$_n" ingress pref "$_MC_PREF" 2>/dev/null || true
    tc filter del dev "$_n" egress pref "$_MC_PREF" 2>/dev/null || true
  done
fi
echo "Cleaned."`, unit, ifName, sitName, vipName, tag, markID, id)
}

func (h *Handler) clearTunnelRuntimeState(id int64, deleteSmartPolicy bool) {
	if h == nil || id <= 0 {
		return
	}
	h.tunTrafficMu.Lock()
	delete(h.tunTrafficCache, id)
	h.tunTrafficMu.Unlock()
	h.tunLiveCacheMu.Lock()
	delete(h.tunLiveCache, id)
	delete(h.tunLiveCacheAt, id)
	delete(h.tunFailStreak, id)
	delete(h.tunFailLastAt, id)
	delete(h.tunOKStreak, id)
	h.tunLiveCacheMu.Unlock()
	h.tunHealerMu.Lock()
	delete(h.tunHealerLast, id)
	delete(h.tunHealerPeriodic, id)
	delete(h.tunMaintGrace, id)
	delete(h.tunHealerInFlight, id)
	delete(h.tunAlertDown, id)
	delete(h.tunAlertLast, id)
	delete(h.tunWdDownStreak, id)
	delete(h.tunWdOKStreak, id)
	h.tunHealerMu.Unlock()
	if deleteSmartPolicy {
		h.deleteSmartFailoverPolicy(id)
	}
}

func (h *Handler) cleanupTunnelOnServers(id int64, timeout time.Duration, servers ...*db.Server) {
	if h == nil || id <= 0 {
		return
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	cleanCmd := buildTunnelCleanupScript(id)
	seen := map[string]bool{}
	var targets []*db.Server
	for _, s := range servers {
		if s == nil {
			continue
		}
		epKey := fmt.Sprintf("%s:%d", strings.ToLower(strings.TrimSpace(s.Host)), s.Port)
		if epKey == ":0" || seen[epKey] {
			continue
		}
		seen[epKey] = true
		targets = append(targets, s)
	}
	if len(targets) == 0 {
		return
	}
	var wg sync.WaitGroup
	for _, s := range targets {
		srv := s
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = h.runOnServer(srv, cleanCmd, timeout)
		}()
	}
	wg.Wait()
}

func buildOrphanTunnelPortSweepScript(ports []int) string {
	if len(ports) == 0 {
		return ""
	}
	var pStrs []string
	seen := map[int]bool{}
	for _, p := range ports {
		if p <= 0 || p > 65535 || seen[p] {
			continue
		}
		seen[p] = true
		pStrs = append(pStrs, strconv.Itoa(p))
	}
	if len(pStrs) == 0 {
		return ""
	}
	return fmt.Sprintf(`LST=$(ss -H -tulnp 2>/dev/null || true)
for P in %s; do
  PIDS=$(printf '%%s\n' "$LST" | awk -v p="$P" '{n=split($5,a,":"); if(a[n]==p) print}' | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u)
  for PID in $PIDS; do
    [ -z "$PID" ] || [ "$PID" -le 1 ] 2>/dev/null || [ "$PID" = "$$" ] || [ "$PID" = "$PPID" ] && continue
    COMM=$(cat "/proc/$PID/comm" 2>/dev/null || true)
    case "$COMM" in
      mpulse|backpack|eztunnel|wattun|bh|backhaul|rathole|gost|paqet|realm)
        UNIT=$(grep -oE 'mcontrol-tun-[0-9]+\.service' "/proc/$PID/cgroup" 2>/dev/null | head -n1 || true)
        if [ -n "$UNIT" ]; then
          systemctl disable --now "$UNIT" 2>/dev/null || true
          systemctl kill -s SIGKILL "$UNIT" 2>/dev/null || true
          rm -f "/etc/systemd/system/$UNIT" "/etc/systemd/system/multi-user.target.wants/$UNIT" "/etc/mcontrol/tunnels/${UNIT%%.service}"[._-]* 2>/dev/null || true
        fi
        kill -9 "$PID" 2>/dev/null || true
        ;;
    esac
  done
done
systemctl daemon-reload 2>/dev/null || true
`, strings.Join(pStrs, " "))
}

func (h *Handler) handleDeleteTunnel(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	tun, err := h.store.GetTunnel(id)
	if err != nil {
		fail(w, http.StatusNotFound, "tunnel not found")
		return
	}
	h.markTunnelDeleting(id, true)
	defer h.markTunnelDeleting(id, false)

	iranSrv, _ := h.store.GetServerWithSecret(tun.IranServerID)
	forSrv, _ := h.store.GetServerWithSecret(tun.ForeignServerID)

	otherUsedIran := map[int]bool{}
	otherUsedFor := map[int]bool{}
	if allTuns, lerr := h.store.ListTunnels(); lerr == nil {
		for _, ex := range allTuns {
			if ex.ID == id || ex.Status == "deleted" || ex.Status == "stopped" {
				continue
			}
			if ex.IranServerID == tun.IranServerID {
				if ex.TunnelPort > 0 {
					otherUsedIran[ex.TunnelPort] = true
				}
				if _, epList, perr := normalizePorts(ex.Ports); perr == nil {
					for _, ep := range epList {
						otherUsedIran[ep] = true
					}
				}
			}
			if ex.ForeignServerID == tun.ForeignServerID && ex.TunnelPort > 0 {
				otherUsedFor[ex.TunnelPort] = true
			}
		}
	}

	var iranSweepPorts, forSweepPorts []int
	if _, pList, perr := normalizePorts(tun.Ports); perr == nil {
		for _, p := range pList {
			if !otherUsedIran[p] {
				iranSweepPorts = append(iranSweepPorts, p)
			}
		}
	}
	if tun.TunnelPort > 0 {
		if !otherUsedIran[tun.TunnelPort] {
			iranSweepPorts = append(iranSweepPorts, tun.TunnelPort)
		}
		if !otherUsedFor[tun.TunnelPort] {
			forSweepPorts = append(forSweepPorts, tun.TunnelPort)
		}
	}

	baseClean := buildTunnelCleanupScript(id)
	iranCmd := baseClean + "\n" + buildOrphanTunnelPortSweepScript(iranSweepPorts)
	forCmd := baseClean + "\n" + buildOrphanTunnelPortSweepScript(forSweepPorts)

	var (
		wg       sync.WaitGroup
		warnMu   sync.Mutex
		warnings []string
	)
	runSide := func(label string, srv *db.Server, cmd string) {
		if srv == nil {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := h.runOnServer(srv, cmd, 22*time.Second)
			if res.Err != nil {
				warnMu.Lock()
				warnings = append(warnings, fmt.Sprintf("%s (%s): %v", label, srv.Name, res.Err))
				warnMu.Unlock()
			}
		}()
	}
	runSide("Iran", iranSrv, iranCmd)
	runSide("Foreign", forSrv, forCmd)
	wg.Wait()

	h.clearTunnelRuntimeState(id, true)
	_ = h.store.DeleteTunnel(id)
	resp := map[string]any{"ok": true}
	if len(warnings) > 0 {
		resp["warnings"] = warnings
		resp["message"] = "Tunnel removed from panel, but remote cleanup reported: " + strings.Join(warnings, "; ")
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleLinkTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IranServerID    int64 `json:"iran_server_id"`
		ForeignServerID int64 `json:"foreign_server_id"`
		Port            int   `json:"port"`
		Reverse         *bool `json:"reverse"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	// Always pick a fresh random non-ephemeral port (20200..31999, outside Linux 32768-60999) unless caller specifies a custom port
	if req.Port <= 0 || req.Port > 65535 {
		var rb [2]byte
		_, _ = rand.Read(rb[:])
		rVal := (int(rb[0]) << 8) | int(rb[1])
		req.Port = 20200 + (rVal % 11800)
	}
	reverseMode := true
	if req.Reverse != nil {
		reverseMode = *req.Reverse
	}

	iranSrv, err := h.store.GetServerWithSecret(req.IranServerID)
	if err != nil {
		fail(w, http.StatusNotFound, "Iran server not found")
		return
	}
	forSrv, err := h.store.GetServerWithSecret(req.ForeignServerID)
	if err != nil {
		fail(w, http.StatusNotFound, "Foreign server not found")
		return
	}

	ltTag := fmt.Sprintf("mc_lt_%d", req.Port)
	ltPid := fmt.Sprintf("/tmp/mc-lt-%d.pid", req.Port)

	srvCmd := fmt.Sprintf(`command -v iperf3 >/dev/null 2>&1 || { echo "iperf3 missing on Foreign"; exit 1; }
iptables -w 2 -I INPUT -p tcp --dport %d -m comment --comment %s -j ACCEPT 2>/dev/null || true
iptables -w 2 -I INPUT -p udp --dport %d -m comment --comment %s -j ACCEPT 2>/dev/null || true
ip6tables -w 2 -I INPUT -p tcp --dport %d -m comment --comment %s -j ACCEPT 2>/dev/null || true
ip6tables -w 2 -I INPUT -p udp --dport %d -m comment --comment %s -j ACCEPT 2>/dev/null || true
setsid timeout 20 iperf3 -s -1 -p %d </dev/null >/dev/null 2>&1 &
echo $! > %s
sleep 0.35
echo "iperf3 listener ready on :%d"`,
		req.Port, sshclient.ShQuote(ltTag),
		req.Port, sshclient.ShQuote(ltTag),
		req.Port, sshclient.ShQuote(ltTag),
		req.Port, sshclient.ShQuote(ltTag),
		req.Port, ltPid, req.Port)
	rFor := h.runOnServer(forSrv, srvCmd, 10*time.Second)

	cleanupFor := fmt.Sprintf(`if [ -f %s ]; then kill $(cat %s) 2>/dev/null || true; rm -f %s; fi
for ipt in iptables ip6tables; do
  command -v "$ipt" >/dev/null 2>&1 || continue
  if "$ipt"-save -t filter 2>/dev/null | grep -qE "%s([^0-9]|$)"; then
    "$ipt"-save -c -t filter 2>/dev/null | grep -vE "%s([^0-9]|$)" | "$ipt"-restore -c -w 5 -T filter 2>/dev/null || true
  fi
done`, ltPid, ltPid, ltPid, ltTag, ltTag)
	defer func() {
		go func() { _ = h.runOnServer(forSrv, cleanupFor, 10*time.Second) }()
	}()

	dirFlag := "-R"
	dirLabel := "Download: Target -> Source"
	if !reverseMode {
		dirFlag = ""
		dirLabel = "Upload: Source -> Target"
	}

	cliCmd := fmt.Sprintf(`printf '=== PING (%%s -> %%s) ===\n' %s %s
ping -c 4 -W 2 %s 2>&1 | tail -n 2 || true
echo ""
echo "=== IPERF3 BANDWIDTH TEST (5s · Port :%d · %s) ==="
if command -v iperf3 >/dev/null 2>&1; then
  timeout 14 iperf3 -c %s -p %d -t 5 -P 4 --connect-timeout 3000 %s 2>&1 | tail -n 8
else
  echo "iperf3 not installed on Source node! Run Setup -> Install Static Bundle first."
fi`, sshclient.ShQuote(iranSrv.Name), sshclient.ShQuote(forSrv.Name), sshclient.ShQuote(forSrv.Host), req.Port, dirLabel, sshclient.ShQuote(forSrv.Host), req.Port, dirFlag)

	rIran := h.runOnServer(iranSrv, cliCmd, 22*time.Second)
	out := strings.TrimSpace(rIran.Output)
	if out == "" && rIran.Err != nil {
		out = "Source node error: " + rIran.Err.Error()
	}
	if rFor.Err != nil {
		out = "[Target listener warning: " + strings.TrimSpace(rFor.Output) + "]\n\n" + out
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "port": req.Port, "output": out})
}

func (h *Handler) handleTunnelSpeedtest(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	tun, err := h.store.GetTunnel(id)
	if err != nil {
		fail(w, http.StatusNotFound, "tunnel not found")
		return
	}
	iranSrv, err := h.store.GetServerWithSecret(tun.IranServerID)
	if err != nil {
		fail(w, http.StatusNotFound, "Iran server not found")
		return
	}
	forSrv, err := h.store.GetServerWithSecret(tun.ForeignServerID)
	if err != nil {
		fail(w, http.StatusNotFound, "Foreign server not found")
		return
	}

	_, portList, _ := normalizePorts(tun.Ports)
	baseTrSpd, _ := splitTransportIPMode(tun.Transport)
	isMPKernel := tun.Engine == "mpulse" && mpulseIsKernelTransport(tun.Transport)
	isBPIface := tun.Engine == "backpack" && normalizeBackPackTransport(baseTrSpd).HasIface
	isEZTun := tun.Engine == "eztunnel" && normalizeEZTunnelTransport(baseTrSpd).IsTun
	isKernel := tun.Engine == "gre" || tun.Engine == "ip6gre" || tun.Engine == "ipip" || tun.Engine == "vxlan" || isMPKernel || isBPIface || isEZTun
	isRawUDP := (tun.Engine == "backhaul" && strings.EqualFold(baseTrSpd, "udp")) ||
		(tun.Engine == "mpulse" && mpulseIsUDPOnly(baseTrSpd)) ||
		(tun.Engine == "backpack" && backpackIsUDPOnly(baseTrSpd))

	// For kernel tunnels (GRE/IP6GRE/VXLAN/MPulse L3 & Mesh/BackPack L3-AWG-Kernel/EZTunnel TUN), test directly over the tunnel peer IP.
	// On MPulse v1.7.1 kernel modes, restrictExit() only accepts allow_ports; prefer a free port from portList
	// first, and only fall back to 49155 with a temporary Foreign INPUT rule on the tunnel interface.
	targetHost := "127.0.0.1"
	testPort := 49155
	mpKernelIface := ""
	if isMPKernel {
		targetHost = mpulseFirstExitVIP(tun.Token, tun.ID)
		mpKernelIface = mpulseIfaceName(tun.Token, tun.ID, tun.Transport)
	} else if isBPIface {
		_, targetHost = backpackTunnelIPs(tun.ID, normalizeBackPackTransport(baseTrSpd).Mode)
	} else if isEZTun {
		_, targetHost = eztunnelTunIPs(tun.ID)
	} else if isKernel {
		sub := tun.Subnet
		if sub == "" {
			sub = fmt.Sprintf("10.10.%d", (tun.ID%240)+10)
		}
		targetHost = sub + ".2"
	} else if len(portList) > 0 {
		testPort = portList[0]
	}

	// Check if any candidate port on Foreign is free
	portBusy := true
	checkPorts := []int{testPort}
	if isMPKernel && len(portList) > 0 {
		lim := len(portList)
		if lim > 8 {
			lim = 8
		}
		checkPorts = append(append([]int{}, portList[:lim]...), 49155)
	} else if !isKernel && len(portList) > 0 {
		checkPorts = portList
		if len(checkPorts) > 8 {
			checkPorts = checkPorts[:8]
		}
	}
	sockType := "socket.SOCK_STREAM"
	if isRawUDP {
		sockType = "socket.SOCK_DGRAM"
	}
	for _, cp := range checkPorts {
		srvChk := fmt.Sprintf(`python3 -c "
import socket
s=socket.socket(socket.AF_INET,%s); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
try:
  s.bind(('0.0.0.0',%d)); s.close(); print('PORT_FREE')
except OSError:
  s.close(); print('PORT_BUSY')
" 2>/dev/null`, sockType, cp)
		chk := h.runOnServer(forSrv, srvChk, 6*time.Second)
		if strings.Contains(chk.Output, "PORT_FREE") {
			testPort = cp
			portBusy = false
			break
		}
	}

	// If MPulse v1.7.1 kernel mode fell back to 49155 (not in allow_ports), open a scoped temporary INPUT rule
	// on Foreign for the tunnel interface only and remove it immediately after the test finishes.
	if !portBusy && isMPKernel && testPort == 49155 && mpKernelIface != "" {
		spdRuleTag := fmt.Sprintf("mc_spd_%d", tun.ID)
		openTmp := fmt.Sprintf(`iptables -w 3 -I INPUT 1 -i %s -p tcp --dport 49155 -m comment --comment %s -j ACCEPT 2>/dev/null || true`, mpKernelIface, spdRuleTag)
		closeTmp := fmt.Sprintf(`iptables -w 3 -D INPUT -i %s -p tcp --dport 49155 -m comment --comment %s -j ACCEPT 2>/dev/null || true`, mpKernelIface, spdRuleTag)
		_ = h.runOnServer(forSrv, openTmp, 6*time.Second)
		defer func() { _ = h.runOnServer(forSrv, closeTmp, 6*time.Second) }()
	}

	// If all forwarded ports on a userspace tunnel (GOST / Backhaul / Rathole / Paqet) are actively used
	// by live services (e.g. 3x-ui/Xray on Foreign), spin up a safe isolated ephemeral test tunnel on temporary free ports
	// using the tunnel's exact engine, transport, IP mode & SNI so real RTT + Mbps throughput is always measured!
	if portBusy && !isKernel {
		usedPorts := map[int]bool{}
		candCtrlPort, candDataPort, perr := h.benchPickPorts(iranSrv, forSrv, usedPorts, 0, true, true)
		if perr == nil {
			ephemTag := benchRandHex(3)
			ephemID := int64(benchIDBase + benchRandInt(1, 65000))
			ephemTok := "sp_" + benchRandHex(6)
			ephemUnit := fmt.Sprintf("mcontrol-tun-%d", ephemID)
			ephemTagFw := fmt.Sprintf("mc_tun_%d", ephemID)
			fwTag := "mc_bench_" + ephemTag
			spdSinkPid := fmt.Sprintf("/tmp/mc-spdsink-%d.pid", ephemID)
			cleanExtraJSON := ""
			if strings.TrimSpace(tun.ExtraJSON) != "" {
				var exSpd backhaulExtraOpts
				if json.Unmarshal([]byte(tun.ExtraJSON), &exSpd) == nil {
					exSpd.GameMode = false
					exSpd.GamePorts = ""
					exSpd.PortHopRange = ""
					exSpd.VIPPortMap = nil
					exSpd.TrafficRxBase = 0
					exSpd.TrafficTxBase = 0
					if eb, merr := json.Marshal(exSpd); merr == nil {
						cleanExtraJSON = string(eb)
					}
				}
			}
			testTun := &db.Tunnel{
				ID:              ephemID,
				Name:            "spd-" + ephemTag,
				Engine:          tun.Engine,
				Transport:       tun.Transport,
				ExtraJSON:       cleanExtraJSON,
				IranServerID:    tun.IranServerID,
				ForeignServerID: tun.ForeignServerID,
				TunnelPort:      candCtrlPort,
				Token:           ephemTok,
				Ports:           strconv.Itoa(candDataPort),
				Forwarder:       "internal",
				LBMode:          "none",
			}
			teardownSpd := fmt.Sprintf(`if [ -f %[4]s ]; then
  _spid=$(cat %[4]s 2>/dev/null | tr -dc '0-9')
  if [ -n "$_spid" ] && [ "$_spid" -gt 1 ] && tr '\0' ' ' < "/proc/$_spid/cmdline" 2>/dev/null | grep -qi python; then
    kill -9 "$_spid" 2>/dev/null || true
  fi
  rm -f %[4]s
fi
systemctl disable --now %[1]s.service 2>/dev/null || true
rm -f /etc/systemd/system/%[1]s.service /etc/mcontrol/tunnels/%[1]s[.-]* 2>/dev/null || true
systemctl daemon-reload 2>/dev/null || true
ip link del mcvip%[2]d 2>/dev/null || true
(
  flock -w 10 200 2>/dev/null || true
  for tbl in nat raw mangle filter; do
    for ipt in iptables ip6tables; do
      command -v "$ipt" >/dev/null 2>&1 || continue
      if "$ipt"-save -t "$tbl" 2>/dev/null | grep -qE '%[3]s([^0-9]|$)'; then
        "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE '%[3]s([^0-9]|$)' | "$ipt"-restore -c -w 5 -T "$tbl" 2>/dev/null || "$ipt"-save -c -t "$tbl" 2>/dev/null | grep -vE '%[3]s([^0-9]|$)' | "$ipt"-restore -c -w 5 2>/dev/null || true
      fi
    done
  done
) 200>/run/mc-ipt.lock
`, ephemUnit, ephemID, ephemTagFw, spdSinkPid) + benchFwCloseScript(fwTag)

			defer func() {
				var cwg sync.WaitGroup
				cwg.Add(2)
				go func() { defer cwg.Done(); _ = h.runOnServer(iranSrv, teardownSpd, 10*time.Second) }()
				go func() { defer cwg.Done(); _ = h.runOnServer(forSrv, teardownSpd, 10*time.Second) }()
				cwg.Wait()
			}()

			iranDep, forDep := buildTunnelDeployScripts(testTun, iranSrv, forSrv, []int{candDataPort}, h.panelInstanceID())
			iranDep = strings.ReplaceAll(iranDep, "systemctl enable "+ephemUnit+".service", "true")
			forDep = strings.ReplaceAll(forDep, "systemctl enable "+ephemUnit+".service", "true")
			fwOpen := benchFwOpenScript(candCtrlPort, fwTag, true)

			var startSinkIso string
			if isRawUDP {
				startSinkIso = fmt.Sprintf(`setsid python3 -c "
import socket, time
try:
  s=socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
  s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind(('::', %d))
except Exception:
  s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind(('0.0.0.0', %d))
s.settimeout(1.0); end=time.time()+26; rx=0
while time.time()<end:
  try:
    d, addr = s.recvfrom(2048)
    if d[:1] == b'P': s.sendto(b'P', addr)
    elif d == b'DONE': s.sendto(f'RX={rx}'.encode(), addr); break
    elif d: rx += len(d)
  except socket.timeout: continue
  except Exception: break
s.close()
" </dev/null >/dev/null 2>&1 &
echo $! > %s
`, candDataPort, candDataPort, spdSinkPid)
			} else {
				startSinkIso = fmt.Sprintf(`setsid python3 -c "
import socket, threading, time
try:
  s=socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
  s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind(('::', %d))
except Exception:
  s=socket.socket(socket.AF_INET, socket.SOCK_STREAM)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind(('0.0.0.0', %d))
s.listen(64); s.settimeout(26)
buf = b'M' * 65536
def h(c):
  try:
    c.settimeout(8.0)
    try:
      c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
      c.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1048576)
    except Exception: pass
    cmd = c.recv(1)
    if cmd == b'P':
      c.sendall(b'P')
    elif cmd == b'D':
      t0 = time.time()
      while time.time() - t0 < 5.5:
        c.sendall(buf)
    elif cmd == b'U':
      c.sendall(b'A')
      while c.recv(262144): pass
  except Exception: pass
  finally:
    try: c.close()
    except Exception: pass
end=time.time()+26
while time.time()<end:
  try:
    c,_=s.accept(); threading.Thread(target=h,args=(c,),daemon=True).start()
  except Exception: break
s.close()
" </dev/null >/dev/null 2>&1 &
echo $! > %s
`, candDataPort, candDataPort, spdSinkPid)
			}

			var rI, rF sshclient.Result
			if tunnelNeedsForeignFirst(tun) {
				rF = h.runOnServer(forSrv, benchBasePrep+fwOpen+startSinkIso+forDep, 25*time.Second)
				if rF.Err == nil {
					rI = h.runOnServer(iranSrv, benchBasePrep+fwOpen+iranDep, 25*time.Second)
				}
			} else if tunnelNeedsIranFirst(tun) {
				rI = h.runOnServer(iranSrv, benchBasePrep+fwOpen+iranDep, 25*time.Second)
				if rI.Err == nil {
					rF = h.runOnServer(forSrv, benchBasePrep+fwOpen+startSinkIso+forDep, 25*time.Second)
				}
			} else {
				var dwg sync.WaitGroup
				dwg.Add(2)
				go func() { defer dwg.Done(); rI = h.runOnServer(iranSrv, benchBasePrep+fwOpen+iranDep, 25*time.Second) }()
				go func() { defer dwg.Done(); rF = h.runOnServer(forSrv, benchBasePrep+fwOpen+startSinkIso+forDep, 25*time.Second) }()
				dwg.Wait()
			}

			if rI.Err == nil && rF.Err == nil {
				time.Sleep(1400 * time.Millisecond)
				var cliIso string
				if isRawUDP {
					cliIso = fmt.Sprintf(`printf '=== IN-TUNNEL UDP SPEEDTEST (ISOLATED): %%s (%%s:%%s) ===\n' %s %s %s
echo "Live service ports are in use on Foreign — testing via isolated UDP port %d (zero impact on live users)."
python3 -c "
import socket, time
port = %d
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1.5)
rtts = []
for _ in range(6):
  try:
    t0 = time.time(); s.sendto(b'P' + b'0'*15, ('127.0.0.1', port))
    if s.recvfrom(64)[0][:1] == b'P': rtts.append((time.time()-t0)*1000)
  except Exception: pass
  time.sleep(0.08)
if rtts: print(f'UDP RTT (min/avg): {min(rtts):.1f} ms / {sum(rtts)/len(rtts):.1f} ms ({len(rtts)}/6 OK)')
else: print('UDP tunnel port unreachable')
pkt = b'D' * 1200; t0 = time.time(); sent = 0
while time.time() - t0 < 2.8:
  try: sent += s.sendto(pkt, ('127.0.0.1', port))
  except Exception: time.sleep(0.002)
dt = max(0.4, time.time() - t0); rx = 0
try:
  s.sendto(b'DONE', ('127.0.0.1', port))
  rep, _ = s.recvfrom(64)
  if rep.startswith(b'RX='): rx = int(rep[3:])
except Exception: pass
s.close()
print(f'UDP Throughput (verified RX): {(rx*8.0)/(dt*1e6):.1f} Mbps (sent {(sent*8.0)/(dt*1e6):.1f} Mbps)')
" 2>&1`, sshclient.ShQuote(tun.Name), sshclient.ShQuote(strings.ToUpper(tun.Engine)), sshclient.ShQuote(strings.ToUpper(strings.Split(tun.Transport, "@")[0])), candDataPort, candDataPort)
				} else {
					cliIso = fmt.Sprintf(`printf '=== IN-TUNNEL SPEEDTEST (ISOLATED): %%s (%%s:%%s) ===\n' %s %s %s
echo "Live service ports are in use on Foreign — testing via isolated port %d (zero impact on live users)."
python3 -c "
import socket, threading, time
port = %d
def dial(tmo=4.0):
  for h in ('127.0.0.1', '::1'):
    try:
      s = socket.create_connection((h, port), tmo)
      s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
      return s
    except Exception:
      pass
  raise OSError('tunnel port unreachable')
rtts = []
for _ in range(4):
  try:
    s = dial(4.0); s.settimeout(3.0); t0 = time.time(); s.sendall(b'P')
    if s.recv(1) == b'P': rtts.append((time.time()-t0)*1000)
    s.close()
  except Exception: pass
  time.sleep(0.15)
if rtts: print(f'RTT (min/avg): {min(rtts):.1f} ms / {sum(rtts)/len(rtts):.1f} ms')
lock = threading.Lock()
def run_dl():
  rs, ra = [0], [0]; tg, tw, te = [0.0], [0.0], [0.0]
  def w():
    ls, la = 0, 0
    try:
      s = dial(5.0); s.settimeout(6.0); s.sendall(b'D')
      f = s.recv(65536)
      if f:
        with lock:
          if tg[0] == 0.0: n0=time.time(); tg[0]=n0; tw[0]=n0+1.4; te[0]=n0+5.0
        la += len(f); wa, ea = tw[0], te[0]
        while time.time() < ea:
          d = s.recv(131072)
          if not d: break
          la += len(d)
          if time.time() >= wa: ls += len(d)
      s.close()
    except Exception: pass
    with lock: rs[0] += ls; ra[0] += la
  ts = [threading.Thread(target=w) for _ in range(6)]
  for t in ts: t.start()
  for t in ts: t.join()
  ne = time.time()
  if rs[0] > 0 and tw[0] > 0: return (rs[0]*8.0)/(max(0.6, min(ne, te[0])-tw[0])*1e6)
  if ra[0] > 0 and tg[0] > 0: return (ra[0]*8.0)/(max(0.4, min(ne, te[0])-tg[0])*1e6)
  return 0.0
def run_ul():
  rs, ra = [0], [0]; tg, tw, te = [0.0], [0.0], [0.0]; buf = b'x'*65536
  def w():
    ls, la = 0, 0
    try:
      s = dial(5.0); s.settimeout(6.0); s.sendall(b'U')
      if s.recv(1) != b'A': s.close(); return
      with lock:
        if tg[0] == 0.0: n0=time.time(); tg[0]=n0; tw[0]=n0+1.2; te[0]=n0+4.2
      wa, ea = tw[0], te[0]
      while time.time() < ea:
        n = s.send(buf)
        if n <= 0: break
        la += n
        if time.time() >= wa: ls += n
      s.close()
    except Exception: pass
    with lock: rs[0] += ls; ra[0] += la
  ts = [threading.Thread(target=w) for _ in range(4)]
  for t in ts: t.start()
  for t in ts: t.join()
  ne = time.time()
  if rs[0] > 0 and tw[0] > 0: return (rs[0]*8.0)/(max(0.6, min(ne, te[0])-tw[0])*1e6)
  if ra[0] > 0 and tg[0] > 0: return (ra[0]*8.0)/(max(0.4, min(ne, te[0])-tg[0])*1e6)
  return 0.0
dl = run_dl(); ul = run_ul()
print(f'Download (Foreign -> Iran, 6 streams): {dl:.1f} Mbps')
print(f'Upload   (Iran -> Foreign, 4 streams): {ul:.1f} Mbps')
" 2>&1`, sshclient.ShQuote(tun.Name), sshclient.ShQuote(strings.ToUpper(tun.Engine)), sshclient.ShQuote(strings.ToUpper(strings.Split(tun.Transport, "@")[0])), candDataPort, candDataPort)
				}
				res := h.runOnServer(iranSrv, cliIso, 28*time.Second)
				writeJSON(w, http.StatusOK, map[string]any{"ok": res.Err == nil, "output": res.Output})
				return
			}
		}
	}

	if !portBusy {
		if isRawUDP {
			startUdpSink := fmt.Sprintf(`setsid python3 -c "
import socket, time
try:
  s=socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
  s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind(('::', %d))
except Exception:
  s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind(('0.0.0.0', %d))
s.settimeout(1.0); end=time.time()+22; rx=0
while time.time()<end:
  try:
    d, addr = s.recvfrom(2048)
    if d[:1] == b'P': s.sendto(b'P', addr)
    elif d == b'DONE': s.sendto(f'RX={rx}'.encode(), addr); break
    elif d: rx += len(d)
  except socket.timeout: continue
  except Exception: break
s.close()
" </dev/null >/dev/null 2>&1 & sleep 0.5`, testPort, testPort)
			_ = h.runOnServer(forSrv, startUdpSink, 8*time.Second)
			cliUdp := fmt.Sprintf(`printf '=== IN-TUNNEL UDP SPEEDTEST: %%s (%%s) -> %%s:%%d ===\n' %s %s %s %d
python3 -c "
import socket, time
host, port = '%s', %d
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1.5)
rtts = []
for _ in range(6):
  try:
    t0 = time.time(); s.sendto(b'P' + b'0'*15, (host, port))
    if s.recvfrom(64)[0][:1] == b'P': rtts.append((time.time()-t0)*1000)
  except Exception: pass
  time.sleep(0.08)
if rtts: print(f'UDP RTT (min/avg): {min(rtts):.1f} ms / {sum(rtts)/len(rtts):.1f} ms ({len(rtts)}/6 OK)')
else: print('UDP tunnel port unreachable')
pkt = b'D' * 1200; t0 = time.time(); sent = 0
while time.time() - t0 < 2.8:
  try: sent += s.sendto(pkt, (host, port))
  except Exception: time.sleep(0.002)
dt = max(0.4, time.time() - t0); rx = 0
try:
  s.sendto(b'DONE', (host, port))
  rep, _ = s.recvfrom(64)
  if rep.startswith(b'RX='): rx = int(rep[3:])
except Exception: pass
s.close()
print(f'UDP Throughput (verified RX): {(rx*8.0)/(dt*1e6):.1f} Mbps (sent {(sent*8.0)/(dt*1e6):.1f} Mbps)')
" 2>&1`, sshclient.ShQuote(tun.Name), sshclient.ShQuote(strings.ToUpper(tun.Engine)), sshclient.ShQuote(targetHost), testPort, targetHost, testPort)
			res := h.runOnServer(iranSrv, cliUdp, 22*time.Second)
			writeJSON(w, http.StatusOK, map[string]any{"ok": res.Err == nil, "output": res.Output})
			return
		}
		startSink := fmt.Sprintf(`setsid python3 -c "
import socket, threading, time
try:
  s=socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
  s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind(('::', %d))
except Exception:
  s=socket.socket(socket.AF_INET, socket.SOCK_STREAM)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind(('0.0.0.0', %d))
s.listen(64); s.settimeout(22)
buf = b'M' * 65536
def h(c):
  try:
    c.settimeout(8.0)
    try:
      c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
      c.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1048576)
    except Exception: pass
    cmd = c.recv(1)
    if cmd == b'P':
      c.sendall(b'P')
    elif cmd == b'D':
      t0 = time.time()
      while time.time() - t0 < 5.5:
        c.sendall(buf)
    elif cmd == b'U':
      c.sendall(b'A')
      while c.recv(262144): pass
  except Exception: pass
  finally:
    try: c.close()
    except Exception: pass
end=time.time()+22
while time.time()<end:
  try:
    c,_=s.accept(); threading.Thread(target=h,args=(c,),daemon=True).start()
  except Exception: break
s.close()
" </dev/null >/dev/null 2>&1 & sleep 0.5`, testPort, testPort)
		_ = h.runOnServer(forSrv, startSink, 8*time.Second)
	}

	if portBusy {
		if isRawUDP {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":     false,
				"output": fmt.Sprintf("=== IN-TUNNEL UDP SPEEDTEST: %s (%s) ===\nAll UDP forwarded ports are actively occupied on Foreign and isolated test could not be created.", tun.Name, strings.ToUpper(tun.Engine)),
			})
			return
		}
		cliRTT := fmt.Sprintf(`printf '=== IN-TUNNEL RTT CHECK: %%s (%%s) -> %%s:%%d ===\n' %s %s %s %d
echo "Note: Port %d is actively used by a live service on Foreign — running safe TCP RTT check."
python3 -c "
import socket, time
rtts=[]
for _ in range(5):
  for h in ('%s', '::1'):
    try:
      t0=time.time(); s=socket.create_connection((h,%d),3); rtts.append((time.time()-t0)*1000); s.close(); break
    except Exception:
      pass
if rtts: print(f'RTT (min/avg/max): {min(rtts):.1f} / {sum(rtts)/len(rtts):.1f} / {max(rtts):.1f} ms ({len(rtts)}/5 OK)')
else: print('Tunnel port unreachable')
" 2>&1`, sshclient.ShQuote(tun.Name), sshclient.ShQuote(strings.ToUpper(tun.Engine)), sshclient.ShQuote(targetHost), testPort, testPort, targetHost, testPort)
		res := h.runOnServer(iranSrv, cliRTT, 15*time.Second)
		writeJSON(w, http.StatusOK, map[string]any{"ok": res.Err == nil, "output": res.Output})
		return
	}
	cliCmd := fmt.Sprintf(`printf '=== IN-TUNNEL SPEEDTEST: %%s (%%s) -> %%s:%%d ===\n' %s %s %s %d
python3 -c "
import socket, threading, time
hosts, port = ('%s', '::1') if '%s' == '127.0.0.1' else ('%s',), %d
def dial(tmo=4.0):
  for h in hosts:
    try:
      s = socket.create_connection((h, port), tmo)
      s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
      return s
    except Exception:
      pass
  raise OSError('tunnel port unreachable')
rtts = []
for _ in range(4):
  try:
    s=dial(4.0); s.settimeout(3.0); t0=time.time(); s.sendall(b'P')
    if s.recv(1) == b'P': rtts.append((time.time()-t0)*1000)
    s.close()
  except Exception: pass
  time.sleep(0.12)
if rtts: print(f'RTT (min/avg): {min(rtts):.1f} ms / {sum(rtts)/len(rtts):.1f} ms')
lock = threading.Lock()
def run_dl():
  rs, ra = [0], [0]; tg, tw, te = [0.0], [0.0], [0.0]
  def w():
    ls, la = 0, 0
    try:
      s = dial(5.0); s.settimeout(6.0); s.sendall(b'D')
      f = s.recv(65536)
      if f:
        with lock:
          if tg[0] == 0.0: n0=time.time(); tg[0]=n0; tw[0]=n0+1.4; te[0]=n0+5.0
        la += len(f); wa, ea = tw[0], te[0]
        while time.time() < ea:
          d = s.recv(131072)
          if not d: break
          la += len(d)
          if time.time() >= wa: ls += len(d)
      s.close()
    except Exception: pass
    with lock: rs[0] += ls; ra[0] += la
  ts = [threading.Thread(target=w) for _ in range(6)]
  for t in ts: t.start()
  for t in ts: t.join()
  ne = time.time()
  if rs[0] > 0 and tw[0] > 0: return (rs[0]*8.0)/(max(0.6, min(ne, te[0])-tw[0])*1e6)
  if ra[0] > 0 and tg[0] > 0: return (ra[0]*8.0)/(max(0.4, min(ne, te[0])-tg[0])*1e6)
  return 0.0
def run_ul():
  rs, ra = [0], [0]; tg, tw, te = [0.0], [0.0], [0.0]; buf = b'x'*65536
  def w():
    ls, la = 0, 0
    try:
      s = dial(5.0); s.settimeout(6.0); s.sendall(b'U')
      if s.recv(1) != b'A': s.close(); return
      with lock:
        if tg[0] == 0.0: n0=time.time(); tg[0]=n0; tw[0]=n0+1.2; te[0]=n0+4.2
      wa, ea = tw[0], te[0]
      while time.time() < ea:
        n = s.send(buf)
        if n <= 0: break
        la += n
        if time.time() >= wa: ls += n
      s.close()
    except Exception: pass
    with lock: rs[0] += ls; ra[0] += la
  ts = [threading.Thread(target=w) for _ in range(4)]
  for t in ts: t.start()
  for t in ts: t.join()
  ne = time.time()
  if rs[0] > 0 and tw[0] > 0: return (rs[0]*8.0)/(max(0.6, min(ne, te[0])-tw[0])*1e6)
  if ra[0] > 0 and tg[0] > 0: return (ra[0]*8.0)/(max(0.4, min(ne, te[0])-tg[0])*1e6)
  return 0.0
dl = run_dl(); ul = run_ul()
print(f'Download (Foreign -> Iran, 6 streams): {dl:.1f} Mbps')
print(f'Upload   (Iran -> Foreign, 4 streams): {ul:.1f} Mbps')
" 2>&1`, sshclient.ShQuote(tun.Name), sshclient.ShQuote(strings.ToUpper(tun.Engine)), sshclient.ShQuote(targetHost), testPort, targetHost, targetHost, targetHost, testPort)

	res := h.runOnServer(iranSrv, cliCmd, 28*time.Second)
	writeJSON(w, http.StatusOK, map[string]any{"ok": res.Err == nil, "output": res.Output})
}

var pingSeqRe = regexp.MustCompile(`icmp_seq=(\d+).*?time=([0-9]+(?:\.[0-9]+)?)`)

func (h *Handler) handleTunnelPing8(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IranServerID    int64  `json:"iran_server_id"`
		ForeignServerID int64  `json:"foreign_server_id"`
		IranIPVer       string `json:"iran_ip_ver"`
		ForeignIPVer    string `json:"foreign_ip_ver"`
		Direction       string `json:"direction"` // "" | "iran_to_foreign" | "foreign_to_iran"
	}
	if !readJSON(w, r, &req) {
		return
	}
	iranSrv, err := h.store.GetServerWithSecret(req.IranServerID)
	if err != nil {
		fail(w, http.StatusNotFound, "Entry server not found")
		return
	}
	forSrv, err := h.store.GetServerWithSecret(req.ForeignServerID)
	if err != nil {
		fail(w, http.StatusNotFound, "Exit server not found")
		return
	}

	srcSrv, dstSrv := iranSrv, forSrv
	useV6 := req.ForeignIPVer == "v6"
	if req.Direction == "foreign_to_iran" {
		srcSrv, dstSrv = forSrv, iranSrv
		useV6 = req.IranIPVer == "v6"
	}
	target := dstSrv.Host
	if useV6 {
		if dstSrv.IPv6 != "" && dstSrv.IPv6 != "N/A" {
			target = dstSrv.IPv6
		} else {
			r6 := h.runOnServer(dstSrv, `sysctl -w net.ipv6.conf.all.disable_ipv6=0 >/dev/null 2>&1 || true; ip -6 route get 2606:4700:4700::1111 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}'`, 8*time.Second)
			if s := strings.TrimSpace(r6.Output); s != "" && strings.Contains(s, ":") {
				target = s
			} else {
				fail(w, http.StatusBadRequest, dstSrv.Name+" does not have a global IPv6 address")
				return
			}
		}
	}

	pingFlag := "-4"
	prepV6 := ""
	if useV6 || strings.Contains(target, ":") {
		pingFlag = "-6"
		prepV6 = "sysctl -w net.ipv6.conf.all.disable_ipv6=0 >/dev/null 2>&1 || true; "
	}
	cmd := fmt.Sprintf(`%sping %s -c 8 -i 0.25 -W 2 %s 2>&1 || true`, prepV6, pingFlag, sshclient.ShQuote(target))
	res := h.runOnServer(srcSrv, cmd, 22*time.Second)

	samples := make([]float64, 8)
	for i := range samples {
		samples[i] = -1 // -1 means lost/timeout
	}
	var sum float64
	received := 0
	for _, line := range strings.Split(res.Output, "\n") {
		if m := pingSeqRe.FindStringSubmatch(line); len(m) == 3 {
			seq, _ := strconv.Atoi(m[1])
			ms, _ := strconv.ParseFloat(m[2], 64)
			if seq >= 1 && seq <= 8 {
				samples[seq-1] = math.Round(ms*10) / 10
				sum += ms
				received++
			}
		}
	}
	avgMs := 0.0
	if received > 0 {
		avgMs = math.Round((sum/float64(received))*10) / 10
	}
	lossPct := math.Round((float64(8-received)/8.0)*1000) / 10

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"target":   target,
		"ip_ver":   map[bool]string{true: "IPv6", false: "IPv4"}[useV6],
		"samples":  samples,
		"received": received,
		"sent":     8,
		"avg_ms":   avgMs,
		"loss_pct": lossPct,
	})
}

// StartTunnelWatchdog checks active MControl tunnels every 45 seconds and automatically
// restarts any systemd tunnel unit that dropped or became inactive on either side.
type backhaulExtraOpts struct {
	Preset          string `json:"preset,omitempty"`
	SNI             string `json:"sni,omitempty"`
	UTLSFingerprint string `json:"utls_fingerprint,omitempty"`
	EdgeIP          string `json:"edge_ip,omitempty"`
	TLSFragment     *bool  `json:"tls_fragment,omitempty"`
	AggressivePool  bool   `json:"aggressive_pool,omitempty"`
	FallbackAddr    string `json:"fallback_addr,omitempty"`
	XHTTPPath       string `json:"xhttp_path,omitempty"`
	XHTTPHost       string `json:"xhttp_host,omitempty"`
	XHTTPMode       string `json:"xhttp_mode,omitempty"`
	KCPMode         string `json:"kcp_mode,omitempty"`
	KCPCrypt        string `json:"kcp_crypt,omitempty"`
	KCPNoFEC        bool   `json:"kcp_nofec,omitempty"`
	ObfsPadMax         int    `json:"obfs_pad_max,omitempty"`
	RealityDest        string `json:"reality_dest,omitempty"`
	RealityShortID     string `json:"reality_short_id,omitempty"`
	RealitySecret      string `json:"reality_secret,omitempty"`
	RealityServerNames string `json:"reality_server_names,omitempty"`
	GRPCServiceName    string `json:"grpc_service_name,omitempty"`
	GRPCAuthority      string `json:"grpc_authority,omitempty"`
	ProxyProtocol      bool   `json:"proxy_protocol,omitempty"`
	WSPath             string `json:"ws_path,omitempty"`
	WSPlainHTTP        bool   `json:"ws_plain_http,omitempty"`
	DNSDomain          string `json:"dns_domain,omitempty"`
	KernelEncap     string `json:"kernel_encap,omitempty"`
	KernelIPsec     string `json:"kernel_ipsec,omitempty"`
	KernelEncrypt   *bool  `json:"kernel_encrypt,omitempty"`
	ForwardMode     string `json:"forward_mode,omitempty"`
	MTU             int    `json:"mtu,omitempty"`
	RateLimitMbps      int    `json:"rate_limit_mbps,omitempty"`
	FailoverTransports string `json:"failover_transports,omitempty"`
	FailoverRestoreSec int    `json:"failover_restore_sec,omitempty"`
	GameMode           bool   `json:"game_mode,omitempty"`
	GameCopies         int    `json:"game_copies,omitempty"`
	GamePorts          string `json:"game_ports,omitempty"`
	PortHopRange       string            `json:"port_hop_range,omitempty"`
	PortHopInterval    int               `json:"port_hop_interval,omitempty"`
	VIPPortMap         map[string]string `json:"vip_port_map,omitempty"`
	TrafficRxBase      uint64            `json:"traffic_rx_base,omitempty"`
	TrafficTxBase      uint64            `json:"traffic_tx_base,omitempty"`
	IranIPOverride     string            `json:"iran_ip_override,omitempty"`
	ForeignIPOverride  string            `json:"foreign_ip_override,omitempty"`
	HeartbeatJitter    int               `json:"heartbeat_jitter,omitempty"`
	SmartTunnel        bool              `json:"smart_tunnel,omitempty"`
	WatReverse         bool              `json:"wat_reverse,omitempty"`
	WatFakeSNI         string            `json:"wat_fake_sni,omitempty"`
	WatECH             string            `json:"wat_ech,omitempty"`
	WatFEC             string            `json:"wat_fec,omitempty"`
	WatUDPHop          int               `json:"wat_udp_hop,omitempty"`
	WatBondMode        string            `json:"wat_bond_mode,omitempty"`
	PaqetMode          string            `json:"paqet_mode,omitempty"`
	PaqetBlock         string            `json:"paqet_block,omitempty"`
	PaqetConn          int               `json:"paqet_conn,omitempty"`
	PaqetTCPBuf        int               `json:"paqet_tcpbuf,omitempty"`
	PaqetUDPBuf        int               `json:"paqet_udpbuf,omitempty"`
	PaqetLocalFlag     string            `json:"paqet_local_flag,omitempty"`
	PaqetRemoteFlag    string            `json:"paqet_remote_flag,omitempty"`
	PaqetFwdProto      string            `json:"paqet_fwd_proto,omitempty"`
	PaqetMTU           int               `json:"paqet_mtu,omitempty"`
	PaqetRcvwnd        int               `json:"paqet_rcvwnd,omitempty"`
	PaqetSndwnd        int               `json:"paqet_sndwnd,omitempty"`
	PaqetDshard        int               `json:"paqet_dshard,omitempty"`
	PaqetPshard        int               `json:"paqet_pshard,omitempty"`
	PaqetSockbuf       int               `json:"paqet_sockbuf,omitempty"`
	PaqetSmuxbuf       int               `json:"paqet_smuxbuf,omitempty"`
	PaqetStreambuf     int               `json:"paqet_streambuf,omitempty"`
	PaqetSmuxkalive    int               `json:"paqet_smuxkalive,omitempty"`
	PaqetSmuxktimeout  int               `json:"paqet_smuxktimeout,omitempty"`
	PaqetNoDelay       *int              `json:"paqet_nodelay,omitempty"`
	PaqetInterval      int               `json:"paqet_interval,omitempty"`
	PaqetResend        *int              `json:"paqet_resend,omitempty"`
	PaqetNoCongestion  *int              `json:"paqet_nocongestion,omitempty"`
	PaqetWDelay        *bool             `json:"paqet_wdelay,omitempty"`
	PaqetAckNoDelay    *bool             `json:"paqet_acknodelay,omitempty"`
}

// StartTunnelWatchdog runs in strictly READ-ONLY Alert-Only mode (v1.0.8.4):
// It NEVER restarts systemd tunnel units, NEVER rotates ports automatically, and NEVER switches protocols.
// If a tunnel unit becomes inactive on either side, it only alerts via Telegram & panel incident log.
func (h *Handler) StartTunnelWatchdog() {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[watchdog] panic recovered: %v", r)
			}
		}()
		for {
			select {
			case <-h.stopCh:
				return
			case <-time.After(90 * time.Second):
			}
			if h.isStopped() {
				return
			}
			if h.isLicenseTunnelsCut() {
				continue
			}
			list, err := h.store.ListTunnels()
			if err != nil || len(list) == 0 {
				continue
			}
			// Batch all tunnel unit checks into 1 remote command per unique server (instead of 2*N separate calls).
			var activeTuns []db.Tunnel
			srvTuns := map[int64][]int64{}
			for _, tun := range list {
				if tun.Status != "active" || h.isTunnelDeleting(tun.ID) || h.isTunnelInMaintenanceGrace(tun.ID) || h.isServerReplacing(tun.IranServerID) || h.isServerReplacing(tun.ForeignServerID) {
					continue
				}
				activeTuns = append(activeTuns, tun)
				if tun.IranServerID > 0 {
					srvTuns[tun.IranServerID] = append(srvTuns[tun.IranServerID], tun.ID)
				}
				if tun.ForeignServerID > 0 {
					srvTuns[tun.ForeignServerID] = append(srvTuns[tun.ForeignServerID], tun.ID)
				}
			}
			if len(activeTuns) == 0 {
				continue
			}
			var resMu sync.Mutex
			// srvStatus[srvID][tunID] = "WD_OK" | "WD_DOWN" | "WD_MISSING"
			srvStatus := map[int64]map[int64]string{}
			sem := make(chan struct{}, 4)
			var wg sync.WaitGroup
			for sid, tids := range srvTuns {
				srvID := sid
				seen := map[int64]bool{}
				var uniq []int64
				for _, tid := range tids {
					if !seen[tid] {
						seen[tid] = true
						uniq = append(uniq, tid)
					}
				}
				wg.Add(1)
				sem <- struct{}{}
				go func() {
					defer wg.Done()
					defer func() { <-sem }()
					defer func() {
						if r := recover(); r != nil {
							log.Printf("[watchdog] server %d panic recovered: %v", srvID, r)
						}
					}()
					srv, serr := h.store.GetServerWithSecret(srvID)
					if serr != nil || srv == nil {
						return
					}
					var sb strings.Builder
					for _, tid := range uniq {
						unit := fmt.Sprintf("mcontrol-tun-%d.service", tid)
						fmt.Fprintf(&sb, "if [ ! -f /etc/systemd/system/%[1]s ]; then echo 'WD|%[2]d|WD_MISSING'; elif systemctl is-active --quiet %[1]s; then echo 'WD|%[2]d|WD_OK'; else echo 'WD|%[2]d|WD_DOWN'; fi\n", unit, tid)
					}
					res := h.runOnServer(srv, sb.String(), 12*time.Second)
					if res.Err != nil {
						return
					}
					m := map[int64]string{}
					for _, ln := range strings.Split(res.Output, "\n") {
						ln = strings.TrimSpace(ln)
						if !strings.HasPrefix(ln, "WD|") {
							continue
						}
						parts := strings.SplitN(ln, "|", 3)
						if len(parts) == 3 {
							if tid, perr := strconv.ParseInt(parts[1], 10, 64); perr == nil {
								m[tid] = strings.TrimSpace(parts[2])
							}
						}
					}
					resMu.Lock()
					srvStatus[srvID] = m
					resMu.Unlock()
				}()
			}
			wg.Wait()

			for _, t := range activeTuns {
				irMap, okIr := srvStatus[t.IranServerID]
				frMap, okFr := srvStatus[t.ForeignServerID]
				if !okIr && !okFr {
					continue
				}
				irSt := ""
				if okIr {
					irSt = irMap[t.ID]
				}
				frSt := ""
				if okFr {
					frSt = frMap[t.ID]
				}
				irDown := okIr && (irSt == "WD_DOWN" || irSt == "WD_MISSING")
				frDown := okFr && (frSt == "WD_DOWN" || frSt == "WD_MISSING")
				if irDown || frDown {
					h.tunHealerMu.Lock()
					if h.tunWdDownStreak == nil {
						h.tunWdDownStreak = map[int64]int{}
					}
					if h.tunWdOKStreak == nil {
						h.tunWdOKStreak = map[int64]int{}
					}
					h.tunWdOKStreak[t.ID] = 0
					h.tunWdDownStreak[t.ID]++
					dStreak := h.tunWdDownStreak[t.ID]
					h.tunHealerMu.Unlock()
					if dStreak >= 2 {
						var sides []string
						if irDown {
							sides = append(sides, "Iran service inactive")
						}
						if frDown {
							sides = append(sides, "Foreign service inactive")
						}
						h.notifyTunnelDownAlert(t.ID, strings.Join(sides, " + "))
					}
				} else if okIr && okFr && irSt == "WD_OK" && frSt == "WD_OK" {
					h.tunHealerMu.Lock()
					if h.tunWdDownStreak == nil {
						h.tunWdDownStreak = map[int64]int{}
					}
					if h.tunWdOKStreak == nil {
						h.tunWdOKStreak = map[int64]int{}
					}
					h.tunWdDownStreak[t.ID] = 0
					h.tunWdOKStreak[t.ID]++
					oStreak := h.tunWdOKStreak[t.ID]
					h.tunHealerMu.Unlock()
					// Do not emit false recovery if live connectivity probe still marks tunnel disconnected
					liveDisconnected := false
					h.tunLiveCacheMu.RLock()
					if cached, okC := h.tunLiveCache[t.ID]; okC {
						if at, okAt := h.tunLiveCacheAt[t.ID]; okAt && time.Since(at) < 120*time.Second && !cached.Connected {
							liveDisconnected = true
						}
					}
					h.tunLiveCacheMu.RUnlock()
					if !liveDisconnected && oStreak >= 2 {
						h.notifyTunnelRecoveredAlert(t.ID, "")
					}
				}
			}
		}
	}()
}


// handleTunnelPMTU measures true Path MTU between Iran and Foreign nodes via DF-bit binary search
// and applies optimal tunnel MTU live on both sides.
func (h *Handler) handleTunnelPMTU(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	tun, err := h.store.GetTunnel(id)
	if err != nil {
		fail(w, http.StatusNotFound, "tunnel not found")
		return
	}
	iranSrv, err := h.store.GetServerWithSecret(tun.IranServerID)
	if err != nil {
		fail(w, http.StatusNotFound, "Iran server not found")
		return
	}
	forSrv, err := h.store.GetServerWithSecret(tun.ForeignServerID)
	if err != nil {
		fail(w, http.StatusNotFound, "Foreign server not found")
		return
	}
	target := forSrv.Host
	probeCmd := fmt.Sprintf(`lo=1200; hi=1472; best=1280
while [ $lo -le $hi ]; do
  mid=$(( (lo + hi) / 2 ))
  if ping -c 1 -W 1 -M do -s "$mid" %s >/dev/null 2>&1; then
    best=$((mid + 28))
    lo=$((mid + 1))
  else
    hi=$((mid - 1))
  fi
done
echo "PMTU=$best"`, sshclient.ShQuote(target))
	res := h.runOnServer(iranSrv, probeCmd, 25*time.Second)
	pathMTU := 1500
	for _, ln := range strings.Split(res.Output, "\n") {
		if strings.HasPrefix(ln, "PMTU=") {
			if v, e := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(ln, "PMTU="))); e == nil && v >= 1280 && v <= 1500 {
				pathMTU = v
			}
		}
	}
	_, pIpMode := splitTransportIPMode(tun.Transport)
	overhead := 48
	switch tun.Engine {
	case "ip6gre":
		overhead = 64
	case "vxlan":
		overhead = 50
		if pIpMode == "v6" || pIpMode == "6to6" {
			overhead = 70
		}
	case "gre":
		overhead = 36
		if pIpMode == "6to4" {
			overhead = 68
		} else if pIpMode == "6to6" || pIpMode == "v6" {
			overhead = 56
		}
	case "ipip":
		overhead = 24
		if pIpMode == "6to6" || pIpMode == "v6" {
			overhead = 44
		}
	}
	var ex backhaulExtraOpts
	if strings.TrimSpace(tun.ExtraJSON) != "" {
		_ = json.Unmarshal([]byte(tun.ExtraJSON), &ex)
	}
	if ex.KernelIPsec != "" {
		overhead += 64
	}
	if ex.KernelEncap == "fou" {
		overhead += 8
	}
	optMTU := pathMTU - overhead
	if optMTU < 1240 {
		optMTU = 1240
	}
	applied := false
	if tun.Engine == "gre" || tun.Engine == "ip6gre" || tun.Engine == "ipip" || tun.Engine == "vxlan" {
		ifName := fmt.Sprintf("mctun%d", tun.ID)
		unitSh := fmt.Sprintf("/etc/mcontrol/tunnels/mcontrol-tun-%d.sh", tun.ID)
		setCmd := fmt.Sprintf(`ip link set %s mtu %d 2>/dev/null || true
if [ -f %s ]; then sed -i -E 's/(ip link set %s mtu )[0-9]+/\1%d/' %s 2>/dev/null || true; fi`, ifName, optMTU, unitSh, ifName, optMTU, unitSh)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _ = h.runOnServer(iranSrv, setCmd, 10*time.Second) }()
		go func() { defer wg.Done(); _ = h.runOnServer(forSrv, setCmd, 10*time.Second) }()
		wg.Wait()
		ex.MTU = optMTU
		if eb, mErr := json.Marshal(ex); mErr == nil {
			tun.ExtraJSON = string(eb)
			_ = h.store.UpdateTunnelFull(tun)
		}
		applied = true
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"path_mtu":    pathMTU,
		"optimal_mtu": optMTU,
		"overhead":    overhead,
		"applied":     applied,
		"message":     fmt.Sprintf("Measured Path MTU = %d bytes -> Optimal Tunnel MTU = %d (overhead %dB)", pathMTU, optMTU, overhead),
	})
}

// handleFindFreePort checks whether a port is free on both Iran & Foreign nodes and suggests a free port.
func (h *Handler) handleFindFreePort(w http.ResponseWriter, r *http.Request) {
	irID, _ := strconv.ParseInt(r.URL.Query().Get("iran_id"), 10, 64)
	frID, _ := strconv.ParseInt(r.URL.Query().Get("foreign_id"), 10, 64)
	pref, _ := strconv.Atoi(r.URL.Query().Get("preferred"))
	if pref < 1024 || pref > 65000 {
		pref = 3080
	}
	iranSrv, err1 := h.store.GetServerWithSecret(irID)
	forSrv, err2 := h.store.GetServerWithSecret(frID)
	if err1 != nil || err2 != nil {
		fail(w, http.StatusBadRequest, "select both Iran and Foreign servers first")
		return
	}
	listCmd := `ss -H -tuln 2>/dev/null | awk '{n=split($5,a,":"); p=a[n]; if(p~/^[0-9]+$/) print p}' | sort -nu`
	var wg sync.WaitGroup
	var r1, r2 sshclient.Result
	wg.Add(2)
	go func() { defer wg.Done(); r1 = h.runOnServer(iranSrv, listCmd, 10*time.Second) }()
	go func() { defer wg.Done(); r2 = h.runOnServer(forSrv, listCmd, 10*time.Second) }()
	wg.Wait()

	busy := map[int]bool{}
	for _, out := range []string{r1.Output, r2.Output} {
		for _, ln := range strings.Split(out, "\n") {
			if p, e := strconv.Atoi(strings.TrimSpace(ln)); e == nil {
				busy[p] = true
			}
		}
	}
	if !busy[pref] {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "free": true, "port": pref, "message": fmt.Sprintf("Port %d is free on both servers", pref)})
		return
	}
	suggested := pref
	for p := pref + 1; p < 60000; p++ {
		if !busy[p] {
			suggested = p
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"free":      false,
		"busy_port": pref,
		"port":      suggested,
		"message":   fmt.Sprintf("Port %d is BUSY — switched to free port %d", pref, suggested),
	})
}

// handleCreateMultiHopTunnel deploys a 3-server chained relay tunnel: Iran -> Relay -> Foreign.
func (h *Handler) handleCreateMultiHopTunnel(w http.ResponseWriter, r *http.Request) {
	if h.isLicenseTunnelsCut() {
		fail(w, http.StatusPaymentRequired, "tunnels are currently cut by license administrator")
		return
	}
	if err := h.checkLicenseFeature("multihop"); err != nil {
		fail(w, http.StatusPaymentRequired, err.Error())
		return
	}
	if err := h.checkLicenseQuota("tunnels"); err != nil {
		fail(w, http.StatusPaymentRequired, err.Error())
		return
	}
	if h.lic != nil {
		if list, lerr := h.store.ListTunnels(); lerr == nil {
			if err := h.lic.CheckQuota("tunnels", len(list)+1); err != nil {
				fail(w, http.StatusPaymentRequired, err.Error()+" (multi-hop requires 2 tunnel slots)")
				return
			}
		}
	}
	var req struct {
		Name            string `json:"name"`
		Engine          string `json:"engine"`
		Transport       string `json:"transport"`
		IranServerID    int64  `json:"iran_server_id"`
		RelayServerID   int64  `json:"relay_server_id"`
		ForeignServerID int64  `json:"foreign_server_id"`
		TunnelPort      int    `json:"tunnel_port"`
		Token           string `json:"token"`
		Ports           string `json:"ports"`
		IPMode          string `json:"ip_mode"`
		Preset          string `json:"preset"`
		EdgeIP          string `json:"edge_ip"`
		SNI             string `json:"sni"`
		UTLSFingerprint string `json:"utls_fingerprint"`
		TLSFragment     *bool  `json:"tls_fragment"`
		ProxyProtocol   bool   `json:"proxy_protocol"`
		RateLimitMbps   int    `json:"rate_limit_mbps"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.IranServerID <= 0 || req.RelayServerID <= 0 || req.ForeignServerID <= 0 {
		fail(w, http.StatusBadRequest, "iran, relay, and foreign servers are all required")
		return
	}
	if req.IranServerID == req.RelayServerID || req.RelayServerID == req.ForeignServerID || req.IranServerID == req.ForeignServerID {
		fail(w, http.StatusBadRequest, "iran, relay, and foreign must be 3 distinct servers")
		return
	}
	iranSrv, e1 := h.store.GetServerWithSecret(req.IranServerID)
	relaySrv, e2 := h.store.GetServerWithSecret(req.RelayServerID)
	forSrv, e3 := h.store.GetServerWithSecret(req.ForeignServerID)
	if e1 != nil || e2 != nil || e3 != nil {
		fail(w, http.StatusNotFound, "one or more selected servers not found")
		return
	}

	eng, mhDefPreset := normalizeTunnelEngineAlias(req.Engine)
	if eng == "" {
		eng = "backhaul"
	}
	if mhDefPreset != "" && strings.TrimSpace(req.Preset) == "" {
		req.Preset = mhDefPreset
	}
	switch eng {
	case "mpulse", "backpack", "eztunnel", "wattun", "backhaul", "rathole", "paqet", "gost", "gre", "ip6gre", "vxlan":
	default:
		fail(w, http.StatusBadRequest, "unsupported engine for multi-hop tunnel")
		return
	}
	tr := strings.ToLower(strings.TrimSpace(req.Transport))
	if tr == "" {
		switch eng {
		case "mpulse":
			tr = "pulse-reality"
		case "backpack":
			tr = "stealth"
		case "eztunnel":
			tr = "reality"
		default:
			tr = "tcpmux"
		}
	}
	ipm := strings.ToLower(strings.TrimSpace(req.IPMode))
	if (ipm == "v6" || ipm == "6to4" || ipm == "6to6") && !strings.Contains(tr, "@") {
		tr = tr + "@" + ipm
	}
	if req.TunnelPort < 1 || req.TunnelPort > 65534 {
		req.TunnelPort = 3080
	}
	mhPorts := parseOpsPorts(req.Ports)
	if len(mhPorts) == 0 {
		fail(w, http.StatusBadRequest, "at least one valid forward port is required")
		return
	}
	if rMsg := checkReservedManagementPorts(iranSrv, relaySrv, req.TunnelPort, mhPorts); rMsg != "" {
		fail(w, http.StatusConflict, rMsg)
		return
	}
	if rMsg := checkReservedManagementPorts(relaySrv, forSrv, req.TunnelPort+1, mhPorts); rMsg != "" {
		fail(w, http.StatusConflict, rMsg)
		return
	}
	tok := strings.TrimSpace(req.Token)
	if tok == "" {
		tok = randTunnelToken()
	} else if !safeLegacyName.MatchString(tok) {
		fail(w, http.StatusBadRequest, "tunnel token must contain only letters, numbers, dot, underscore, hyphen")
		return
	}
	baseName := strings.TrimSpace(req.Name)
	if baseName == "" {
		baseName = fmt.Sprintf("%s-%s-%s", iranSrv.Name, relaySrv.Name, forSrv.Name)
	}
	if !safeLegacyName.MatchString(baseName) {
		fail(w, http.StatusBadRequest, "tunnel name must be 1-64 chars: letters, numbers, dot, underscore, hyphen only")
		return
	}
	exBytes, _ := json.Marshal(backhaulExtraOpts{
		Preset:          req.Preset,
		EdgeIP:          strings.TrimSpace(req.EdgeIP),
		SNI:             strings.TrimSpace(req.SNI),
		UTLSFingerprint: strings.TrimSpace(req.UTLSFingerprint),
		TLSFragment:     req.TLSFragment,
		ProxyProtocol:   req.ProxyProtocol,
		RateLimitMbps:   req.RateLimitMbps,
	})

	// Hop 1: Iran -> Relay (uses TunnelPort)
	hop1 := &db.Tunnel{
		Name:            baseName + " [Hop1]",
		Engine:          eng,
		Transport:       tr,
		IranServerID:    iranSrv.ID,
		ForeignServerID: relaySrv.ID,
		TunnelPort:      req.TunnelPort,
		Token:           tok,
		Ports:           strings.TrimSpace(req.Ports),
		ExtraJSON:       string(exBytes),
		Status:          "deploying",
	}
	id1, err := h.store.AddTunnel(hop1)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	hop1.ID = id1
	if eng == "gre" || eng == "ip6gre" || eng == "ipip" || eng == "vxlan" {
		hop1.Subnet = fmt.Sprintf("10.10.%d", (id1%240)+10)
		_ = h.store.UpdateTunnelSubnet(id1, hop1.Subnet)
	}

	// Hop 2: Relay -> Foreign (uses TunnelPort+1)
	hop2 := &db.Tunnel{
		Name:            baseName + " [Hop2]",
		Engine:          eng,
		Transport:       tr,
		IranServerID:    relaySrv.ID,
		ForeignServerID: forSrv.ID,
		TunnelPort:      req.TunnelPort + 1,
		Token:           tok + "-h2",
		Ports:           strings.TrimSpace(req.Ports),
		ExtraJSON:       string(exBytes),
		Status:          "deploying",
	}
	id2, err := h.store.AddTunnel(hop2)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	hop2.ID = id2
	if eng == "gre" || eng == "ip6gre" || eng == "ipip" || eng == "vxlan" {
		hop2.Subnet = fmt.Sprintf("10.10.%d", (id2%240)+10)
		_ = h.store.UpdateTunnelSubnet(id2, hop2.Subnet)
	}

	s1I, s1R := buildTunnelDeployScripts(hop1, iranSrv, relaySrv, mhPorts, h.panelInstanceID())
	s2R, s2F := buildTunnelDeployScripts(hop2, relaySrv, forSrv, mhPorts, h.panelInstanceID())

	var wg sync.WaitGroup
	var r1I, r1R, r2R, r2F sshclient.Result
	wg.Add(3)
	go func() { defer wg.Done(); r1I = h.runOnServer(iranSrv, s1I, 55*time.Second) }()
	go func() {
		defer wg.Done()
		r1R = h.runOnServer(relaySrv, s1R, 55*time.Second)
		r2R = h.runOnServer(relaySrv, s2R, 55*time.Second)
	}()
	go func() { defer wg.Done(); r2F = h.runOnServer(forSrv, s2F, 55*time.Second) }()
	wg.Wait()

	joinHopErr := func(lblA string, a sshclient.Result, lblB string, b sshclient.Result) string {
		var parts []string
		if a.Err != nil {
			parts = append(parts, lblA+": "+a.Err.Error())
		}
		if b.Err != nil {
			parts = append(parts, lblB+": "+b.Err.Error())
		}
		return strings.Join(parts, " | ")
	}
	if r1I.Err == nil && r1R.Err == nil {
		_ = h.store.UpdateTunnelStatus(id1, "active", "")
	} else {
		_ = h.store.UpdateTunnelStatus(id1, "error", joinHopErr("Iran", r1I, "Relay", r1R))
	}
	if r2R.Err == nil && r2F.Err == nil {
		_ = h.store.UpdateTunnelStatus(id2, "active", "")
	} else {
		_ = h.store.UpdateTunnelStatus(id2, "error", joinHopErr("Relay", r2R, "Foreign", r2F))
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      r1I.Err == nil && r1R.Err == nil && r2R.Err == nil && r2F.Err == nil,
		"hop1_id": id1,
		"hop2_id": id2,
		"message": fmt.Sprintf("Multi-Hop Relay deployed: %s -> %s -> %s", iranSrv.Name, relaySrv.Name, forSrv.Name),
	})
}

// probeBusyListeningPorts inspects live TCP/UDP listening sockets on a server via `ss -H -tulnp`
// and returns a map of busy port -> process name (if detectable).
func (h *Handler) probeBusyListeningPorts(srv *db.Server, ports []int) map[int]string {
	busy := map[int]string{}
	if srv == nil || len(ports) == 0 {
		return busy
	}
	seen := map[int]bool{}
	var sb strings.Builder
	sb.WriteString("LST=$(ss -H -tulnp 2>/dev/null || ss -H -tuln 2>/dev/null || true)\n")
	for _, p := range ports {
		if p <= 0 || p > 65535 || seen[p] {
			continue
		}
		seen[p] = true
		fmt.Fprintf(&sb, "ln=$(printf '%%s\\n' \"$LST\" | awk '$5 ~ /(:|\\.)%d$/ {print; exit}'); if [ -n \"$ln\" ]; then pn=$(printf '%%s' \"$ln\" | sed -nE 's/.*\"([^\"]+)\".*/\\1/p'); echo \"BUSY|%d|$pn\"; fi\n", p, p)
	}
	sb.WriteString("true\n")
	res := h.runOnServer(srv, sb.String(), 8*time.Second)
	for _, ln := range strings.Split(res.Output, "\n") {
		ln = strings.TrimSpace(ln)
		if !strings.HasPrefix(ln, "BUSY|") {
			continue
		}
		parts := strings.SplitN(ln, "|", 3)
		if len(parts) >= 2 {
			if pn, err := strconv.Atoi(parts[1]); err == nil && pn > 0 {
				proc := ""
				if len(parts) >= 3 {
					proc = strings.TrimSpace(parts[2])
				}
				busy[pn] = proc
			}
		}
	}
	return busy
}

// handleCheckTunnelPorts checks both DB tunnels and live listening ports on the Iran server
// before creating a tunnel, returning structured port conflicts.
func (h *Handler) handleCheckTunnelPorts(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IranServerID    int64  `json:"iran_server_id"`
		ForeignServerID int64  `json:"foreign_server_id"`
		ExcludeTunnelID int64  `json:"exclude_tunnel_id"`
		Ports           string `json:"ports"`
		TunnelPort      int    `json:"tunnel_port"`
		Engine          string `json:"engine"`
		Transport       string `json:"transport"`
		CheckLive       bool   `json:"check_live"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	chkEng, _ := normalizeTunnelEngineAlias(req.Engine)
	needCtrlOnIran := req.TunnelPort > 0 && tunnelHasIranControlPort(chkEng, req.Transport)
	_, portList, _ := normalizePorts(req.Ports)
	newPortSet := map[int]bool{}
	for _, p := range portList {
		newPortSet[p] = true
	}

	type portConflict struct {
		Port       int    `json:"port"`
		Kind       string `json:"kind"`   // forward | control
		Source     string `json:"source"` // tunnel | live
		Detail     string `json:"detail"`
		SamePair   bool   `json:"same_pair,omitempty"`
	}
	conflicts := []portConflict{}
	seenKey := map[string]bool{}
	addConf := func(c portConflict) {
		k := fmt.Sprintf("%d:%s:%s", c.Port, c.Kind, c.Source)
		if seenKey[k] {
			return
		}
		seenKey[k] = true
		conflicts = append(conflicts, c)
	}

	selfOwnedPorts := map[int]bool{}
	if list, err := h.store.ListTunnels(); err == nil && req.IranServerID > 0 {
		for _, ex := range list {
			if req.ExcludeTunnelID > 0 && ex.ID == req.ExcludeTunnelID {
				// Record ports currently owned by the edited tunnel on the same Iran server so live ss check doesn't self-flag them
				if ex.IranServerID == req.IranServerID && (ex.Status == "active" || ex.Status == "deploying") {
					if _, epList, perr := normalizePorts(ex.Ports); perr == nil {
						for _, ep := range epList {
							selfOwnedPorts[ep] = true
						}
					}
					if ex.TunnelPort > 0 {
						selfOwnedPorts[ex.TunnelPort] = true
					}
				}
				continue
			}
			if ex.Status != "active" && ex.Status != "deploying" {
				continue
			}
			if ex.IranServerID != req.IranServerID {
				continue
			}
			samePair := (req.ForeignServerID > 0 && ex.ForeignServerID == req.ForeignServerID)
			if _, epList, perr := normalizePorts(ex.Ports); perr == nil {
				for _, ep := range epList {
					if newPortSet[ep] {
						addConf(portConflict{Port: ep, Kind: "forward", Source: "tunnel", Detail: ex.Name, SamePair: samePair})
					}
				}
			}
			if needCtrlOnIran && ex.TunnelPort == req.TunnelPort {
				addConf(portConflict{Port: req.TunnelPort, Kind: "control", Source: "tunnel", Detail: ex.Name, SamePair: samePair})
			}
		}
	}

	if req.CheckLive && req.IranServerID > 0 && (len(portList) > 0 || needCtrlOnIran) {
		if iranSrv, err := h.store.GetServerWithSecret(req.IranServerID); err == nil && iranSrv != nil {
			var checkList []int
			for _, p := range portList {
				if !selfOwnedPorts[p] {
					checkList = append(checkList, p)
				}
			}
			if needCtrlOnIran && !selfOwnedPorts[req.TunnelPort] {
				checkList = append(checkList, req.TunnelPort)
			}
			liveBusy := h.probeBusyListeningPorts(iranSrv, checkList)
			for p, proc := range liveBusy {
				kind := "forward"
				if p == req.TunnelPort && !newPortSet[p] {
					kind = "control"
				}
				// Skip duplicate report if already reported by a DB tunnel on same port
				if seenKey[fmt.Sprintf("%d:%s:tunnel", p, kind)] {
					continue
				}
				det := proc
				if det == "" {
					det = "listening socket"
				}
				addConf(portConflict{Port: p, Kind: kind, Source: "live", Detail: det})
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"conflicts": conflicts,
		"has_conflict": len(conflicts) > 0,
	})
}

func (h *Handler) handleForceKillTunnelPorts(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ServerID   int64  `json:"server_id"`
		Ports      []int  `json:"ports"`
		PortsCSV   string `json:"ports_csv"`
		TunnelPort int    `json:"tunnel_port"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.ServerID <= 0 {
		fail(w, http.StatusBadRequest, "server_id is required")
		return
	}
	srv, err := h.store.GetServerWithSecret(req.ServerID)
	if err != nil || srv == nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}

	portSet := map[int]bool{}
	var reqPorts []int
	addP := func(p int) {
		if p >= 1 && p <= 65535 && !portSet[p] {
			portSet[p] = true
			reqPorts = append(reqPorts, p)
		}
	}
	for _, p := range req.Ports {
		addP(p)
	}
	if strings.TrimSpace(req.PortsCSV) != "" {
		if _, pl, perr := normalizePorts(req.PortsCSV); perr == nil {
			for _, p := range pl {
				addP(p)
			}
		}
	}
	if req.TunnelPort > 0 {
		addP(req.TunnelPort)
	}
	if len(reqPorts) == 0 {
		fail(w, http.StatusBadRequest, "at least one valid port is required")
		return
	}
	if len(reqPorts) > 64 {
		reqPorts = reqPorts[:64]
	}

	protectedPorts := map[int]string{
		22:                "SSH",
		outboundSocksPort: "Master Outbound",
	}
	if srv.Port > 0 {
		protectedPorts[srv.Port] = "Server SSH"
	}
	if srv.AgentPort > 0 {
		protectedPorts[srv.AgentPort] = "Peer Agent"
	} else {
		protectedPorts[2054] = "Peer Agent"
	}
	if panelPort, perr := strconv.Atoi(strings.TrimSpace(h.currentPort)); perr == nil && panelPort > 0 {
		protectedPorts[panelPort] = "MControl Panel"
	}

	var allowedPorts []int
	var skippedProtected []string
	for _, p := range reqPorts {
		if why, prot := protectedPorts[p]; prot {
			skippedProtected = append(skippedProtected, fmt.Sprintf("%d (%s)", p, why))
			continue
		}
		allowedPorts = append(allowedPorts, p)
	}
	if len(allowedPorts) == 0 {
		fail(w, http.StatusForbidden, "all requested ports are protected management ports: "+strings.Join(skippedProtected, ", "))
		return
	}

	var pStrs []string
	for _, p := range allowedPorts {
		pStrs = append(pStrs, strconv.Itoa(p))
	}

	script := fmt.Sprintf(`LST=$(ss -H -tulnp 2>/dev/null || true)
RELOAD_NEEDED=0
for P in %s; do
  PIDS=$(printf '%%s\n' "$LST" | awk -v p="$P" '{n=split($5,a,":"); if(a[n]==p) print}' | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u)
  HAS_PROT=0
  KILLED_ANY=0
  for PID in $PIDS; do
    [ -z "$PID" ] && continue
    [ "$PID" -le 1 ] 2>/dev/null && HAS_PROT=1 && continue
    [ "$PID" = "$$" ] || [ "$PID" = "$PPID" ] && continue
    COMM=$(cat "/proc/$PID/comm" 2>/dev/null || true)
    case "$COMM" in
      sshd|systemd|init|mcontrol|mcontrol-agent|dockerd|containerd|containerd-shim*)
        HAS_PROT=1
        echo "PROTECTED|$P|$COMM"
        continue
        ;;
    esac
    UNIT=$(grep -oE '[A-Za-z0-9_.@-]+\.service' "/proc/$PID/cgroup" 2>/dev/null | head -n1 || true)
    if [ -n "$UNIT" ]; then
      case "$UNIT" in
        ssh.service|sshd.service|mcontrol.service|mcontrol-agent*.service|systemd-*.service|docker.service|containerd.service)
          HAS_PROT=1
          echo "PROTECTED|$P|$UNIT"
          continue
          ;;
      esac
      systemctl stop "$UNIT" 2>/dev/null || true
      systemctl disable --now "$UNIT" 2>/dev/null || true
      systemctl kill -s SIGKILL "$UNIT" 2>/dev/null || true
      case "$UNIT" in
        mcontrol-tun-*.service)
          rm -f "/etc/systemd/system/$UNIT" "/etc/systemd/system/multi-user.target.wants/$UNIT" "/etc/mcontrol/tunnels/${UNIT%%.service}"[._-]* 2>/dev/null || true
          RELOAD_NEEDED=1
          ;;
      esac
      systemctl reset-failed "$UNIT" 2>/dev/null || true
    fi
    kill -9 "$PID" 2>/dev/null || true
    KILLED_ANY=1
    echo "KILLED|$P|${COMM:-proc}|${UNIT:-}"
  done
  if [ "$HAS_PROT" -eq 0 ] && command -v fuser >/dev/null 2>&1; then
    if ss -H -tuln 2>/dev/null | awk -v p="$P" '{n=split($5,a,":"); if(a[n]==p){found=1;exit}} END{exit !found}'; then
      fuser -k -9 "${P}/tcp" 2>/dev/null || true
      fuser -k -9 "${P}/udp" 2>/dev/null || true
      [ "$KILLED_ANY" -eq 0 ] && echo "KILLED|$P|fuser|"
    fi
  fi
done
if [ "$RELOAD_NEEDED" -eq 1 ]; then
  systemctl daemon-reload 2>/dev/null || true
fi
echo "DONE"
`, strings.Join(pStrs, " "))

	res := h.runOnServer(srv, script, 20*time.Second)
	if res.Err != nil && !strings.Contains(res.Output, "DONE") {
		fail(w, http.StatusBadGateway, "force-kill failed on "+srv.Name+": "+res.Err.Error())
		return
	}

	var killed []string
	killedUnits := map[string]bool{}
	for _, ln := range strings.Split(res.Output, "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "KILLED|") {
			parts := strings.SplitN(ln, "|", 4)
			if len(parts) >= 3 {
				if len(parts) >= 4 && strings.TrimSpace(parts[3]) != "" {
					u := strings.TrimSpace(parts[3])
					killedUnits[u] = true
					killed = append(killed, fmt.Sprintf(":%s (%s / %s)", parts[1], parts[2], u))
				} else {
					killed = append(killed, fmt.Sprintf(":%s (%s)", parts[1], parts[2]))
				}
			}
		} else if strings.HasPrefix(ln, "PROTECTED|") {
			parts := strings.SplitN(ln, "|", 3)
			if len(parts) >= 3 {
				skippedProtected = append(skippedProtected, fmt.Sprintf("%s (%s)", parts[1], parts[2]))
			}
		}
	}

	if len(killedUnits) > 0 {
		if allTuns, lerr := h.store.ListTunnels(); lerr == nil {
			for _, tu := range allTuns {
				uName := fmt.Sprintf("mcontrol-tun-%d.service", tu.ID)
				if killedUnits[uName] && (tu.IranServerID == srv.ID || tu.ForeignServerID == srv.ID) {
					_ = h.store.UpdateTunnelStatus(tu.ID, "stopped", "Stopped via Force Kill Ports")
					h.clearTunnelRuntimeState(tu.ID, false)
				}
			}
		}
	}

	time.Sleep(300 * time.Millisecond)
	stillBusyMap := h.probeBusyListeningPorts(srv, allowedPorts)
	var freed []int
	var stillBusy []string
	for _, p := range allowedPorts {
		if proc, busy := stillBusyMap[p]; busy {
			if proc != "" {
				stillBusy = append(stillBusy, fmt.Sprintf("%d (%s)", p, proc))
			} else {
				stillBusy = append(stillBusy, strconv.Itoa(p))
			}
		} else {
			freed = append(freed, p)
		}
	}

	h.logAudit(r.Header.Get("X-MC-User"), "POST", r.URL.Path, fmt.Sprintf("Force-killed ports %v on %s (freed=%d, still_busy=%d)", allowedPorts, srv.Name, len(freed), len(stillBusy)))
	msg := fmt.Sprintf("Freed %d/%d port(s) on %s", len(freed), len(allowedPorts), srv.Name)
	if len(stillBusy) > 0 {
		msg += " — still busy: " + strings.Join(stillBusy, ", ")
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                len(stillBusy) == 0,
		"freed":             freed,
		"killed":            killed,
		"still_busy":        stillBusy,
		"skipped_protected": skippedProtected,
		"message":           msg,
	})
}

// StartTunnelLiveChecker periodically probes all active tunnels in the background (every 15s)
// so live connection status & RTT stay fresh and accurate even before the user opens the Tunnels tab.
func (h *Handler) StartTunnelLiveChecker() {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[live-checker] panic recovered: %v", r)
			}
		}()
		runOnce := func() {
			tuns, err := h.store.ListTunnels()
			if err != nil || len(tuns) == 0 {
				return
			}
			iranIDs := map[int64]bool{}
			for _, t := range tuns {
				if t.IranServerID > 0 && t.Status != "deleted" && t.Status != "stopped" && !h.isTunnelDeleting(t.ID) && !h.isServerReplacing(t.IranServerID) {
					iranIDs[t.IranServerID] = true
				}
			}
			if len(iranIDs) == 0 {
				return
			}
			// Re-use handleTunnelLivePings per Iran server via lightweight recorder
			var wg sync.WaitGroup
			sem := make(chan struct{}, 4)
			for sid := range iranIDs {
				srvID := sid
				wg.Add(1)
				sem <- struct{}{}
				go func() {
					defer wg.Done()
					defer func() { <-sem }()
					defer func() {
						if r := recover(); r != nil {
							log.Printf("[live-checker] server %d panic recovered: %v", srvID, r)
						}
					}()
					req, err := http.NewRequest("GET", fmt.Sprintf("/api/tunnels/live-pings?server_id=%d", srvID), nil)
					if err != nil {
						return
					}
					h.handleTunnelLivePings(discardResponseWriter{h: make(http.Header)}, req)
				}()
			}
			wg.Wait()
		}

		select {
		case <-h.stopCh:
			return
		case <-time.After(4 * time.Second):
		}
		if h.isStopped() {
			return
		}
		runOnce()

		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-h.stopCh:
				return
			case <-ticker.C:
				runOnce()
			}
		}
	}()
}

type discardResponseWriter struct{ h http.Header }

func (d discardResponseWriter) Header() http.Header         { return d.h }
func (d discardResponseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (d discardResponseWriter) WriteHeader(int)             {}

// ── Smart Automatic Tunnel Healer (Real DISCONNECTED + Periodic Scheduler) ───

type TunnelHealerConfig struct {
	Enabled          bool    `json:"enabled"`
	FailThreshold    int     `json:"fail_threshold"`     // consecutive DISCONNECTED checks before alert (default 3)
	CooldownSec      int     `json:"cooldown_sec"`       // min seconds between alerts per tunnel (default 1800)
	PeriodicHours    int     `json:"periodic_hours"`     // 0 = off
	TelegramAlert    bool    `json:"telegram_alert"`
	MSmartAutoSwitch bool    `json:"msmart_auto_switch"` // disabled in Alert-Only mode
	DisabledIDs      []int64 `json:"disabled_ids"`
}

type TunnelHealEvent struct {
	Time       int64  `json:"time"`
	TunnelID   int64  `json:"tunnel_id"`
	TunnelName string `json:"tunnel_name"`
	Engine     string `json:"engine"`
	Reason     string `json:"reason"`
	OK         bool   `json:"ok"`
	Detail     string `json:"detail,omitempty"`
}

func (h *Handler) loadTunnelHealerConfig() TunnelHealerConfig {
	cfg := TunnelHealerConfig{
		Enabled:          false,
		FailThreshold:    3,
		CooldownSec:      1800,
		PeriodicHours:    0,
		TelegramAlert:    true,
		MSmartAutoSwitch: false,
		DisabledIDs:      []int64{},
	}
	raw := strings.TrimSpace(h.store.GetSetting("tunnel_healer_cfg"))
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	// Alert-Only Stability Guarantee: never auto-restart or auto-switch tunnels in background
	cfg.Enabled = false
	cfg.MSmartAutoSwitch = false
	cfg.PeriodicHours = 0
	if cfg.FailThreshold < 2 {
		cfg.FailThreshold = 2
	} else if cfg.FailThreshold > 10 {
		cfg.FailThreshold = 10
	}
	if cfg.CooldownSec < 300 {
		cfg.CooldownSec = 300
	} else if cfg.CooldownSec > 7200 {
		cfg.CooldownSec = 7200
	}
	if cfg.PeriodicHours < 0 {
		cfg.PeriodicHours = 0
	} else if cfg.PeriodicHours > 168 {
		cfg.PeriodicHours = 168
	}
	if cfg.DisabledIDs == nil {
		cfg.DisabledIDs = []int64{}
	}
	return cfg
}

func (h *Handler) saveTunnelHealerConfig(cfg TunnelHealerConfig) {
	if b, err := json.Marshal(cfg); err == nil {
		_ = h.store.SetSetting("tunnel_healer_cfg", string(b))
	}
}

func (h *Handler) loadTunnelHealerEventsLocked() []TunnelHealEvent {
	if len(h.tunHealerLog) > 0 {
		return h.tunHealerLog
	}
	raw := strings.TrimSpace(h.store.GetSetting("tunnel_healer_log"))
	if raw != "" {
		var evs []TunnelHealEvent
		if json.Unmarshal([]byte(raw), &evs) == nil {
			h.tunHealerLog = evs
		}
	}
	if h.tunHealerLog == nil {
		h.tunHealerLog = []TunnelHealEvent{}
	}
	return h.tunHealerLog
}

func (h *Handler) recordTunnelHealEvent(ev TunnelHealEvent) {
	h.tunHealerMu.Lock()
	cur := h.loadTunnelHealerEventsLocked()
	cur = append([]TunnelHealEvent{ev}, cur...)
	if len(cur) > 40 {
		cur = cur[:40]
	}
	h.tunHealerLog = cur
	b, err := json.Marshal(cur)
	h.tunHealerMu.Unlock()
	if err == nil {
		_ = h.store.SetSetting("tunnel_healer_log", string(b))
	}
}

func (h *Handler) isTunnelHealerDisabled(cfg TunnelHealerConfig, tid int64) bool {
	for _, id := range cfg.DisabledIDs {
		if id == tid {
			return true
		}
	}
	return false
}

func (h *Handler) notifyTunnelDownAlert(tunnelID int64, reason string) {
	if h.isStopped() || h.isLicenseTunnelsCut() || h.isTunnelDeleting(tunnelID) {
		return
	}
	cfg := h.loadTunnelHealerConfig()
	if h.isTunnelHealerDisabled(cfg, tunnelID) {
		return
	}
	tun, err := h.store.GetTunnel(tunnelID)
	if err != nil || tun == nil || tun.Status != "active" || h.isServerReplacing(tun.IranServerID) || h.isServerReplacing(tun.ForeignServerID) {
		return
	}
	now := time.Now()
	h.tunHealerMu.Lock()
	if h.tunAlertDown == nil {
		h.tunAlertDown = map[int64]bool{}
	}
	if h.tunAlertLast == nil {
		h.tunAlertLast = map[int64]time.Time{}
	}
	cooldown := time.Duration(cfg.CooldownSec) * time.Second
	if h.tunAlertDown[tunnelID] && cooldown < 30*time.Minute {
		cooldown = 30 * time.Minute
	}
	if last, ok := h.tunAlertLast[tunnelID]; ok && now.Sub(last) < cooldown {
		h.tunHealerMu.Unlock()
		return
	}
	h.tunAlertDown[tunnelID] = true
	h.tunAlertLast[tunnelID] = now
	h.tunHealerMu.Unlock()

	detail := "Alert only — automatic restart disabled (manual check/restart in panel)"
	h.recordTunnelHealEvent(TunnelHealEvent{
		Time:       now.Unix(),
		TunnelID:   tun.ID,
		TunnelName: tun.Name,
		Engine:     tun.Engine,
		Reason:     reason,
		OK:         false,
		Detail:     detail,
	})
	_ = h.store.AddIncident(0, tun.Name, "down", fmt.Sprintf("Tunnel alert (%s): %s", tun.Name, reason), 0)
	tgCfg := h.loadTelegramCfg()
	if cfg.TelegramAlert && tgCfg.Enabled && tgCfg.AlertTunnels {
		h.sendOpsAlert(fmt.Sprintf("<b>Tunnel Disconnected Alert</b>\n• Tunnel: <b>%s</b> (<code>%s</code>)\n• Detail: <code>%s</code>\n• Mode: <i>Alert-Only (no auto-restart)</i>",
			tun.Name, strings.ToUpper(tun.Engine), reason))
	}
}

func (h *Handler) notifyTunnelRecoveredAlert(tunnelID int64, pingMs string) {
	if h.isStopped() || h.isTunnelDeleting(tunnelID) {
		return
	}
	h.tunHealerMu.Lock()
	wasDown := h.tunAlertDown != nil && h.tunAlertDown[tunnelID]
	if wasDown {
		delete(h.tunAlertDown, tunnelID)
	}
	h.tunHealerMu.Unlock()
	if !wasDown {
		return
	}
	tun, err := h.store.GetTunnel(tunnelID)
	if err != nil || tun == nil || tun.Status != "active" {
		return
	}
	cfg := h.loadTunnelHealerConfig()
	now := time.Now()
	pingInfo := ""
	if pingMs != "" && pingMs != "N/A" {
		pingInfo = " (" + pingMs + ")"
	}
	h.recordTunnelHealEvent(TunnelHealEvent{
		Time:       now.Unix(),
		TunnelID:   tun.ID,
		TunnelName: tun.Name,
		Engine:     tun.Engine,
		Reason:     "recovered",
		OK:         true,
		Detail:     "Tunnel back online" + pingInfo,
	})
	_ = h.store.AddIncident(0, tun.Name, "up", fmt.Sprintf("Tunnel recovered (%s)%s", tun.Name, pingInfo), 0)
	tgCfg := h.loadTelegramCfg()
	if cfg.TelegramAlert && tgCfg.Enabled && tgCfg.AlertTunnels {
		h.sendOpsAlert(fmt.Sprintf("<b>Tunnel Recovered</b>\n• Tunnel: <b>%s</b> (<code>%s</code>)%s",
			tun.Name, strings.ToUpper(tun.Engine), pingInfo))
	}
}

func (h *Handler) checkPeriodicTunnelHeal(t db.Tunnel) {
	// Disabled in v1.0.8.4: alert-only monitoring, zero periodic restarts.
}

func (h *Handler) tryAutoHealTunnel(tunnelID int64, reason string, bypassCooldown bool) bool {
	if h.isStopped() || h.isLicenseTunnelsCut() || h.isTunnelDeleting(tunnelID) {
		return false
	}
	// Alert-Only Stability Mode (v1.0.8.4): automatic triggers NEVER restart tunnels; only explicit manual requests do.
	if !bypassCooldown {
		h.notifyTunnelDownAlert(tunnelID, reason)
		return false
	}
	cfg := h.loadTunnelHealerConfig()

	now := time.Now()
	h.tunHealerMu.Lock()
	if h.tunHealerInFlight[tunnelID] {
		h.tunHealerMu.Unlock()
		return false
	}
	if !bypassCooldown {
		if last, ok := h.tunHealerLast[tunnelID]; ok && now.Sub(last) < time.Duration(cfg.CooldownSec)*time.Second {
			h.tunHealerMu.Unlock()
			return false
		}
	}
	h.tunHealerInFlight[tunnelID] = true
	h.tunHealerLast[tunnelID] = now
	h.tunHealerMu.Unlock()

	defer func() {
		h.tunHealerMu.Lock()
		delete(h.tunHealerInFlight, tunnelID)
		h.tunHealerMu.Unlock()
	}()

	tun, err := h.store.GetTunnel(tunnelID)
	if err != nil || tun == nil || tun.Status != "active" || h.isTunnelDeleting(tunnelID) || h.isServerReplacing(tun.IranServerID) || h.isServerReplacing(tun.ForeignServerID) {
		return false
	}
	iranSrv, errIr := h.store.GetServerWithSecret(tun.IranServerID)
	forSrv, errFr := h.store.GetServerWithSecret(tun.ForeignServerID)
	if errIr != nil || errFr != nil || iranSrv == nil || forSrv == nil {
		return false
	}

	unit := fmt.Sprintf("mcontrol-tun-%d.service", tun.ID)
	restartCmd := fmt.Sprintf(`if [ -f /etc/systemd/system/%[1]s ]; then
  systemctl restart %[1]s 2>&1
  sleep 1
  systemctl is-active --quiet %[1]s && echo HEAL_OK || { journalctl -u %[1]s -n 4 --no-pager -o cat 2>/dev/null; echo HEAL_FAIL; }
else
  echo HEAL_NO_UNIT
fi`, unit)

	var rIr, rFr sshclient.Result
	if tunnelNeedsForeignFirst(tun) {
		// Direct Iran -> Foreign tunnels: restart Foreign listener FIRST, then Iran entry
		rFr = h.runOnServer(forSrv, restartCmd, 25*time.Second)
		rIr = h.runOnServer(iranSrv, restartCmd, 25*time.Second)
	} else if tunnelNeedsIranFirst(tun) {
		// Reverse tunnels (Iran server -> Foreign client): restart Iran server FIRST, then Foreign client so control channels reconnect cleanly
		rIr = h.runOnServer(iranSrv, restartCmd, 25*time.Second)
		rFr = h.runOnServer(forSrv, restartCmd, 25*time.Second)
	} else {
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); rIr = h.runOnServer(iranSrv, restartCmd, 25*time.Second) }()
		go func() { defer wg.Done(); rFr = h.runOnServer(forSrv, restartCmd, 25*time.Second) }()
		wg.Wait()
	}

	okIr := rIr.Err == nil && strings.Contains(rIr.Output, "HEAL_OK")
	okFr := rFr.Err == nil && strings.Contains(rFr.Output, "HEAL_OK")
	okBoth := okIr && okFr
	isScheduled := strings.HasPrefix(strings.ToLower(strings.TrimSpace(reason)), "scheduled")

	// After restarting a genuinely failing tunnel, wait briefly & verify real end-to-end connectivity!
	if okBoth && !isScheduled && cfg.MSmartAutoSwitch {
		time.Sleep(4500 * time.Millisecond)
		if !h.verifyTunnelConnectedNow(tun.ID) {
			okBoth = false
		}
	}

	// Advanced Auto-Healer: if restart did NOT restore connectivity, run fast MSmart alternative probe
	// and automatically replace the tunnel with a working protocol keeping the EXACT SAME ports!
	if !okBoth && !isScheduled && cfg.MSmartAutoSwitch {
		if swOK, newEng, newTr, swDetail := h.autoHealReplaceViaMSmart(tun, iranSrv, forSrv, reason); swOK {
			h.tunLiveCacheMu.Lock()
			h.tunFailStreak[tun.ID] = 0
			h.tunLiveCacheMu.Unlock()
			h.recordTunnelHealEvent(TunnelHealEvent{
				Time:       time.Now().Unix(),
				TunnelID:   tun.ID,
				TunnelName: tun.Name,
				Engine:     newEng,
				Reason:     reason + " -> MSmart Auto-Switch",
				OK:         true,
				Detail:     swDetail,
			})
			_ = h.store.AddIncident(0, tun.Name, "heal", fmt.Sprintf("Auto-Healer MSmart switched %s -> %s:%s (%s)", tun.Name, newEng, newTr, swDetail), 0)
			if cfg.TelegramAlert {
				h.sendOpsAlert(fmt.Sprintf("<b>Tunnel Auto-Healer (MSmart Switch)</b>\n• Tunnel: <b>%s</b> (Ports: <code>%s</code>)\n• Old: <code>%s:%s</code>\n• New: <b><code>%s:%s</code></b>\n• Result: %s",
					tun.Name, tun.Ports, strings.ToUpper(tun.Engine), tun.Transport, strings.ToUpper(newEng), newTr, swDetail))
			}
			return true
		}
	}

	detail := "Restarted Foreign + Iran cleanly"
	if !okBoth {
		var errs []string
		if !okFr {
			errs = append(errs, "Foreign: "+strings.TrimSpace(rFr.Output))
		}
		if !okIr {
			errs = append(errs, "Iran: "+strings.TrimSpace(rIr.Output))
		}
		if len(errs) == 0 {
			detail = "Restarted but still DISCONNECTED (MSmart auto-switch found no working alternative)"
		} else {
			detail = strings.Join(errs, " | ")
			if len(detail) > 220 {
				detail = detail[:220]
			}
		}
	}

	h.tunLiveCacheMu.Lock()
	h.tunFailStreak[tun.ID] = 0
	h.tunLiveCacheMu.Unlock()

	h.recordTunnelHealEvent(TunnelHealEvent{
		Time:       time.Now().Unix(),
		TunnelID:   tun.ID,
		TunnelName: tun.Name,
		Engine:     tun.Engine,
		Reason:     reason,
		OK:         okBoth,
		Detail:     detail,
	})
	_ = h.store.AddIncident(0, tun.Name, "heal", fmt.Sprintf("Auto-Healer restarted %s (%s): %s", tun.Name, reason, detail), 0)
	if cfg.TelegramAlert {
		icon := ""
		if !okBoth {
			icon = ""
		}
		h.sendOpsAlert(fmt.Sprintf("%s <b>Tunnel Auto-Healer</b>\n• Tunnel: <b>%s</b> (<code>%s</code>)\n• Reason: <code>%s</code>\n• Result: %s",
			icon, tun.Name, strings.ToUpper(tun.Engine), reason, detail))
	}
	return okBoth
}

type captureResponseWriter struct {
	h   http.Header
	buf strings.Builder
}

func (c *captureResponseWriter) Header() http.Header         { return c.h }
func (c *captureResponseWriter) Write(p []byte) (int, error) { return c.buf.Write(p) }
func (c *captureResponseWriter) WriteHeader(int)             {}

// probeTunnelLive probes a single tunnel directly via handleTunnelLivePings and returns its live status & metrics.
func (h *Handler) isTunnelInMaintenanceGrace(tunnelID int64) bool {
	h.tunHealerMu.Lock()
	defer h.tunHealerMu.Unlock()
	if h.tunHealerInFlight[tunnelID] {
		return true
	}
	if h.tunMaintGrace != nil {
		if until, ok := h.tunMaintGrace[tunnelID]; ok && time.Now().Before(until) {
			return true
		}
	}
	return false
}

func (h *Handler) setTunnelGraceWindow(tunnelID int64, dur time.Duration) {
	h.tunHealerMu.Lock()
	if h.tunMaintGrace == nil {
		h.tunMaintGrace = map[int64]time.Time{}
	}
	h.tunMaintGrace[tunnelID] = time.Now().Add(dur)
	h.tunHealerMu.Unlock()
}

// markServerTunnelsOffline immediately reflects a server going offline onto all tunnels using that server
// so neither the Web/Mini App nor Desktop UI keeps displaying stale green CONNECTED badges.
func (h *Handler) markServerTunnelsOffline(serverID int64, srvName string) {
	if h == nil || serverID <= 0 {
		return
	}
	tuns, err := h.store.ListTunnels()
	if err != nil || len(tuns) == 0 {
		return
	}
	now := time.Now()
	updated := false
	h.tunLiveCacheMu.Lock()
	for _, t := range tuns {
		if t.Status == "deleted" || t.Status == "stopped" {
			continue
		}
		if t.IranServerID != serverID && t.ForeignServerID != serverID {
			continue
		}
		pv := h.tunLiveCache[t.ID]
		detail := "server offline"
		if srvName != "" {
			if t.IranServerID == serverID {
				detail = "Iran server offline (" + srvName + ")"
			} else {
				detail = "Foreign server offline (" + srvName + ")"
			}
		}
		h.tunLiveCache[t.ID] = tunnelLivePing{
			PingMs:        "N/A",
			ServiceActive: t.IranServerID != serverID && pv.ServiceActive,
			Connected:     false,
			ConnState:     "disconnected",
			ConnCount:     0,
			ConnDetail:    detail,
			RxRate:        "0 B/s",
			TxRate:        "0 B/s",
			RxTotal:       pv.RxTotal,
			TxTotal:       pv.TxTotal,
			TotalTraffic:  pv.TotalTraffic,
			TrafficSource: pv.TrafficSource,
			Uptime:        "DOWN",
			UptimeSec:     -1,
		}
		h.tunLiveCacheAt[t.ID] = now
		if h.tunOKStreak != nil {
			h.tunOKStreak[t.ID] = 0
		}
		updated = true
	}
	h.tunLiveCacheMu.Unlock()
	if updated {
		h.broadcastLive("tunnels")
	}
}

func (h *Handler) probeTunnelLive(tunnelID int64) (tunnelLivePing, bool) {
	// Reuse recent (< 8s) confirmed-connected live cache populated by StartTunnelLiveChecker (every 10s)
	// so monitor ticks do not hammer the Iran server with redundant concurrent SSH/Agent probes.
	// Never short-circuit a pending "(verifying)" confirmation probe or a disconnected state.
	h.tunLiveCacheMu.RLock()
	if cached, ok := h.tunLiveCache[tunnelID]; ok {
		if at, okAt := h.tunLiveCacheAt[tunnelID]; okAt && time.Since(at) < 8*time.Second && cached.Connected && !strings.HasSuffix(cached.ConnDetail, "(verifying)") {
			h.tunLiveCacheMu.RUnlock()
			return cached, true
		}
	}
	h.tunLiveCacheMu.RUnlock()

	// Omit &force=1 so single-tunnel monitor/confirmation probes still honor Iran unreachable
	// 2-strike tolerance and 2-strike verifying guard against transient 1-2s micro-blips.
	req, err := http.NewRequest("GET", fmt.Sprintf("/api/tunnels/live-pings?id=%d", tunnelID), nil)
	if err != nil {
		return tunnelLivePing{}, false
	}
	rec := &captureResponseWriter{h: make(http.Header)}
	h.handleTunnelLivePings(rec, req)
	var resp struct {
		OK    bool                      `json:"ok"`
		Pings map[string]tunnelLivePing `json:"pings"`
	}
	if err := json.Unmarshal([]byte(rec.buf.String()), &resp); err == nil {
		if p, ok := resp.Pings[strconv.FormatInt(tunnelID, 10)]; ok {
			return p, true
		}
	}
	return tunnelLivePing{}, false
}

// verifyTunnelConnectedNow probes a single tunnel directly via handleTunnelLivePings and returns true if genuinely CONNECTED.
func (h *Handler) verifyTunnelConnectedNow(tunnelID int64) bool {
	p, ok := h.probeTunnelLive(tunnelID)
	return ok && p.Connected
}

// autoHealReplaceViaMSmart benchmarks top Iran-optimized alternative protocols via MSmart
// and seamlessly replaces the failing tunnel in-place while keeping the EXACT same forwarded ports & ID.
func (h *Handler) autoHealReplaceViaMSmart(tun *db.Tunnel, iranSrv, forSrv *db.Server, reason string) (bool, string, string, string) {
	if tun == nil || iranSrv == nil || forSrv == nil || h.isStopped() || h.isTunnelDeleting(tun.ID) || h.isServerReplacing(tun.IranServerID) || h.isServerReplacing(tun.ForeignServerID) {
		return false, "", "", ""
	}
	_, portList, perr := normalizePorts(tun.Ports)
	if perr != nil || len(portList) == 0 {
		return false, "", "", ""
	}

	curEng := strings.ToLower(strings.TrimSpace(tun.Engine))
	curBaseTr, curIPMode := splitTransportIPMode(tun.Transport)
	if curIPMode == "" || curIPMode == "dual" {
		curIPMode = "v4"
	}
	bothHaveV6 := strings.Contains(iranSrv.IPv6, ":") && iranSrv.IPv6 != "N/A" &&
		strings.Contains(forSrv.IPv6, ":") && forSrv.IPv6 != "N/A"
	stack := "v4"
	if curIPMode == "v6" || curIPMode == "6to6" {
		if bothHaveV6 {
			stack = "v6"
		}
	}

	irTools := strings.ToLower(iranSrv.InstalledTools)
	frTools := strings.ToLower(forSrv.InstalledTools)
	hasBH := (strings.Contains(irTools, "bh") || strings.Contains(irTools, "backhaul")) && (strings.Contains(frTools, "bh") || strings.Contains(frTools, "backhaul"))
	hasRH := strings.Contains(irTools, "rathole") && strings.Contains(frTools, "rathole")
	hasGost := strings.Contains(irTools, "gost") && strings.Contains(frTools, "gost")
	hasMP := strings.Contains(irTools, "mpulse") && strings.Contains(frTools, "mpulse")
	hasBP := strings.Contains(irTools, "backpack") && strings.Contains(frTools, "backpack")
	hasEZ := strings.Contains(irTools, "eztunnel") && strings.Contains(frTools, "eztunnel")

	var cands []BenchCandidate
	addCand := func(eng, tr, ipm, lbl string) {
		if strings.EqualFold(eng, curEng) && strings.EqualFold(tr, curBaseTr) && strings.EqualFold(ipm, curIPMode) {
			return // skip the exact broken combination!
		}
		cands = append(cands, BenchCandidate{Engine: eng, Transport: tr, IPMode: ipm, Underlay: "ip", Label: lbl})
	}

	// Prioritized Iran-optimized alternative protocols
	if hasMP {
		addCand("mpulse", "pulse-reality", stack, "MReality (Reverse BBR)")
		addCand("mpulse", "pulse-realitymux", stack, "MPulse REALITYMUX (BBR)")
		addCand("mpulse", "pulse-xhttps", stack, "MPulse XHTTPS (Zero-Copy BBR)")
		addCand("mpulse", "pulse-xhttpsmux", stack, "MPulse XHTTPSMUX (BBR)")
		addCand("mpulse", "pulse-xhttp", stack, "MPulse XHTTP (Zero-Copy BBR)")
		addCand("mpulse", "pulse-tls", stack, "MPulse TLS (Zero-Copy BBR)")
		addCand("mpulse", "pulse-tlsmux", stack, "MPulse TLSMUX (BBR)")
		addCand("mpulse", "pulse-kcp", stack, "MPulse KCP (FEC BBR)")
		addCand("mpulse", "pulse-kcpmux", stack, "MPulse KCPMUX (FEC BBR)")
		addCand("mpulse", "udpmux", stack, "MPulse UDPMux (KCP + smux)")
		addCand("mpulse", "udpsmux", stack, "MPulse UDPSMux (KCP + FEC)")
		addCand("mpulse", "hybrid", stack, "MPulse Hybrid (Gaming)")
		addCand("mpulse", "tcp-mux", stack, "MPulse TCP-MUX (Reverse)")
		addCand("mpulse", "udp-game", stack, "MPulse UDP-Game (Reverse)")
		addCand("mpulse", "pulse-mesh", stack, "MPulse Mesh (8-vIP VXLAN)")
		addCand("mpulse", "pulse-l3", stack, "MPulse L3 (8-vIP GRE)")
	}
	if hasBH {
		addCand("backhaul", "tcpmux", stack, "Backhaul TCPMUX")
		addCand("backhaul", "tcp", stack, "Backhaul TCP")
		addCand("backhaul", "wssmux", stack, "Backhaul WSSMUX")
		addCand("backhaul", "wsmux", stack, "Backhaul WSMUX")
	}
	if hasBP {
		addCand("backpack", "stealth", stack, "BackPack Stealth (Reverse)")
		addCand("backpack", "tcpmux-stealth+", stack, "BackPack TCPMUX Stealth+ (Reverse)")
		addCand("backpack", "l3-pck", stack, "BackPack L3-PCK (Direct)")
	}
	if hasEZ {
		addCand("eztunnel", "reality", stack, "EZTunnel REALITY (Reverse)")
		addCand("eztunnel", "reality-dir", stack, "EZTunnel REALITY (Direct)")
		addCand("eztunnel", "xhttps", stack, "EZTunnel XHTTPS (Reverse)")
	}
	if hasRH {
		addCand("rathole", "tcp", stack, "Rathole TCP")
	}
	if hasGost {
		addCand("gost", "tls", stack, "GOST TLS")
		addCand("gost", "wss", stack, "GOST WSS")
	}
	if hasMP {
		if bothHaveV6 {
			addCand("mpulse", "pulse-l3", "v6", "MPulse L3 (IPv6)")
		}
		addCand("mpulse", "pulse-l3", "v4", "MPulse L3 (IPv4)")
	} else {
		if bothHaveV6 {
			addCand("ip6gre", "raw", "v6", "IP6GRE (IPv6)")
		}
		addCand("gre", "raw", "v4", "GRE (IPv4)")
	}

	// Fallback if InstalledTools string was empty on older servers: try Backhaul TCPMUX, Rathole, GRE
	if len(cands) == 0 {
		addCand("backhaul", "tcpmux", "v4", "Backhaul TCPMUX")
		addCand("rathole", "tcp", "v4", "Rathole TCP")
		addCand("gre", "raw", "v4", "GRE IPv4")
	}
	if len(cands) > 7 {
		cands = cands[:7]
	}

	var bestCand *BenchCandidate
	var bestMbps, bestPing float64
	passCount := 0
	for i := range cands {
		if h.isStopped() {
			return false, "", "", ""
		}
		c := cands[i]
		ok, mbps, pingMs := h.quickProbeMSmartCandidate(iranSrv, forSrv, c)
		if !ok {
			continue
		}
		passCount++
		if bestCand == nil || mbps > bestMbps || (mbps == bestMbps && pingMs > 0 && (bestPing == 0 || pingMs < bestPing)) {
			cp := c
			bestCand = &cp
			bestMbps = mbps
			bestPing = pingMs
		}
		// Fast-win exit: if we found a strong candidate (>= 25 Mbps) or tested 2 working alternatives, switch immediately!
		if bestMbps >= 25.0 || passCount >= 2 {
			break
		}
	}
	if bestCand == nil {
		return false, "", "", ""
	}

	newTransport := bestCand.Transport
	if bestCand.IPMode != "" && bestCand.IPMode != "v4" && !strings.Contains(newTransport, "@") {
		newTransport += "@" + bestCand.IPMode
	}

	// Re-verify tunnel wasn't deleted and server IPs weren't replaced during benchmark
	curTun, curErr := h.store.GetTunnel(tun.ID)
	if curErr != nil || curTun == nil || curTun.Status != "active" || h.isTunnelDeleting(tun.ID) || h.isServerReplacing(tun.IranServerID) || h.isServerReplacing(tun.ForeignServerID) {
		return false, "", "", ""
	}
	curIr, _ := h.store.GetServerWithSecret(curTun.IranServerID)
	curFr, _ := h.store.GetServerWithSecret(curTun.ForeignServerID)
	if curIr == nil || curFr == nil || curIr.Host != iranSrv.Host || curFr.Host != forSrv.Host {
		return false, "", "", ""
	}

	// Clean old engine unit, interfaces & iptables cleanly before deploying replacement on same ID & ports
	h.cleanupTunnelOnServers(tun.ID, 15*time.Second, iranSrv, forSrv)

	updated := *curTun
	updated.Engine = bestCand.Engine
	updated.Transport = newTransport
	if updated.Engine == "gre" || updated.Engine == "ip6gre" || updated.Engine == "ipip" || updated.Engine == "vxlan" {
		updated.Forwarder = "iptables"
	} else {
		updated.Forwarder = "internal"
	}

	iranCmd, forCmd := buildTunnelDeployScripts(&updated, iranSrv, forSrv, portList, h.panelInstanceID())
	var rIr, rFr sshclient.Result
	if tunnelNeedsForeignFirst(&updated) {
		rFr = h.runOnServer(forSrv, forCmd, 45*time.Second)
		if rFr.Err == nil {
			rIr = h.runOnServer(iranSrv, iranCmd, 45*time.Second)
		}
	} else if tunnelNeedsIranFirst(&updated) {
		rIr = h.runOnServer(iranSrv, iranCmd, 45*time.Second)
		if rIr.Err == nil {
			rFr = h.runOnServer(forSrv, forCmd, 45*time.Second)
		}
	} else {
		var dwg sync.WaitGroup
		dwg.Add(2)
		go func() { defer dwg.Done(); rIr = h.runOnServer(iranSrv, iranCmd, 45*time.Second) }()
		go func() { defer dwg.Done(); rFr = h.runOnServer(forSrv, forCmd, 45*time.Second) }()
		dwg.Wait()
	}
	if rIr.Err != nil || rFr.Err != nil {
		return false, "", "", ""
	}
	_ = h.store.UpdateTunnelEngineTransport(updated.ID, updated.Engine, updated.Transport)
	_ = h.store.UpdateTunnelStatus(updated.ID, "active", "")
	detail := fmt.Sprintf("Switched %s:%s -> %s (%.1f Mbps, %.0fms) · same ports preserved",
		strings.ToUpper(tun.Engine), tun.Transport, bestCand.Label, bestMbps, bestPing)
	log.Printf("[auto-healer-msmart] tunnel #%d (%s) auto-replaced: %s", tun.ID, tun.Name, detail)
	return true, updated.Engine, updated.Transport, detail
}

func (h *Handler) handleGetTunnelHealer(w http.ResponseWriter, r *http.Request) {
	cfg := h.loadTunnelHealerConfig()
	h.tunHealerMu.Lock()
	evs := append([]TunnelHealEvent(nil), h.loadTunnelHealerEventsLocked()...)
	h.tunHealerMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"config": cfg,
		"events": evs,
	})
}

func (h *Handler) handleSaveTunnelHealer(w http.ResponseWriter, r *http.Request) {
	var req TunnelHealerConfig
	if !readJSON(w, r, &req) {
		return
	}
	if req.FailThreshold < 1 {
		req.FailThreshold = 1
	} else if req.FailThreshold > 10 {
		req.FailThreshold = 10
	}
	if req.CooldownSec < 30 {
		req.CooldownSec = 30
	} else if req.CooldownSec > 3600 {
		req.CooldownSec = 3600
	}
	if req.PeriodicHours < 0 {
		req.PeriodicHours = 0
	} else if req.PeriodicHours > 168 {
		req.PeriodicHours = 168
	}
	if req.DisabledIDs == nil {
		req.DisabledIDs = []int64{}
	}
	// Alert-Only Mode: persist alert threshold, cooldown, Telegram toggle & excluded tunnels; keep auto-restarts disabled
	req.Enabled = false
	req.MSmartAutoSwitch = false
	req.PeriodicHours = 0
	h.saveTunnelHealerConfig(req)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"config":  req,
		"message": "Tunnel Alert Monitor settings saved (Alert-Only mode)",
	})
}

func (h *Handler) handleRunTunnelHealerNow(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TunnelID int64 `json:"tunnel_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.TunnelID > 0 {
		ok := h.tryAutoHealTunnel(req.TunnelID, "manual heal", true)
		healedCnt := 0
		if ok {
			healedCnt = 1
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": ok, "healed": healedCnt, "message": "Heal completed"})
		return
	}
	tuns, _ := h.store.ListTunnels()
	var targets []int64
	h.tunLiveCacheMu.RLock()
	for _, t := range tuns {
		if t.Status != "active" {
			continue
		}
		if st, ok := h.tunLiveCache[t.ID]; ok && !st.Connected {
			targets = append(targets, t.ID)
		}
	}
	h.tunLiveCacheMu.RUnlock()
	if len(targets) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "healed": 0, "message": "All active tunnels are currently CONNECTED"})
		return
	}
	healed := 0
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, tid := range targets {
		id := tid
		wg.Add(1)
		go func() {
			defer wg.Done()
			if h.tryAutoHealTunnel(id, "manual heal (disconnected)", true) {
				mu.Lock()
				healed++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"healed":  healed,
		"total":   len(targets),
		"message": fmt.Sprintf("Healed %d/%d disconnected tunnel(s)", healed, len(targets)),
	})
}

// rebuildSingleTunnel rebuilds one tunnel cleanly with the latest stable architecture while preserving its control port.
func (h *Handler) rebuildSingleTunnel(tunnelID int64) error {
	if h.isStopped() || h.isLicenseTunnelsCut() || h.isTunnelDeleting(tunnelID) {
		return fmt.Errorf("panel stopping or tunnel deleting")
	}
	tun, err := h.store.GetTunnel(tunnelID)
	if err != nil || tun == nil {
		return fmt.Errorf("tunnel not found")
	}

	iranSrv, e1 := h.store.GetServerWithSecret(tun.IranServerID)
	forSrv, e2 := h.store.GetServerWithSecret(tun.ForeignServerID)
	if e1 != nil || e2 != nil || iranSrv == nil || forSrv == nil {
		return fmt.Errorf("tunnel server not found")
	}
	_, portList, perr := normalizePorts(tun.Ports)
	if perr != nil || len(portList) == 0 {
		return fmt.Errorf("invalid forwarded ports")
	}

	h.tunHealerMu.Lock()
	if h.tunHealerInFlight[tunnelID] {
		h.tunHealerMu.Unlock()
		return fmt.Errorf("tunnel operation already in progress")
	}
	h.tunHealerInFlight[tunnelID] = true
	h.tunHealerMu.Unlock()
	defer func() {
		h.tunHealerMu.Lock()
		delete(h.tunHealerInFlight, tunnelID)
		h.tunHealerMu.Unlock()
	}()

	h.setTunnelGraceWindow(tun.ID, 35*time.Second)
	iranCmd, forCmd := buildTunnelDeployScripts(tun, iranSrv, forSrv, portList, h.panelInstanceID())
	var rI, rF sshclient.Result
	if tunnelNeedsForeignFirst(tun) {
		rF = h.runOnServer(forSrv, forCmd, 55*time.Second)
		if rF.Err == nil {
			rI = h.runOnServer(iranSrv, iranCmd, 55*time.Second)
		}
	} else if tunnelNeedsIranFirst(tun) {
		rI = h.runOnServer(iranSrv, iranCmd, 55*time.Second)
		if rI.Err == nil {
			rF = h.runOnServer(forSrv, forCmd, 55*time.Second)
		}
	} else {
		var dwg sync.WaitGroup
		dwg.Add(2)
		go func() { defer dwg.Done(); rI = h.runOnServer(iranSrv, iranCmd, 55*time.Second) }()
		go func() { defer dwg.Done(); rF = h.runOnServer(forSrv, forCmd, 55*time.Second) }()
		dwg.Wait()
	}
	h.setTunnelGraceWindow(tun.ID, 15*time.Second)

	if rI.Err != nil || rF.Err != nil {
		var errs []string
		if rI.Err != nil {
			errs = append(errs, formatTunnelSideErr("Iran", rI))
		}
		if rF.Err != nil {
			errs = append(errs, formatTunnelSideErr("Foreign", rF))
		}
		return fmt.Errorf("%s", strings.Join(errs, " | "))
	}
	_ = h.store.UpdateTunnelStatus(tun.ID, "active", "")
	h.tunLiveCacheMu.Lock()
	h.tunFailStreak[tun.ID] = 0
	delete(h.tunFailLastAt, tun.ID)
	h.tunLiveCacheMu.Unlock()
	return nil
}

// handleRebuildTunnel rebuilds a single tunnel cleanly while keeping its existing control port.
func (h *Handler) handleRebuildTunnel(w http.ResponseWriter, r *http.Request) {
	if h.isLicenseTunnelsCut() {
		fail(w, http.StatusPaymentRequired, "tunnels are currently cut by license administrator")
		return
	}
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	tun, terr := h.store.GetTunnel(id)
	if terr != nil || tun == nil {
		fail(w, http.StatusNotFound, "tunnel not found")
		return
	}
	if err := h.rebuildSingleTunnel(id); err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	msg := fmt.Sprintf("Rebuilt %s cleanly", tun.Name)
	h.logAudit(r.Header.Get("X-MC-User"), "POST", r.URL.Path, msg)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"id":      id,
		"name":    tun.Name,
		"message": msg,
	})
}

// handleRebuildAllTunnels rebuilds every active tunnel STRICTLY SEQUENTIALLY (one by one, ordered by ID)
// while preserving each tunnel's control port so zero collisions or CPU spikes occur.
func (h *Handler) handleRebuildAllTunnels(w http.ResponseWriter, r *http.Request) {
	if h.isLicenseTunnelsCut() {
		fail(w, http.StatusPaymentRequired, "tunnels are currently cut by license administrator")
		return
	}

	list, err := h.store.ListTunnels()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	var active []db.Tunnel
	for _, t := range list {
		if t.Status == "active" && !h.isTunnelDeleting(t.ID) {
			active = append(active, t)
		}
	}
	if len(active) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"rebuilt": 0,
			"total":   0,
			"items":   []any{},
			"message": "No active tunnels to rebuild",
		})
		return
	}
	// Deterministic sequential order (oldest ID first)
	sort.Slice(active, func(i, j int) bool { return active[i].ID < active[j].ID })

	type rebuildItem struct {
		ID    int64  `json:"id"`
		Name  string `json:"name"`
		OK    bool   `json:"ok"`
		Error string `json:"error,omitempty"`
	}
	rebuilt := 0
	var failed []string
	items := make([]rebuildItem, 0, len(active))

	for _, t := range active {
		if rerr := h.rebuildSingleTunnel(t.ID); rerr != nil {
			failed = append(failed, t.Name+": "+rerr.Error())
			items = append(items, rebuildItem{ID: t.ID, Name: t.Name, OK: false, Error: rerr.Error()})
			continue
		}
		rebuilt++
		items = append(items, rebuildItem{ID: t.ID, Name: t.Name, OK: true})
	}

	msg := fmt.Sprintf("Sequentially rebuilt %d/%d active tunnel(s)", rebuilt, len(active))
	if len(failed) > 0 {
		msg += " (failed: " + strings.Join(failed, "; ") + ")"
	}
	h.logAudit(r.Header.Get("X-MC-User"), "POST", r.URL.Path, msg)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      len(failed) == 0,
		"rebuilt": rebuilt,
		"total":   len(active),
		"failed":  failed,
		"items":   items,
		"message": msg,
	})
}
