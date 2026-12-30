package license

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"path/filepath"
	"time"

	"github.com/htzserv/MControl/internal/db"
	"github.com/htzserv/MControl/internal/sshclient"
	"github.com/htzserv/MControl/internal/updater"
)

// Compile-time sealed endpoint bundle ("MCB1:..."), injected via GitHub Actions secret
// MLICENSE_SEALED_BUNDLE so no URL or key ever appears in plaintext inside the binary.
var DefaultSealedEndpoint = ""

const (
	mlv2SaltSize      = 16
	mlv2MaxFrame      = 64 * 1024
	defaultTrialHours = 12
)

type FeatureFlags struct {
	MSmart      bool `json:"msmart"`
	BackhaulPro bool `json:"backhaul_pro"`
	MultiHop    bool `json:"multihop"`
	Domains     bool `json:"domains"`
	Monitor     bool `json:"monitor"`
	PeerAgent   bool `json:"peer_agent"`
	FleetOps    bool `json:"fleet_ops"`
}

func allFeatures() FeatureFlags {
	return FeatureFlags{
		MSmart: true, BackhaulPro: true, MultiHop: true,
		Domains: true, Monitor: true, PeerAgent: true, FleetOps: true,
	}
}

type FreePolicy struct {
	Enforced     bool         `json:"enforced"`
	TrialHours   int          `json:"trial_hours"`
	MaxServers   int          `json:"max_servers"`
	MaxTunnels   int          `json:"max_tunnels"`
	MaxMonitors  int          `json:"max_monitors"`
	Features     FeatureFlags `json:"features"`
	NoticeBanner string       `json:"notice_banner"`
	GraceHours   int          `json:"grace_hours"`
	UpdatedAt    int64        `json:"updated_at"`
}

type Broadcast struct {
	ID        int64  `json:"id"`
	Message   string `json:"message"`
	Level     string `json:"level"`    // "info" | "warn" | "danger"
	Audience  string `json:"audience"` // "all" | "free" | "pro"
	LinkText  string `json:"link_text"`
	LinkURL   string `json:"link_url"`
	UpdatedAt int64  `json:"updated_at"`
}

type UpdateCommand struct {
	Channel     string `json:"channel"`      // "stable" or "beta"
	DownloadURL string `json:"download_url"` // optional (if empty, uses MControl default channel)
	Force       bool   `json:"force"`
	IssuedAt    int64  `json:"issued_at"`
}

type LeasePayload struct {
	Valid        bool         `json:"valid"`
	HWID         string       `json:"hwid"` // Bound hardware ID verified inside Ed25519 signature
	Tier         string       `json:"tier"` // "free" | "trial" | "pro" | "admin" | "owner"
	PlanName     string       `json:"plan_name"`
	CustomerName string       `json:"customer_name"`
	Enforced     bool         `json:"enforced"`
	StrictLease  bool         `json:"strict_lease"`
	Locked       bool         `json:"locked"`
	LockMessage  string       `json:"lock_message"`
	TunnelsCut   bool         `json:"tunnels_cut"`
	MaxServers   int          `json:"max_servers"`
	MaxTunnels   int          `json:"max_tunnels"`
	MaxMonitors  int          `json:"max_monitors"`
	Features     FeatureFlags `json:"features"`
	ExpiresAt    int64        `json:"expires_at"`
	GraceUntil   int64        `json:"grace_until"`
	ExpiredFrom  string       `json:"expired_from,omitempty"`
	TrialUntil   int64        `json:"trial_until"`
	FirstSeenAt  int64        `json:"first_seen_at"`
	LeaseUntil   int64        `json:"lease_until"`
	OwnerPanel   bool         `json:"owner_panel"`
	Broadcast    *Broadcast   `json:"broadcast,omitempty"`
	NoticeBanner string       `json:"notice_banner"`
	FreePolicy   FreePolicy   `json:"free_policy"`
	ServerTime   int64          `json:"server_time"`
	Reason       string         `json:"reason,omitempty"`
	UpdateCmd    *UpdateCommand `json:"update_cmd,omitempty"`
}

type SignedEnvelope struct {
	PayloadB64 string `json:"payload_b64"`
	Signature  string `json:"signature"`
	KeyID      string `json:"key_id"`
}

type SealedBundle struct {
	Endpoints []string `json:"e"`
	EdPub     string   `json:"k"`
	XPub      string   `json:"x"`
	Token     string   `json:"t,omitempty"`
}

type SavedConfig struct {
	Endpoints []string `json:"endpoints"`
	EdPub     string   `json:"ed_pub"`
	XPub      string   `json:"x_pub"`
	Token     string   `json:"token"`
	BoundHWID string   `json:"bound_hwid"` // Strictly bound to this device's hardware HWID
}

type Telemetry struct {
	Version       string
	Hostname      string
	PanelName     string
	ServersCount  int
	TunnelsCount  int
	MonitorsCount int
	SocksProxy    string
}

type StatusView struct {
	Configured    bool         `json:"configured"`
	HasToken      bool         `json:"has_token"`
	TokenMasked   string       `json:"token_masked"`
	HWID          string       `json:"hwid"`
	Tier          string       `json:"tier"` // "free" | "trial" | "pro" | "admin" | "owner"
	PlanName      string       `json:"plan_name"`
	CustomerName  string       `json:"customer_name"`
	Enforced      bool         `json:"enforced"`
	Locked        bool         `json:"locked"`
	LockMessage   string       `json:"lock_message"`
	TunnelsCut    bool         `json:"tunnels_cut"`
	MaxServers    int          `json:"max_servers"`
	MaxTunnels    int          `json:"max_tunnels"`
	MaxMonitors   int          `json:"max_monitors"`
	Features      FeatureFlags `json:"features"`
	ExpiresAt           int64        `json:"expires_at"`
	GraceUntil          int64        `json:"grace_until"`
	ExpiredFrom         string       `json:"expired_from,omitempty"`
	PausedExcessTunnels int          `json:"paused_excess_tunnels"`
	TrialUntil          int64        `json:"trial_until"`
	LeaseUntil    int64        `json:"lease_until"`
	ServerNow     int64        `json:"server_now"`
	OwnerPanel    bool         `json:"owner_panel"`
	Broadcast     *Broadcast   `json:"broadcast,omitempty"`
	NoticeBanner  string       `json:"notice_banner"`
	OfflineCached bool         `json:"offline_cached"`
	LastSyncAt    int64        `json:"last_sync_at"`
	LastError     string       `json:"last_error,omitempty"`
}

type Client struct {
	store         *db.Store
	hwid          string
	installedAt   int64
	mu            sync.RWMutex
	cfg           SavedConfig
	cfgGen        uint64
	lease         *LeasePayload
	lastSyncAt    int64
	clockOffset   int64
	offlineCached bool
	lastErr       string
	lastCutSent   *bool
}

func NewClient(st *db.Store) *Client {
	c := &Client{
		store:       st,
		hwid:        computeHardwareHWID(),
		installedAt: loadOrInitInstalledAt(st),
	}
	c.loadConfig()
	c.loadCachedLease()
	return c
}

// loadOrInitInstalledAt anchors the initial 12h trial timestamp to BOTH the panel DB
// and a host-level file outside /var/lib/mcontrol so backup/restore or DB wipe cannot spoof it.
func loadOrInitInstalledAt(st *db.Store) int64 {
	const hostTrialFile = "/etc/.mcontrol_trial_ts"
	var dbTS, hostTS int64
	if raw := strings.TrimSpace(st.GetSetting("license_installed_at")); raw != "" {
		_, _ = fmt.Sscanf(raw, "%d", &dbTS)
	}
	if b, err := os.ReadFile(hostTrialFile); err == nil {
		_, _ = fmt.Sscanf(strings.TrimSpace(string(b)), "%d", &hostTS)
	}
	now := time.Now().Unix()
	var chosen int64
	if hostTS > 1700000000 && hostTS <= now+300 {
		chosen = hostTS
	}
	if dbTS > 1700000000 && dbTS <= now+300 {
		if chosen == 0 || dbTS < chosen {
			chosen = dbTS
		}
	}
	if chosen == 0 {
		chosen = now
	}
	if dbTS != chosen {
		_ = st.SetSetting("license_installed_at", fmt.Sprintf("%d", chosen))
	}
	if hostTS == 0 {
		_ = os.WriteFile(hostTrialFile, []byte(fmt.Sprintf("%d\n", chosen)), 0o600)
	}
	return chosen
}

func isGenericDMI(v string) bool {
	l := strings.ToLower(strings.TrimSpace(v))
	if l == "" || l == "none" || l == "default string" || l == "not specified" || l == "not settable" || l == "to be filled by o.e.m." {
		return true
	}
	cleaned := strings.ReplaceAll(strings.ReplaceAll(l, "-", ""), "0", "")
	return cleaned == ""
}

func isVirtualNIC(name string) bool {
	l := strings.ToLower(name)
	for _, pfx := range []string{
		"lo", "docker", "br-", "veth", "virbr", "mctun", "mcvip",
		"sit", "ip6", "erspan", "xfrm", "dummy", "ifb", "teql", "geneve", "macvlan", "ipvlan",
		"wg", "tun", "tap", "tailscale", "cni", "flannel", "cali", "podman", "gre", "vxlan",
	} {
		if l == pfx || strings.HasPrefix(l, pfx) {
			return true
		}
	}
	return false
}

// computeHardwareHWID derives a deterministic hardware fingerprint STRICTLY from immutable
// host/kernel signals OUTSIDE /var/lib/mcontrol so copying or restoring a panel backup onto
// another VPS NEVER reproduces the original device's HWID.
func readRootDiskUUID() string {
	b, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return ""
	}
	rootDev := ""
	for _, ln := range strings.Split(string(b), "\n") {
		f := strings.Fields(ln)
		if len(f) >= 2 && f[1] == "/" && strings.HasPrefix(f[0], "/dev/") {
			rootDev = f[0]
			break
		}
	}
	if rootDev == "" {
		return ""
	}
	rootReal, err := filepath.EvalSymlinks(rootDev)
	if err != nil {
		rootReal = rootDev
	}
	entries, err := os.ReadDir("/dev/disk/by-uuid")
	if err != nil {
		return ""
	}
	for _, e := range entries {
		target, err := filepath.EvalSymlinks(filepath.Join("/dev/disk/by-uuid", e.Name()))
		if err == nil && target == rootReal {
			return strings.ToLower(strings.TrimSpace(e.Name()))
		}
	}
	return ""
}

func computeHardwareHWID() string {
	var parts []string

	// 1. SMBIOS / VM Product UUID (unique per bare-metal server or KVM/VMware/Cloud VPS)
	for _, p := range []string{"/sys/class/dmi/id/product_uuid", "/sys/devices/virtual/dmi/id/product_uuid"} {
		if b, err := os.ReadFile(p); err == nil {
			v := strings.TrimSpace(string(b))
			if !isGenericDMI(v) {
				parts = append(parts, "puuid:"+strings.ToLower(v))
				break
			}
		}
	}

	// 2. Motherboard / Chassis Serial (when exposed by host)
	for _, p := range []string{"/sys/class/dmi/id/board_serial", "/sys/class/dmi/id/product_serial"} {
		if b, err := os.ReadFile(p); err == nil {
			v := strings.TrimSpace(string(b))
			if !isGenericDMI(v) {
				parts = append(parts, "dmi:"+strings.ToLower(v))
				break
			}
		}
	}

	// 3. OS systemd/dbus machine-id
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := os.ReadFile(p); err == nil {
			if v := strings.TrimSpace(string(b)); v != "" {
				parts = append(parts, "mid:"+strings.ToLower(v))
				break
			}
		}
	}

	// 4. Root block device UUID (OS-agnostic file read of /proc/mounts + /dev/disk/by-uuid)
	if ru := readRootDiskUUID(); ru != "" {
		parts = append(parts, "rootuuid:"+ru)
	}

	// 5. Physical NIC permanent MAC addresses (sorted, ignoring virtual/tunnel interfaces)
	if ifaces, err := net.Interfaces(); err == nil {
		var macs []string
		for _, ifc := range ifaces {
			if ifc.Flags&net.FlagLoopback != 0 || len(ifc.HardwareAddr) == 0 || isVirtualNIC(ifc.Name) {
				continue
			}
			mac := strings.ToLower(ifc.HardwareAddr.String())
			if mac != "" && mac != "00:00:00:00:00:00" {
				macs = append(macs, mac)
			}
		}
		sort.Strings(macs)
		if len(macs) > 0 {
			parts = append(parts, "mac:"+strings.Join(macs, ","))
		}
	}

	// 6. Last-resort fallback only if ALL hardware signals were unavailable (stored outside dataDir)
	if len(parts) == 0 {
		const hostSeedPath = "/etc/.mcontrol_hw_seed"
		seed := ""
		if b, err := os.ReadFile(hostSeedPath); err == nil {
			seed = strings.TrimSpace(string(b))
		}
		if seed == "" {
			rb := make([]byte, 16)
			_, _ = rand.Read(rb)
			seed = hex.EncodeToString(rb)
			_ = os.WriteFile(hostSeedPath, []byte(seed+"\n"), 0o600)
		}
		parts = append(parts, "seed:"+seed)
	}

	sum := sha256.Sum256([]byte("mcontrol-hw-v2|" + strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:16])
}

// ── Sealed Opaque Decoder (MCB1 / MCL2) ──────────────────────────────────────

func UnsealOpaque(code string) (string, *SealedBundle, error) {
	code = strings.TrimSpace(code)
	idx := strings.IndexByte(code, ':')
	if idx <= 0 {
		return "", nil, errors.New("invalid sealed code format")
	}
	prefix := code[:idx]
	if prefix != "MCB1" && prefix != "MCL2" {
		return "", nil, errors.New("unsupported sealed code prefix")
	}
	raw, err := base64.RawURLEncoding.DecodeString(code[idx+1:])
	if err != nil || len(raw) < 16 {
		return "", nil, errors.New("corrupted sealed activation code")
	}
	nonce := raw[:8]
	ct := raw[8 : len(raw)-4]
	gotTag := raw[len(raw)-4:]

	tagH := sha256.New()
	tagH.Write([]byte("mcontrol-seal-tag:"))
	tagH.Write(nonce)
	tagH.Write(ct)
	expTag := tagH.Sum(nil)[:4]
	if !bytes.Equal(gotTag, expTag) {
		return "", nil, errors.New("sealed code integrity check failed")
	}

	kh := sha256.Sum256(append([]byte("mcontrol-seal-v2:"+prefix+":"), nonce...))
	blk, _ := aes.NewCipher(kh[:])
	stream := cipher.NewCTR(blk, kh[:aes.BlockSize])
	plain := make([]byte, len(ct))
	stream.XORKeyStream(plain, ct)

	var sb SealedBundle
	if err := json.Unmarshal(plain, &sb); err != nil {
		return "", nil, errors.New("invalid sealed payload")
	}
	return prefix, &sb, nil
}

func (c *Client) loadConfig() {
	var cfg SavedConfig

	// 1. Optional root-only sealed bootstrap file (/etc/mcontrol/license.seal)
	if raw, err := os.ReadFile("/etc/mcontrol/license.seal"); err == nil {
		if _, sb, err := UnsealOpaque(strings.TrimSpace(string(raw))); err == nil && sb != nil {
			cfg.Endpoints = sb.Endpoints
			cfg.EdPub = sb.EdPub
			cfg.XPub = sb.XPub
			if sb.Token != "" {
				cfg.Token = sb.Token
			}
		}
	}

	// 2. Encrypted DB config — STRICTLY reject cloned token if restored on a different hardware HWID!
	if enc := strings.TrimSpace(c.store.GetSetting("license_cfg_v2_enc")); enc != "" {
		if dec, err := c.store.Decrypt(enc); err == nil {
			var dbCfg SavedConfig
			if json.Unmarshal([]byte(dec), &dbCfg) == nil {
				if len(dbCfg.Endpoints) > 0 {
					cfg.Endpoints = dbCfg.Endpoints
				}
				if dbCfg.EdPub != "" {
					cfg.EdPub = dbCfg.EdPub
				}
				if dbCfg.XPub != "" {
					cfg.XPub = dbCfg.XPub
				}
				if dbCfg.Token != "" {
					if dbCfg.BoundHWID != "" && dbCfg.BoundHWID != c.hwid {
						// Backup was restored or DB was copied onto another machine — strip cloned token!
						c.lastErr = "Backup restored on a different device — license token cleared (HWID mismatch)"
						_ = c.store.SetSetting("license_lease_v2_env", "")
					} else {
						cfg.Token = dbCfg.Token
						cfg.BoundHWID = c.hwid
					}
				}
			}
		}
	}

	// 3. Optional env sealed bundle
	if envSeal := strings.TrimSpace(os.Getenv("MCONTROL_LICENSE_SEAL")); envSeal != "" {
		if _, sb, err := UnsealOpaque(envSeal); err == nil && sb != nil {
			if len(sb.Endpoints) > 0 {
				cfg.Endpoints = sb.Endpoints
			}
			if sb.EdPub != "" {
				cfg.EdPub = sb.EdPub
			}
			if sb.XPub != "" {
				cfg.XPub = sb.XPub
			}
			if sb.Token != "" {
				cfg.Token = sb.Token
				cfg.BoundHWID = c.hwid
			}
		}
	}

	// 4. Compile-time sealed endpoint bundle takes precedence for endpoints & keys
	if strings.TrimSpace(DefaultSealedEndpoint) != "" {
		if _, sb, err := UnsealOpaque(DefaultSealedEndpoint); err == nil && sb != nil {
			if len(sb.Endpoints) > 0 {
				cfg.Endpoints = sb.Endpoints
			}
			if sb.EdPub != "" {
				cfg.EdPub = sb.EdPub
			}
			if sb.XPub != "" {
				cfg.XPub = sb.XPub
			}
		}
	}

	c.cfg = cfg
}

func (c *Client) saveConfigLocked() error {
	if c.cfg.Token != "" {
		c.cfg.BoundHWID = c.hwid
	} else {
		c.cfg.BoundHWID = ""
	}
	raw, err := json.Marshal(c.cfg)
	if err != nil {
		return err
	}
	enc, err := c.store.Encrypt(string(raw))
	if err != nil {
		return err
	}
	return c.store.SetSetting("license_cfg_v2_enc", enc)
}

func (c *Client) loadCachedLease() {
	raw := strings.TrimSpace(c.store.GetSetting("license_lease_v2_env"))
	if raw == "" {
		return
	}
	var env SignedEnvelope
	if json.Unmarshal([]byte(raw), &env) != nil {
		return
	}
	lp, err := c.verifyEnvelopeLocked(&env)
	if err != nil {
		// Hardware mismatch or tampered lease -> wipe immediately so cloned backups stay Free!
		_ = c.store.SetSetting("license_lease_v2_env", "")
		return
	}
	c.lease = lp
	c.lastSyncAt = lp.ServerTime
}

func verifyEnvelopeWithKey(pubHex, expectedHWID string, env *SignedEnvelope) (*LeasePayload, error) {
	if env == nil || env.PayloadB64 == "" || env.Signature == "" {
		return nil, errors.New("missing signed lease envelope")
	}
	pubHex = strings.TrimSpace(pubHex)
	if pubHex == "" {
		return nil, errors.New("Ed25519 verification key missing")
	}
	pubBytes, err := hex.DecodeString(pubHex)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return nil, errors.New("invalid Ed25519 public key")
	}
	sigBytes, err := hex.DecodeString(strings.TrimSpace(env.Signature))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return nil, errors.New("invalid Ed25519 signature")
	}
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), []byte("mlic-v2:"+env.PayloadB64), sigBytes) {
		return nil, errors.New("Ed25519 signature verification failed")
	}
	raw, err := base64.RawURLEncoding.DecodeString(env.PayloadB64)
	if err != nil {
		return nil, err
	}
	var lp LeasePayload
	if err := json.Unmarshal(raw, &lp); err != nil {
		return nil, err
	}
	if strings.TrimSpace(lp.HWID) != "" && expectedHWID != "" && lp.HWID != expectedHWID {
		return nil, errors.New("hardware ID mismatch: this signed license belongs to another device")
	}
	return &lp, nil
}

func (c *Client) verifyEnvelopeLocked(env *SignedEnvelope) (*LeasePayload, error) {
	return verifyEnvelopeWithKey(c.cfg.EdPub, c.hwid, env)
}

// ── MLV2 Stealth Transport (X25519 + AES-256-GCM + Random Padding + Zero Magic) ─

func deriveMask(domain string, salt []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(salt)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func deriveSessionAEAD(shared, salt []byte) (reqAEAD, respAEAD cipher.AEAD, reqNonce, respNonce []byte, err error) {
	rk := sha256.New()
	rk.Write([]byte("mlv2-req-key:"))
	rk.Write(shared)
	rk.Write(salt)
	rBlk, err := aes.NewCipher(rk.Sum(nil))
	if err != nil {
		return nil, nil, nil, nil, err
	}
	reqAEAD, err = cipher.NewGCM(rBlk)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	sk := sha256.New()
	sk.Write([]byte("mlv2-resp-key:"))
	sk.Write(shared)
	sk.Write(salt)
	sBlk, err := aes.NewCipher(sk.Sum(nil))
	if err != nil {
		return nil, nil, nil, nil, err
	}
	respAEAD, err = cipher.NewGCM(sBlk)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	rn := sha256.New()
	rn.Write([]byte("mlv2-req-nonce:"))
	rn.Write(shared)
	rn.Write(salt)
	reqNonce = rn.Sum(nil)[:12]

	sn := sha256.New()
	sn.Write([]byte("mlv2-resp-nonce:"))
	sn.Write(shared)
	sn.Write(salt)
	respNonce = sn.Sum(nil)[:12]
	return reqAEAD, respAEAD, reqNonce, respNonce, nil
}

func padPayload(plain []byte) []byte {
	var rb [1]byte
	_, _ = rand.Read(rb[:])
	padLen := 16 + int(rb[0]%80)
	out := make([]byte, 1+padLen+len(plain))
	out[0] = byte(padLen)
	_, _ = rand.Read(out[1 : 1+padLen])
	copy(out[1+padLen:], plain)
	return out
}

func unpadPayload(padded []byte) ([]byte, error) {
	if len(padded) < 2 {
		return nil, errors.New("short padded frame")
	}
	padLen := int(padded[0])
	if 1+padLen >= len(padded) {
		return nil, errors.New("invalid pad length")
	}
	return padded[1+padLen:], nil
}

func sealClientRequest(xPubHex string, plain []byte) (salt, blob []byte, respAEAD cipher.AEAD, respNonce []byte, err error) {
	xBytes, err := hex.DecodeString(strings.TrimSpace(xPubHex))
	if err != nil || len(xBytes) != 32 {
		return nil, nil, nil, nil, errors.New("invalid X25519 transport key")
	}
	curve := ecdh.X25519()
	srvPub, err := curve.NewPublicKey(xBytes)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	ephPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	shared, err := ephPriv.ECDH(srvPub)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	salt = make([]byte, mlv2SaltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, nil, nil, nil, err
	}
	if salt[0] == 0x16 {
		salt[0] ^= 0x5A
	}

	reqAEAD, respAEAD, reqNonce, respNonce, err := deriveSessionAEAD(shared, salt)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	pubMask := deriveMask("mlv2-pub-mask:", salt)
	ephBytes := ephPriv.PublicKey().Bytes()
	maskedPub := make([]byte, 32)
	for i := 0; i < 32; i++ {
		maskedPub[i] = ephBytes[i] ^ pubMask[i]
	}

	ct := reqAEAD.Seal(nil, reqNonce, padPayload(plain), salt)
	blob = make([]byte, 0, mlv2SaltSize+32+len(ct))
	blob = append(blob, salt...)
	blob = append(blob, maskedPub...)
	blob = append(blob, ct...)
	return salt, blob, respAEAD, respNonce, nil
}

func exchangeViaEdge(urlStr, xPubHex string, plain []byte, socksProxy string) ([]byte, error) {
	salt, blob, respAEAD, respNonce, err := sealClientRequest(xPubHex, plain)
	if err != nil {
		return nil, err
	}
	hc := updater.MakeHTTPClient(12*time.Second, socksProxy)
	req, err := http.NewRequest(http.MethodPost, urlStr, bytes.NewReader(blob))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("edge sync HTTP %d", resp.StatusCode)
	}
	ct, err := io.ReadAll(io.LimitReader(resp.Body, mlv2MaxFrame))
	if err != nil {
		return nil, err
	}
	padded, err := respAEAD.Open(nil, respNonce, ct, salt)
	if err != nil {
		return nil, errors.New("edge response AEAD failed")
	}
	return unpadPayload(padded)
}

func exchangeViaVeilTCP(addr, xPubHex string, plain []byte, socksProxy string) ([]byte, error) {
	salt, blob, respAEAD, respNonce, err := sealClientRequest(xPubHex, plain)
	if err != nil {
		return nil, err
	}
	body := blob[mlv2SaltSize:]
	if len(body) > 65535 {
		return nil, fmt.Errorf("veil payload too large (%d bytes)", len(body))
	}
	lMask := deriveMask("mlv2-len:", salt)
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(body)))
	lb[0] ^= lMask[0]
	lb[1] ^= lMask[1]

	frame := make([]byte, 0, mlv2SaltSize+2+len(body))
	frame = append(frame, salt...)
	frame = append(frame, lb[:]...)
	frame = append(frame, body...)

	var conn net.Conn
	if strings.TrimSpace(socksProxy) != "" {
		conn, err = sshclient.DialViaSOCKS5(socksProxy, addr, 10*time.Second)
	} else {
		conn, err = net.DialTimeout("tcp", addr, 10*time.Second)
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(12 * time.Second))

	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var rlb [2]byte
	if _, err := io.ReadFull(conn, rlb[:]); err != nil {
		return nil, err
	}
	rMask := deriveMask("mlv2-rlen:", salt)
	rlb[0] ^= rMask[0]
	rlb[1] ^= rMask[1]
	rLen := int(binary.BigEndian.Uint16(rlb[:]))
	if rLen < 16 || rLen > mlv2MaxFrame {
		return nil, errors.New("invalid veil reply length")
	}
	ct := make([]byte, rLen)
	if _, err := io.ReadFull(conn, ct); err != nil {
		return nil, err
	}
	padded, err := respAEAD.Open(nil, respNonce, ct, salt)
	if err != nil {
		return nil, errors.New("veil response AEAD failed")
	}
	return unpadPayload(padded)
}

// ── Public Client API ────────────────────────────────────────────────────────

func (c *Client) IsConfigured() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.cfg.Endpoints) > 0 && c.cfg.EdPub != "" && c.cfg.XPub != ""
}

// ActivateAndSync transactionally validates an activation code ("MCL2:...", "MCB1:...", or "MCL-...")
// against MLicense BEFORE committing it to memory/DB, so typos or invalid/mismatched tokens never
// overwrite an already active license.
func (c *Client) ActivateAndSync(input string, t Telemetry) (*LeasePayload, bool, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return nil, false, errors.New("authentication token is required")
	}

	c.mu.RLock()
	cand := SavedConfig{
		Endpoints: append([]string(nil), c.cfg.Endpoints...),
		EdPub:     c.cfg.EdPub,
		XPub:      c.cfg.XPub,
		Token:     c.cfg.Token,
		BoundHWID: c.hwid,
	}
	hwid := c.hwid
	instAt := c.installedAt
	c.mu.RUnlock()

	if strings.HasPrefix(input, "MCL2:") || strings.HasPrefix(input, "MCB1:") {
		_, sb, err := UnsealOpaque(input)
		if err != nil {
			return nil, false, err
		}
		if strings.TrimSpace(DefaultSealedEndpoint) == "" {
			if len(sb.Endpoints) > 0 {
				cand.Endpoints = sb.Endpoints
			}
			if sb.EdPub != "" {
				cand.EdPub = sb.EdPub
			}
			if sb.XPub != "" {
				cand.XPub = sb.XPub
			}
		}
		if sb.Token != "" {
			cand.Token = strings.TrimSpace(sb.Token)
		}
	} else {
		if len(cand.Endpoints) == 0 {
			return nil, false, errors.New("use a full sealed activation code (MCL2:...) to activate this panel")
		}
		cand.Token = input
	}

	if len(cand.Endpoints) == 0 || cand.EdPub == "" || cand.XPub == "" {
		return nil, false, errors.New("stealth license channel not configured")
	}

	reqPlain, _ := json.Marshal(map[string]any{
		"token":          cand.Token,
		"hwid":           hwid,
		"version":        t.Version,
		"hostname":       t.Hostname,
		"panel_name":     t.PanelName,
		"installed_at":   instAt,
		"servers_count":  t.ServersCount,
		"tunnels_count":  t.TunnelsCount,
		"monitors_count": t.MonitorsCount,
	})

	var respPlain []byte
	var lastErr error
	for _, ep := range cand.Endpoints {
		ep = strings.TrimSpace(ep)
		if ep == "" {
			continue
		}
		var err error
		if strings.HasPrefix(ep, "veil://") {
			respPlain, err = exchangeViaVeilTCP(strings.TrimPrefix(ep, "veil://"), cand.XPub, reqPlain, t.SocksProxy)
		} else {
			u := ep
			if !strings.HasSuffix(u, "/v2/blob") && !strings.Contains(u, "/v2/") {
				u = strings.TrimRight(u, "/") + "/v2/blob"
			}
			respPlain, err = exchangeViaEdge(u, cand.XPub, reqPlain, t.SocksProxy)
		}
		if err == nil {
			lastErr = nil
			break
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, false, fmt.Errorf("cannot reach license server: %w", lastErr)
	}

	var parsed struct {
		OK       bool            `json:"ok"`
		Envelope *SignedEnvelope `json:"envelope"`
	}
	if err := json.Unmarshal(respPlain, &parsed); err != nil || !parsed.OK || parsed.Envelope == nil {
		return nil, false, errors.New("invalid encrypted response from license server")
	}

	lp, verr := verifyEnvelopeWithKey(cand.EdPub, hwid, parsed.Envelope)
	if verr != nil {
		return nil, false, verr
	}
	if cand.Token != "" && !lp.Valid {
		msg := lp.Reason
		if msg == "" {
			msg = "license token rejected by server"
		}
		return nil, false, errors.New(msg)
	}

	c.mu.Lock()
	c.cfg = cand
	c.cfgGen++
	_ = c.saveConfigLocked()
	c.lease = lp
	nowLocal := time.Now().Unix()
	c.lastSyncAt = nowLocal
	if lp.ServerTime > 1700000000 {
		c.clockOffset = lp.ServerTime - nowLocal
	}
	c.offlineCached = false
	c.lastErr = lp.Reason
	if envBytes, err := json.Marshal(parsed.Envelope); err == nil {
		_ = c.store.SetSetting("license_lease_v2_env", string(envBytes))
	}
	if lp.FirstSeenAt > 0 && lp.FirstSeenAt < c.installedAt {
		c.installedAt = lp.FirstSeenAt
		_ = c.store.SetSetting("license_installed_at", fmt.Sprintf("%d", c.installedAt))
	}
	cutChanged := false
	if lp.TunnelsCut {
		if c.lastCutSent == nil || !*c.lastCutSent {
			v := true
			c.lastCutSent = &v
			cutChanged = true
		}
	} else {
		if c.lastCutSent != nil && *c.lastCutSent {
			v := false
			c.lastCutSent = &v
			cutChanged = true
		} else if c.lastCutSent == nil {
			v := false
			c.lastCutSent = &v
		}
	}
	eff := c.effectiveLeaseLocked()
	c.mu.Unlock()
	return eff, cutChanged, nil
}

func (c *Client) ClearToken() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cfg.Token = ""
	c.cfg.BoundHWID = ""
	c.cfgGen++
	c.lease = nil
	c.lastCutSent = nil
	c.offlineCached = false
	c.lastErr = ""
	_ = c.store.SetSetting("license_lease_v2_env", "")
	return c.saveConfigLocked()
}

// SyncNow sends an end-to-end encrypted heartbeat across stealth endpoints with automatic failover.
func (c *Client) SyncNow(t Telemetry) (*LeasePayload, bool, error) {
	c.mu.RLock()
	cfg := c.cfg
	gen := c.cfgGen
	hwid := c.hwid
	instAt := c.installedAt
	c.mu.RUnlock()

	if len(cfg.Endpoints) == 0 || cfg.EdPub == "" || cfg.XPub == "" {
		return nil, false, errors.New("stealth license channel not configured")
	}

	reqPlain, _ := json.Marshal(map[string]any{
		"token":          cfg.Token,
		"hwid":           hwid,
		"version":        t.Version,
		"hostname":       t.Hostname,
		"panel_name":     t.PanelName,
		"installed_at":   instAt,
		"servers_count":  t.ServersCount,
		"tunnels_count":  t.TunnelsCount,
		"monitors_count": t.MonitorsCount,
	})

	var respPlain []byte
	lastErr := errors.New("no valid license endpoints configured")
	for _, ep := range cfg.Endpoints {
		ep = strings.TrimSpace(ep)
		if ep == "" {
			continue
		}
		var err error
		if strings.HasPrefix(ep, "veil://") {
			respPlain, err = exchangeViaVeilTCP(strings.TrimPrefix(ep, "veil://"), cfg.XPub, reqPlain, t.SocksProxy)
		} else {
			u := ep
			if !strings.HasSuffix(u, "/v2/blob") && !strings.Contains(u, "/v2/") {
				u = strings.TrimRight(u, "/") + "/v2/blob"
			}
			respPlain, err = exchangeViaEdge(u, cfg.XPub, reqPlain, t.SocksProxy)
		}
		if err == nil {
			lastErr = nil
			break
		}
		lastErr = err
	}

	if lastErr != nil {
		// FAIL-SAFE: Preserve last verified signed state when MLicense is unreachable
		c.mu.Lock()
		c.offlineCached = c.lease != nil
		c.lastErr = "offline (preserving last verified state)"
		cur := c.effectiveLeaseLocked()
		c.mu.Unlock()
		return cur, false, lastErr
	}

	var parsed struct {
		OK       bool            `json:"ok"`
		Envelope *SignedEnvelope `json:"envelope"`
	}
	if err := json.Unmarshal(respPlain, &parsed); err != nil || !parsed.OK || parsed.Envelope == nil {
		return nil, false, errors.New("invalid encrypted response")
	}

	c.mu.Lock()
	if c.cfgGen != gen {
		eff := c.effectiveLeaseLocked()
		c.mu.Unlock()
		return eff, false, nil
	}
	lp, verr := c.verifyEnvelopeLocked(parsed.Envelope)
	if verr != nil {
		c.lastErr = verr.Error()
		c.mu.Unlock()
		return nil, false, verr
	}
	c.lease = lp
	nowLocal := time.Now().Unix()
	c.lastSyncAt = nowLocal
	if lp.ServerTime > 1700000000 {
		c.clockOffset = lp.ServerTime - nowLocal
	}
	c.offlineCached = false
	c.lastErr = lp.Reason
	if envBytes, err := json.Marshal(parsed.Envelope); err == nil {
		_ = c.store.SetSetting("license_lease_v2_env", string(envBytes))
	}
	if lp.FirstSeenAt > 0 && lp.FirstSeenAt < c.installedAt {
		c.installedAt = lp.FirstSeenAt
		_ = c.store.SetSetting("license_installed_at", fmt.Sprintf("%d", c.installedAt))
	}
	cutChanged := false
	if lp.TunnelsCut {
		if c.lastCutSent == nil || !*c.lastCutSent {
			v := true
			c.lastCutSent = &v
			cutChanged = true
		}
	} else {
		if c.lastCutSent != nil && *c.lastCutSent {
			v := false
			c.lastCutSent = &v
			cutChanged = true
		} else if c.lastCutSent == nil {
			v := false
			c.lastCutSent = &v
		}
	}
	eff := c.effectiveLeaseLocked()
	c.mu.Unlock()

	if cfg.Token != "" && !lp.Valid && lp.Reason != "" {
		return eff, cutChanged, errors.New(lp.Reason)
	}
	return eff, cutChanged, nil
}

func isPaidTier(tier string) bool {
	return tier == "pro" || tier == "admin" || tier == "owner"
}

// effectiveLeaseLocked evaluates the active state:
//  - On fresh GitHub installs with no synced lease yet: automatically runs a 12h Pro Trial
//    based on `installedAt`, then transitions cleanly to `free`.
//  - On synced leases: supports free / trial / pro / admin / owner, offline fail-safe,
//    hard expiry enforcement, and automatic Trial -> Free transition.
func (c *Client) effectiveLeaseLocked() *LeasePayload {
	now := time.Now().Unix() + c.clockOffset
	if c.lease == nil {
		trialEnd := c.installedAt + int64(defaultTrialHours)*3600
		if now < trialEnd {
			return &LeasePayload{
				Valid:       true,
				HWID:        c.hwid,
				Tier:        "trial",
				PlanName:    "Pro (12h Trial)",
				Enforced:    false,
				Features:    allFeatures(),
				TrialUntil:  trialEnd,
				FirstSeenAt: c.installedAt,
				ServerTime:  now,
			}
		}
		return &LeasePayload{
			Valid:       true,
			HWID:        c.hwid,
			Tier:        "free",
			PlanName:    "Free",
			Enforced:    false,
			Features:    allFeatures(),
			TrialUntil:  trialEnd,
			FirstSeenAt: c.installedAt,
			ServerTime:  now,
		}
	}

	cp := *c.lease
	if isPaidTier(cp.Tier) || cp.Tier == "grace" {
		expiredPaid := cp.ExpiresAt > 0 && now > cp.ExpiresAt
		expiredGraceOnly := cp.Tier == "grace" && cp.ExpiresAt == 0 && cp.GraceUntil > 0 && now > cp.GraceUntil
		if expiredPaid || expiredGraceOnly {
			graceSec := int64(3600)
			if cp.FreePolicy.GraceHours > 0 {
				graceSec = int64(cp.FreePolicy.GraceHours) * 3600
			}
			graceEnd := cp.GraceUntil
			if graceEnd <= cp.ExpiresAt {
				graceEnd = cp.ExpiresAt + graceSec
			}
			if cp.ExpiredFrom == "" && isPaidTier(cp.Tier) {
				cp.ExpiredFrom = cp.Tier
			}
			cp.GraceUntil = graceEnd
			cp.OwnerPanel = false
			if now <= graceEnd {
				// Phase 1: 1-Hour Grace Extension — keep panel & tunnels running without disruption
				cp.Valid = true
				cp.Tier = "grace"
				cp.PlanName = "Expired (1h Grace)"
				cp.Enforced = false
				cp.MaxServers = 0
				cp.MaxTunnels = 0
				cp.MaxMonitors = 0
				cp.Features = allFeatures()
				return &cp
			}
			// Phase 2: 1-Hour Grace ended -> downgrade to Free & enforce Free policy (excess tunnels auto-pause)
			cp.Valid = true
			cp.Tier = "free"
			cp.PlanName = "Free (Expired)"
			if cp.FreePolicy.Enforced {
				cp.Enforced = true
				cp.MaxServers = cp.FreePolicy.MaxServers
				cp.MaxTunnels = cp.FreePolicy.MaxTunnels
				cp.MaxMonitors = cp.FreePolicy.MaxMonitors
				cp.Features = cp.FreePolicy.Features
			} else {
				cp.Enforced = false
				cp.MaxServers = 0
				cp.MaxTunnels = 0
				cp.MaxMonitors = 0
				cp.Features = allFeatures()
			}
			return &cp
		}
		if cp.StrictLease && cp.LeaseUntil > 0 && now > cp.LeaseUntil {
			cp.Locked = true
			if cp.LockMessage == "" {
				cp.LockMessage = "License offline lease expired. Reconnect to MLicense."
			}
			return &cp
		}
		return &cp
	}

	// Unlicensed node (Free or Trial): evaluate TrialUntil locally even if offline or unenforced!
	trialEnd := cp.TrialUntil
	if trialEnd == 0 && cp.FreePolicy.TrialHours > 0 {
		base := cp.FirstSeenAt
		if base <= 0 {
			base = c.installedAt
		}
		trialEnd = base + int64(cp.FreePolicy.TrialHours)*3600
	}
	if trialEnd > 0 && now < trialEnd {
		cp.Tier = "trial"
		cp.PlanName = fmt.Sprintf("Pro (%dh Trial)", func() int {
			if cp.FreePolicy.TrialHours > 0 {
				return cp.FreePolicy.TrialHours
			}
			return defaultTrialHours
		}())
		cp.TrialUntil = trialEnd
		cp.Enforced = false
		cp.MaxServers = 0
		cp.MaxTunnels = 0
		cp.MaxMonitors = 0
		cp.Features = allFeatures()
		return &cp
	}

	cp.Tier = "free"
	cp.PlanName = "Free"
	cp.TrialUntil = trialEnd
	if cp.FreePolicy.Enforced {
		cp.Enforced = true
		cp.MaxServers = cp.FreePolicy.MaxServers
		cp.MaxTunnels = cp.FreePolicy.MaxTunnels
		cp.MaxMonitors = cp.FreePolicy.MaxMonitors
		cp.Features = cp.FreePolicy.Features
	} else {
		cp.Enforced = false
		cp.MaxServers = 0
		cp.MaxTunnels = 0
		cp.MaxMonitors = 0
		cp.Features = allFeatures()
	}
	return &cp
}

func (c *Client) IsLocked() (bool, string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	lp := c.effectiveLeaseLocked()
	if lp == nil {
		return false, ""
	}
	if lp.Locked {
		msg := lp.LockMessage
		if msg == "" {
			msg = "Panel locked by license administrator."
		}
		return true, msg
	}
	return false, ""
}

func (c *Client) IsTunnelsCut() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	lp := c.effectiveLeaseLocked()
	return lp != nil && lp.TunnelsCut
}

func (c *Client) CheckQuota(kind string, current int) error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	lp := c.effectiveLeaseLocked()
	if lp == nil || !lp.Enforced {
		return nil
	}
	var limit int
	switch kind {
	case "servers":
		limit = lp.MaxServers
	case "tunnels":
		limit = lp.MaxTunnels
	case "monitors":
		limit = lp.MaxMonitors
	}
	if limit > 0 && current >= limit {
		return fmt.Errorf("license quota reached: maximum %d %s allowed on %s plan", limit, kind, lp.PlanName)
	}
	return nil
}

func (c *Client) CheckFeature(feature string) error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	lp := c.effectiveLeaseLocked()
	if lp == nil || !lp.Enforced {
		return nil
	}
	ok := true
	switch feature {
	case "msmart":
		ok = lp.Features.MSmart
	case "backhaul_pro":
		ok = lp.Features.BackhaulPro
	case "multihop":
		ok = lp.Features.MultiHop
	case "domains":
		ok = lp.Features.Domains
	case "monitor":
		ok = lp.Features.Monitor
	case "peer_agent":
		ok = lp.Features.PeerAgent
	case "fleet_ops":
		ok = lp.Features.FleetOps
	}
	if !ok {
		return fmt.Errorf("feature %q requires an active Pro license (current plan: %s)", feature, lp.PlanName)
	}
	return nil
}

func maskLicToken(tok string) string {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return ""
	}
	if len(tok) <= 3 {
		return "••••"
	}
	if len(tok) <= 10 {
		return tok[:3] + "••••"
	}
	return tok[:7] + "••••" + tok[len(tok)-4:]
}

func (c *Client) Status() StatusView {
	c.mu.RLock()
	defer c.mu.RUnlock()
	now := time.Now().Unix() + c.clockOffset
	lp := c.effectiveLeaseLocked()
	sv := StatusView{
		Configured:    len(c.cfg.Endpoints) > 0 && c.cfg.EdPub != "" && c.cfg.XPub != "",
		HasToken:      c.cfg.Token != "",
		TokenMasked:   maskLicToken(c.cfg.Token),
		HWID:          c.hwid,
		Tier:          lp.Tier,
		PlanName:      lp.PlanName,
		CustomerName:  lp.CustomerName,
		Enforced:      lp.Enforced,
		Locked:        lp.Locked,
		LockMessage:   lp.LockMessage,
		TunnelsCut:    lp.TunnelsCut,
		MaxServers:    lp.MaxServers,
		MaxTunnels:    lp.MaxTunnels,
		MaxMonitors:   lp.MaxMonitors,
		Features:      lp.Features,
		ExpiresAt:     lp.ExpiresAt,
		GraceUntil:    lp.GraceUntil,
		ExpiredFrom:   lp.ExpiredFrom,
		TrialUntil:    lp.TrialUntil,
		LeaseUntil:    lp.LeaseUntil,
		ServerNow:     now,
		OwnerPanel:    lp.Tier == "owner" && lp.OwnerPanel && !lp.Locked && !lp.TunnelsCut,
		Broadcast:     lp.Broadcast,
		NoticeBanner:  lp.NoticeBanner,
		OfflineCached: c.offlineCached,
		LastSyncAt:    c.lastSyncAt,
		LastError:     c.lastErr,
	}
	return sv
}

func (c *Client) IsOwnerPanelAllowed() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	lp := c.effectiveLeaseLocked()
	return lp != nil && lp.Tier == "owner" && lp.OwnerPanel && !lp.Locked && !lp.TunnelsCut && c.cfg.Token != ""
}

// OwnerRPC sends an end-to-end encrypted management command over MLV2 to MLicense.
func (c *Client) OwnerRPC(action string, data any, socksProxy string) (map[string]any, error) {
	if !c.IsOwnerPanelAllowed() {
		return nil, errors.New("owner license panel access is not active on this server")
	}
	c.mu.RLock()
	cfg := c.cfg
	hwid := c.hwid
	c.mu.RUnlock()

	if len(cfg.Endpoints) == 0 || cfg.XPub == "" {
		return nil, errors.New("stealth license channel not configured")
	}
	payload := map[string]any{
		"token":      cfg.Token,
		"hwid":       hwid,
		"rpc_action": strings.TrimSpace(action),
		"rpc_data":   data,
	}
	reqPlain, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	var respPlain []byte
	var lastErr error
	for _, ep := range cfg.Endpoints {
		ep = strings.TrimSpace(ep)
		if ep == "" {
			continue
		}
		if strings.HasPrefix(ep, "veil://") {
			respPlain, err = exchangeViaVeilTCP(strings.TrimPrefix(ep, "veil://"), cfg.XPub, reqPlain, socksProxy)
		} else {
			u := ep
			if !strings.HasSuffix(u, "/v2/blob") && !strings.Contains(u, "/v2/") {
				u = strings.TrimRight(u, "/") + "/v2/blob"
			}
			respPlain, err = exchangeViaEdge(u, cfg.XPub, reqPlain, socksProxy)
		}
		if err == nil {
			lastErr = nil
			break
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, fmt.Errorf("cannot reach MLicense server: %w", lastErr)
	}
	var out map[string]any
	if err := json.Unmarshal(respPlain, &out); err != nil {
		return nil, errors.New("invalid encrypted RPC response")
	}
	return out, nil
}
