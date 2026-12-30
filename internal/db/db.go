package db

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

const MinPasswordLen = 8

type Server struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	Role          string `json:"role"` // "iran" or "foreign"
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Username      string `json:"username"`
	Password      string `json:"password,omitempty"`
	HasPassword   bool   `json:"has_password"`
	AuthType      string `json:"auth_type"` // "password" or "key"
	HostKey       string `json:"host_key"`  // SHA256 fingerprint pinned on first connect
	LastError     string `json:"last_error"`
	Country       string `json:"country"`
	CountryCode   string `json:"country_code"`
	Datacenter    string `json:"datacenter"`
	CoreInstalled bool   `json:"core_installed"`
	CoreVersion   string `json:"core_version"`
	Status        string `json:"status"` // "online", "offline", "unknown"
	CPU           string `json:"cpu"`
	RAM           string `json:"ram"`
	Uptime         string `json:"uptime"`
	IPv4           string `json:"ipv4"`
	IPv6           string `json:"ipv6"`
	NetRx          string `json:"net_rx"`
	NetTx          string `json:"net_tx"`
	InstalledTools string `json:"installed_tools"`
	AuthMode       string `json:"auth_mode"`
	PeerCode       string `json:"peer_code,omitempty"`
	AgentPort      int    `json:"agent_port"`
	PingMs         string `json:"ping_ms"`
	OutboundPingMs string `json:"outbound_ping_ms"`
	ReversePingMs  string `json:"reverse_ping_ms"`
	UseOutbound        bool   `json:"use_outbound"`
	EffectiveOutbound  bool   `json:"effective_outbound"`
	OutboundConfigured bool   `json:"outbound_configured"`
	LastSpeed      string `json:"last_speed"`
	CreatedAt      int64  `json:"created_at"`
}

type SSHProfile struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Username  string `json:"username"`
	Password  string `json:"password,omitempty"`
	Port      int    `json:"port"`
	CreatedAt int64  `json:"created_at"`
}

type PortProfile struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Ports     string `json:"ports"`
	CreatedAt int64  `json:"created_at"`
}

type BenchmarkRun struct {
	ID          int64  `json:"id"`
	IranName    string `json:"iran_name"`
	ForeignName string `json:"foreign_name"`
	Profile     string `json:"profile"`
	ResultsJSON string `json:"results_json"`
	LogsText    string `json:"logs_text"`
	CreatedAt   int64  `json:"created_at"`
}

type Tunnel struct {
	ID              int64  `json:"id"`
	Name            string `json:"name"`
	Engine          string `json:"engine"`
	Transport       string `json:"transport"`
	IranServerID    int64  `json:"iran_server_id"`
	ForeignServerID int64  `json:"foreign_server_id"`
	IranName        string `json:"iran_name"`
	IranHost        string `json:"iran_host"`
	IranIPv6        string `json:"iran_ipv6"`
	ForeignName     string `json:"foreign_name"`
	ForeignHost     string `json:"foreign_host"`
	ForeignIPv6     string `json:"foreign_ipv6"`
	TunnelPort      int    `json:"tunnel_port"`
	Token           string `json:"token"`
	Ports           string `json:"ports"`
	Forwarder       string `json:"forwarder"`
	Subnet          string `json:"subnet"`
	VIPTargets      string `json:"vip_targets"`
	LBMode          string `json:"lb_mode"`
	ExtraJSON       string `json:"extra_json"`
	Status          string `json:"status"`
	LastError       string `json:"last_error"`
	CreatedAt       int64  `json:"created_at"`
}

type Settings struct {
	GitHubRepoURL   string `json:"github_repo_url"`
	IranMirrorURL   string `json:"iran_mirror_url"`
	PanelGitHubURL  string `json:"panel_github_url"`
	PanelMirrorURL  string `json:"panel_mirror_url"`
	WebPath         string `json:"web_path"`
	PanelPort       string `json:"panel_port"`
	ServiceName     string `json:"service_name"`
	ProbeInterval   int    `json:"probe_interval"`   // minutes, 0 = manual only
	AllowUnverified    bool   `json:"allow_unverified"` // allow updates without a .sha256 file
	BetaBuilds         bool   `json:"beta_builds"`
	InstalledBetaBuild int    `json:"installed_beta_build"`
	Username        string `json:"username"`
	TwoFAEnabled    bool   `json:"twofa_enabled"`
	TwoFASecret     string `json:"twofa_secret,omitempty"`
	DefaultSSHUser  string `json:"default_ssh_user"`
	DefaultSSHPort  int    `json:"default_ssh_port"`
	DefaultSSHPass  string `json:"default_ssh_pass,omitempty"`
	HasDefaultPass  bool   `json:"has_default_pass"`
	SavedPorts      string `json:"saved_ports"`
	PanelName       string `json:"panel_name"`
	ListenDomain    string `json:"listen_domain"`
	StrictDomain    bool   `json:"strict_domain"`
	TenantsEnabled  bool   `json:"tenants_enabled"`
}

type Store struct {
	db            *sql.DB
	encKey        []byte
	gcm           cipher.AEAD
	signKey       []byte
	dbPath        string
	keyPath       string
	settingsMu    sync.RWMutex
	settingsCache map[string]string
	monStatsMu    sync.Mutex
	monStatsCache map[int64]MonitorBulkStat
	monStatsAt    time.Time
}

func Open(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, err
	}

	keyPath := filepath.Join(dataDir, ".secret.key")
	keyBytes, err := os.ReadFile(keyPath)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, errors.New("failed to read .secret.key (refusing to overwrite existing key): " + err.Error())
		}
		keyBytes = make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, keyBytes); err != nil {
			return nil, err
		}
		tmpKey := keyPath + ".tmp"
		if err := os.WriteFile(tmpKey, keyBytes, 0600); err != nil {
			return nil, err
		}
		if err := os.Rename(tmpKey, keyPath); err != nil {
			_ = os.Remove(tmpKey)
			return nil, err
		}
	} else if len(keyBytes) < 32 {
		return nil, errors.New("corrupt .secret.key (< 32 bytes); refusing to overwrite existing encryption key")
	}
	// encKey is kept identical to previous versions so existing encrypted passwords still decrypt.
	hash := sha256.Sum256(keyBytes)
	aesBlock, err := aes.NewCipher(hash[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(aesBlock)
	if err != nil {
		return nil, err
	}
	// The session-token signing key is derived separately so the two uses never share a key.
	mac := hmac.New(sha256.New, hash[:])
	mac.Write([]byte("mcontrol-token-signing-v1"))
	signKey := mac.Sum(nil)

	dbPath := filepath.Join(dataDir, "mcontrol.db")
	sqlDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, err
	}
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)
	sqlDB.SetConnMaxLifetime(0)
	sqlDB.SetConnMaxIdleTime(0)
	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA busy_timeout=10000;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA temp_store=MEMORY;",
		"PRAGMA cache_size=-8000;",
		"PRAGMA journal_size_limit=33554432;",
	} {
		_, _ = sqlDB.Exec(pragma)
	}

	s := &Store{db: sqlDB, encKey: hash[:], gcm: gcm, signKey: signKey, dbPath: dbPath, keyPath: keyPath}
	if err := s.migrate(); err != nil {
		sqlDB.Close()
		return nil, err
	}

	_ = os.Chmod(dbPath, 0600)
	return s, nil
}

// OpenReadOnly opens an existing mcontrol.db strictly for lightweight CLI reads without
// creating .secret.key, running schema migrations, or taking write locks.
func OpenReadOnly(dataDir string) (*Store, error) {
	dbPath := filepath.Join(dataDir, "mcontrol.db")
	if _, err := os.Stat(dbPath); err != nil {
		return nil, err
	}
	sqlDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, err
	}
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)
	sqlDB.SetConnMaxLifetime(0)
	sqlDB.SetConnMaxIdleTime(0)
	_, _ = sqlDB.Exec("PRAGMA busy_timeout=5000;")
	_, _ = sqlDB.Exec("PRAGMA query_only=ON;")
	return &Store{db: sqlDB, dbPath: dbPath}, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) SignKey() []byte {
	return s.signKey
}

func (s *Store) DBPath() string {
	return s.dbPath
}

func (s *Store) KeyPath() string {
	return s.keyPath
}

func (s *Store) readRawKeyBytes() ([]byte, error) {
	return os.ReadFile(s.keyPath)
}

func (s *Store) migrate() error {
	schema := `
	CREATE TABLE IF NOT EXISTS users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		username TEXT UNIQUE NOT NULL,
		password_hash TEXT NOT NULL,
		created_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS servers (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		role TEXT NOT NULL DEFAULT 'foreign',
		host TEXT NOT NULL,
		port INTEGER NOT NULL DEFAULT 22,
		username TEXT NOT NULL DEFAULT 'root',
		password_enc TEXT NOT NULL,
		country TEXT DEFAULT '',
		country_code TEXT DEFAULT '',
		datacenter TEXT DEFAULT '',
		core_installed INTEGER DEFAULT 0,
		core_version TEXT DEFAULT '',
		status TEXT DEFAULT 'unknown',
		cpu TEXT DEFAULT '0%',
		ram TEXT DEFAULT '0%',
		uptime TEXT DEFAULT '---',
		created_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS ssh_profiles (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		username TEXT NOT NULL DEFAULT 'root',
		password_enc TEXT NOT NULL DEFAULT '',
		port INTEGER NOT NULL DEFAULT 22,
		created_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS port_profiles (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		ports TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS benchmark_runs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		iran_name TEXT NOT NULL,
		foreign_name TEXT NOT NULL,
		profile TEXT NOT NULL DEFAULT 'balanced',
		results_json TEXT NOT NULL DEFAULT '[]',
		logs_text TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS tunnels (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		engine TEXT NOT NULL,
		transport TEXT NOT NULL DEFAULT 'tcp',
		iran_server_id INTEGER NOT NULL,
		foreign_server_id INTEGER NOT NULL,
		tunnel_port INTEGER NOT NULL DEFAULT 3080,
		token TEXT NOT NULL DEFAULT '',
		ports TEXT NOT NULL DEFAULT '',
		forwarder TEXT NOT NULL DEFAULT 'internal',
		subnet TEXT NOT NULL DEFAULT '',
		vip_targets TEXT NOT NULL DEFAULT '',
		lb_mode TEXT NOT NULL DEFAULT 'none',
		extra_json TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'active',
		last_error TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS tunnel_traffic (
		tunnel_id INTEGER PRIMARY KEY,
		acc_rx INTEGER NOT NULL DEFAULT 0,
		acc_tx INTEGER NOT NULL DEFAULT 0,
		last_raw_rx INTEGER NOT NULL DEFAULT 0,
		last_raw_tx INTEGER NOT NULL DEFAULT 0,
		source TEXT NOT NULL DEFAULT '',
		updated_at INTEGER NOT NULL DEFAULT 0
	);
	`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}

	// Additive migrations (errors for "duplicate column" are expected on upgraded databases).
	for _, stmt := range []string{
		"ALTER TABLE servers ADD COLUMN auth_type TEXT DEFAULT 'password'",
		"ALTER TABLE servers ADD COLUMN host_key TEXT DEFAULT ''",
		"ALTER TABLE servers ADD COLUMN last_error TEXT DEFAULT ''",
		"ALTER TABLE servers ADD COLUMN ipv4 TEXT DEFAULT ''",
		"ALTER TABLE servers ADD COLUMN ipv6 TEXT DEFAULT ''",
		"ALTER TABLE servers ADD COLUMN net_rx TEXT DEFAULT '0 B/s'",
		"ALTER TABLE servers ADD COLUMN net_tx TEXT DEFAULT '0 B/s'",
		"ALTER TABLE servers ADD COLUMN installed_tools TEXT DEFAULT ''",
		"ALTER TABLE servers ADD COLUMN auth_mode TEXT DEFAULT 'ssh'",
		"ALTER TABLE servers ADD COLUMN peer_code TEXT DEFAULT ''",
		"ALTER TABLE servers ADD COLUMN agent_port INTEGER DEFAULT 2054",
		"ALTER TABLE servers ADD COLUMN ping_ms TEXT DEFAULT '---'",
		"ALTER TABLE servers ADD COLUMN outbound_ping_ms TEXT DEFAULT ''",
		"ALTER TABLE servers ADD COLUMN reverse_ping_ms TEXT DEFAULT ''",
		"ALTER TABLE servers ADD COLUMN last_speed TEXT DEFAULT ''",
		"ALTER TABLE servers ADD COLUMN use_outbound INTEGER DEFAULT 0",
		"ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 1",
		"ALTER TABLE tunnels ADD COLUMN vip_targets TEXT NOT NULL DEFAULT ''",
		"ALTER TABLE tunnels ADD COLUMN lb_mode TEXT NOT NULL DEFAULT 'none'",
		"ALTER TABLE tunnels ADD COLUMN extra_json TEXT NOT NULL DEFAULT ''",
		"UPDATE tunnels SET status='active' WHERE status='running'",
	} {
		_, _ = s.db.Exec(stmt)
	}

	defaults := [][2]string{
		{"github_repo_url", "https://github.com/htzserv/MControl/releases/latest/download"},
		{"iran_mirror_url", "https://c107328.parspack.net/c107328/MControl"},
		{"panel_github_url", "https://github.com/htzserv/MControl/releases/latest/download"},
		{"panel_mirror_url", "https://c107328.parspack.net/c107328/MControl"},
		{"setup_done", "0"},
		{"web_path", ""},
		{"panel_port", ""},
		{"service_name", "mcontrol-agent"},
		{"probe_interval", "0"},
		{"allow_unverified", "0"},
		{"twofa_enabled", "0"},
		{"twofa_secret", ""},
		{"default_ssh_user", "root"},
		{"default_ssh_port", "22"},
		{"default_ssh_pass_enc", ""},
		{"saved_ports", ""},
		{"panel_name", ""},
		{"listen_domain", ""},
		{"strict_domain", "0"},
	}
	for _, kv := range defaults {
		_, _ = s.db.Exec("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", kv[0], kv[1])
	}
	if err := s.migrateMonitor(); err != nil {
		return err
	}
	return nil
}

// Snapshot writes a consistent copy of the live database to dst (dst must not exist).
func stripDeviceLicenseRows(dbPath string) {
	if tmpDB, err := sql.Open("sqlite", dbPath); err == nil {
		_, _ = tmpDB.Exec(`DELETE FROM settings WHERE key IN ('license_cfg_v2_enc','license_lease_v2_env','license_cut_active_tuns','license_grace_paused_tuns','license_restore_grace_until','license_cfg_enc','license_lease_env','license_installed_at','post_restore_sync_agents')`)
		_ = tmpDB.Close()
	}
}

func (s *Store) Snapshot(dst string) error {
	q := "VACUUM INTO '" + strings.ReplaceAll(dst, "'", "''") + "'"
	if _, err := s.db.Exec(q); err != nil {
		return err
	}
	stripDeviceLicenseRows(dst)
	return nil
}

// ReplaceFiles swaps in a restored database (and optionally its encryption key) and closes the store.
// Preserves the current machine's own hardware-bound license rows (for same-server disaster recovery)
// while stripping any cloned license from the backup (anti-cloning intact), sets a 24h post-restore
// tunnel-protection grace window, and marks Peer Agents for post-migration Master URL sync.
// The caller is expected to exit the process afterwards so the service manager restarts it.
func (s *Store) ReplaceFiles(newDB string, key []byte) error {
	// Capture WAL-safe pre-restore snapshot of current DB and key BEFORE modifying live files
	_ = os.Remove(s.dbPath + ".bak")
	if err := s.Snapshot(s.dbPath + ".bak"); err != nil {
		if cur, rerr := os.ReadFile(s.dbPath); rerr == nil && len(cur) > 0 {
			_ = os.WriteFile(s.dbPath+".bak", cur, 0600)
		}
	}
	var prevKeyBytes []byte
	if curKey, kerr := os.ReadFile(s.keyPath); kerr == nil && len(curKey) > 0 {
		prevKeyBytes = curKey
		_ = os.WriteFile(s.keyPath+".bak", curKey, 0600)
	}

	// Capture THIS server's own local license state (never from the backup) so same-server restore
	// never wipes a valid local license while cloned backups on another server stay unlicensed.
	var liveCfgPlain string
	if liveCfgEnc := strings.TrimSpace(s.getSetting("license_cfg_v2_enc")); liveCfgEnc != "" {
		if plain, derr := s.Decrypt(liveCfgEnc); derr == nil && strings.TrimSpace(plain) != "" {
			liveCfgPlain = plain
		}
	}
	liveLeaseEnv := strings.TrimSpace(s.getSetting("license_lease_v2_env"))
	liveInstalledAt := strings.TrimSpace(s.getSetting("license_installed_at"))
	liveCutTuns := strings.TrimSpace(s.getSetting("license_cut_active_tuns"))
	liveGracePaused := strings.TrimSpace(s.getSetting("license_grace_paused_tuns"))

	// Strip any device-bound license token/lease from restored backups so Pro cannot be cloned across machines
	stripDeviceLicenseRows(newDB)

	// Inject preserved local-host license rows + 24h migration grace + post-restore agent sync flag
	if tmpDB, oerr := sql.Open("sqlite", newDB); oerr == nil {
		tmpDB.SetMaxOpenConns(1)
		_, _ = tmpDB.Exec("PRAGMA busy_timeout=5000;")
		if liveCfgPlain != "" {
			var reenc string
			var eerr error
			if len(key) >= 32 {
				reenc, eerr = EncryptWithKey(key, liveCfgPlain)
			} else {
				reenc, eerr = s.Encrypt(liveCfgPlain)
			}
			if eerr == nil && reenc != "" {
				_, _ = tmpDB.Exec(`INSERT OR REPLACE INTO settings (key, value) VALUES ('license_cfg_v2_enc', ?)`, reenc)
			}
		}
		if liveLeaseEnv != "" {
			_, _ = tmpDB.Exec(`INSERT OR REPLACE INTO settings (key, value) VALUES ('license_lease_v2_env', ?)`, liveLeaseEnv)
		}
		if liveInstalledAt != "" {
			_, _ = tmpDB.Exec(`INSERT OR REPLACE INTO settings (key, value) VALUES ('license_installed_at', ?)`, liveInstalledAt)
		}
		if liveCutTuns != "" {
			_, _ = tmpDB.Exec(`INSERT OR REPLACE INTO settings (key, value) VALUES ('license_cut_active_tuns', ?)`, liveCutTuns)
		}
		if liveGracePaused != "" {
			_, _ = tmpDB.Exec(`INSERT OR REPLACE INTO settings (key, value) VALUES ('license_grace_paused_tuns', ?)`, liveGracePaused)
		}
		graceUntil := strconv.FormatInt(time.Now().Unix()+24*3600, 10)
		_, _ = tmpDB.Exec(`INSERT OR REPLACE INTO settings (key, value) VALUES ('license_restore_grace_until', ?)`, graceUntil)
		_, _ = tmpDB.Exec(`INSERT OR REPLACE INTO settings (key, value) VALUES ('post_restore_sync_agents', '1')`)
		_, _ = tmpDB.Exec(`PRAGMA wal_checkpoint(TRUNCATE);`)
		_ = tmpDB.Close()
		_ = os.Remove(newDB + "-wal")
		_ = os.Remove(newDB + "-shm")
	}

	var tmpKey string
	if len(key) >= 32 {
		tmpKey = s.keyPath + ".restore.tmp"
		if err := os.WriteFile(tmpKey, key, 0600); err != nil {
			return err
		}
	}

	_ = s.db.Close()
	s.InvalidateSettingsCache()

	// Remove stale WAL/SHM BEFORE swapping in the restored DB so old journal frames can never replay onto it.
	_ = os.Remove(s.dbPath + "-wal")
	_ = os.Remove(s.dbPath + "-shm")

	if tmpKey != "" {
		if err := os.Rename(tmpKey, s.keyPath); err != nil {
			_ = os.Remove(tmpKey)
			return err
		}
	}
	if err := os.Rename(newDB, s.dbPath); err != nil {
		// Rollback key replacement if DB rename failed so key and DB never split-brain
		if tmpKey != "" && len(prevKeyBytes) > 0 {
			_ = os.WriteFile(s.keyPath, prevKeyBytes, 0600)
		}
		return err
	}
	_ = os.Remove(s.dbPath + "-wal")
	_ = os.Remove(s.dbPath + "-shm")
	return nil
}

func (s *Store) IsSetupDone() bool {
	if s.getSetting("setup_done") != "1" {
		return false
	}
	var count int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM users").Scan(&count); err != nil || count == 0 {
		return false
	}
	return true
}

func (s *Store) GetPanelConfig(defaultPort string) (setupDone bool, webPath string, port string) {
	setupDone = s.IsSetupDone()
	webPath = strings.Trim(s.getSetting("web_path"), "/")
	port = s.getSetting("panel_port")
	if port == "" {
		port = defaultPort
	}
	return setupDone, webPath, port
}

func (s *Store) CompleteSetup(username, password, webPath string, port int) error {
	username = strings.TrimSpace(username)
	webPath = strings.Trim(strings.TrimSpace(webPath), "/")
	if username == "" || len(username) > 64 || len(password) < MinPasswordLen {
		return errors.New("username required and password must be at least 8 characters")
	}
	if port < 1 || port > 65535 {
		return errors.New("invalid port number")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec("DELETE FROM users"); err != nil {
		return err
	}
	if _, err := tx.Exec("INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)", username, string(hash), time.Now().Unix()); err != nil {
		return err
	}
	if _, err := tx.Exec("INSERT OR REPLACE INTO settings (key, value) VALUES ('web_path', ?)", webPath); err != nil {
		return err
	}
	if _, err := tx.Exec("INSERT OR REPLACE INTO settings (key, value) VALUES ('panel_port', ?)", strconv.Itoa(port)); err != nil {
		return err
	}
	if _, err := tx.Exec("INSERT OR REPLACE INTO settings (key, value) VALUES ('setup_done', '1')"); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.InvalidateSettingsCache()
	return nil
}

func (s *Store) cipherGCM() (cipher.AEAD, error) {
	if s.gcm != nil {
		return s.gcm, nil
	}
	block, err := aes.NewCipher(s.encKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (s *Store) Encrypt(plaintext string) (string, error) {
	gcm, err := s.cipherGCM()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(ct), nil
}

func (s *Store) Decrypt(encoded string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	gcm, err := s.cipherGCM()
	if err != nil {
		return "", err
	}
	ns := gcm.NonceSize()
	if len(raw) < ns {
		return "", errors.New("ciphertext too short")
	}
	pt, err := gcm.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

func (s *Store) VerifyUser(username, password string) bool {
	var hash string
	err := s.db.QueryRow("SELECT password_hash FROM users WHERE username = ?", username).Scan(&hash)
	if err != nil {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// PrimaryAdminUsername returns the primary panel admin username (or "admin" fallback).
func (s *Store) PrimaryAdminUsername() string {
	var u string
	if err := s.db.QueryRow("SELECT username FROM users ORDER BY id ASC LIMIT 1").Scan(&u); err == nil && strings.TrimSpace(u) != "" {
		return strings.TrimSpace(u)
	}
	return "admin"
}

// PasswordTag is a short fingerprint of the current password hash. It is embedded in session
// tokens so that changing the password immediately invalidates every previously issued token.
func (s *Store) PasswordTag(username string) (string, bool) {
	var hash string
	var tv int
	if err := s.db.QueryRow("SELECT password_hash, COALESCE(token_version, 1) FROM users WHERE username = ?", username).Scan(&hash, &tv); err != nil {
		return "", false
	}
	sum := sha256.Sum256([]byte(hash + ":" + strconv.Itoa(tv)))
	return hex.EncodeToString(sum[:8]), true
}

func (s *Store) BumpTokenVersion(username string) error {
	_, err := s.db.Exec("UPDATE users SET token_version = COALESCE(token_version, 1) + 1 WHERE username = ?", username)
	return err
}

func (s *Store) UnpairServer(id int64) error {
	_, err := s.db.Exec("UPDATE servers SET auth_mode='ssh', peer_code='' WHERE id=?", id)
	return err
}

func (s *Store) UpdateUserPassword(username, newPassword string) error {
	if len(newPassword) < MinPasswordLen {
		return errors.New("password must be at least 8 characters")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	_, err = s.db.Exec("UPDATE users SET password_hash = ? WHERE username = ?", string(hash), username)
	return err
}

// ResetCredentials updates the panel admin password (and optionally username) using
// Go's built-in bcrypt, bumping token_version to invalidate old sessions. Zero external tools required.
func (s *Store) ResetCredentials(newUser, newPassword string) error {
	newUser = strings.TrimSpace(newUser)
	if len(newUser) > 64 {
		return errors.New("username too long (max 64 chars)")
	}
	if len(newPassword) < MinPasswordLen {
		return errors.New("password must be at least 8 characters")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	var res sql.Result
	if newUser != "" {
		res, err = s.db.Exec("UPDATE users SET username = ?, password_hash = ?, token_version = COALESCE(token_version, 1) + 1", newUser, string(hash))
	} else {
		res, err = s.db.Exec("UPDATE users SET password_hash = ?, token_version = COALESCE(token_version, 1) + 1", string(hash))
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		u := newUser
		if u == "" {
			u = "admin"
		}
		if _, err := s.db.Exec("INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)", u, string(hash), time.Now().Unix()); err != nil {
			return err
		}
		_, _ = s.db.Exec("INSERT OR REPLACE INTO settings (key, value) VALUES ('setup_done', '1')")
		s.InvalidateSettingsCache()
	}
	return nil
}

// ResetWebSettings clears custom domain, strict domain, secret web path, and 2FA flags.
func (s *Store) ResetWebSettings() error {
	for _, kv := range [][2]string{
		{"listen_domain", ""},
		{"strict_domain", "0"},
		{"web_path", ""},
		{"twofa_enabled", "0"},
	} {
		if err := s.setSetting(kv[0], kv[1]); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) AddServer(srv *Server) (int64, error) {
	encSecret, err := s.Encrypt(srv.Password)
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	installedInt := 0
	if srv.CoreInstalled {
		installedInt = 1
	}
	useOBInt := 0
	if srv.UseOutbound {
		useOBInt = 1
	}
	if srv.AuthType != "key" {
		srv.AuthType = "password"
	}
	res, err := s.db.Exec(`
		INSERT INTO servers (name, role, host, port, username, password_enc, auth_type, host_key, last_error,
			country, country_code, datacenter, core_installed, core_version, status, cpu, ram, uptime,
			ipv4, ipv6, net_rx, net_tx, installed_tools, ping_ms, use_outbound, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		srv.Name, srv.Role, srv.Host, srv.Port, srv.Username, encSecret, srv.AuthType, srv.HostKey, srv.LastError,
		srv.Country, srv.CountryCode, srv.Datacenter, installedInt, srv.CoreVersion,
		srv.Status, srv.CPU, srv.RAM, srv.Uptime,
		srv.IPv4, srv.IPv6, srv.NetRx, srv.NetTx, srv.InstalledTools, srv.PingMs, useOBInt, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateServer edits a server. An empty secret keeps the stored one.
func (s *Store) UpdateServer(id int64, name, role, host string, port int, username, authType, secret string, resetHostKey, useOutbound bool) error {
	obInt := 0
	if useOutbound {
		obInt = 1
	}
	q := "UPDATE servers SET name=?, role=?, host=?, port=?, username=?, auth_type=?, use_outbound=?"
	args := []any{name, role, host, port, username, authType, obInt}
	if secret != "" {
		enc, err := s.Encrypt(secret)
		if err != nil {
			return err
		}
		q += ", password_enc=?"
		args = append(args, enc)
	}
	if resetHostKey {
		q += ", host_key='', auth_mode='ssh', peer_code='', ipv4='', ipv6='', last_error=''"
	}
	q += " WHERE id=?"
	args = append(args, id)
	_, err := s.db.Exec(q, args...)
	return err
}

func (s *Store) SetGeo(id int64, country, code, datacenter string) error {
	_, err := s.db.Exec("UPDATE servers SET country=?, country_code=?, datacenter=? WHERE id=?", country, code, datacenter, id)
	return err
}

func (s *Store) SetHostKey(id int64, fingerprint string) error {
	_, err := s.db.Exec("UPDATE servers SET host_key=? WHERE id=?", fingerprint, id)
	return err
}

func (s *Store) SetServerIPv6(id int64, ipv6 string) error {
	_, err := s.db.Exec("UPDATE servers SET ipv6=? WHERE id=?", strings.TrimSpace(ipv6), id)
	return err
}

func (s *Store) ListServers() ([]Server, error) {
	rows, err := s.db.Query(`
		SELECT id, name, role, host, port, username,
		       CASE WHEN COALESCE(password_enc,'') != '' THEN 1 ELSE 0 END,
		       COALESCE(auth_type,'password'), COALESCE(host_key,''), COALESCE(last_error,''),
		       country, country_code, datacenter,
		       core_installed, core_version, status, cpu, ram, uptime,
		       COALESCE(ipv4,''), COALESCE(ipv6,''), COALESCE(net_rx,'0 B/s'), COALESCE(net_tx,'0 B/s'), COALESCE(installed_tools,''),
		       COALESCE(auth_mode,'ssh'), COALESCE(agent_port,2054), COALESCE(ping_ms,'---'), COALESCE(outbound_ping_ms,''), COALESCE(reverse_ping_ms,''), COALESCE(last_speed,''), COALESCE(use_outbound,0), created_at
		FROM servers ORDER BY role ASC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []Server
	for rows.Next() {
		var srv Server
		var hasPass, inst, useOB int
		if err := rows.Scan(
			&srv.ID, &srv.Name, &srv.Role, &srv.Host, &srv.Port, &srv.Username,
			&hasPass,
			&srv.AuthType, &srv.HostKey, &srv.LastError,
			&srv.Country, &srv.CountryCode, &srv.Datacenter,
			&inst, &srv.CoreVersion, &srv.Status, &srv.CPU, &srv.RAM, &srv.Uptime,
			&srv.IPv4, &srv.IPv6, &srv.NetRx, &srv.NetTx, &srv.InstalledTools,
			&srv.AuthMode, &srv.AgentPort, &srv.PingMs, &srv.OutboundPingMs, &srv.ReversePingMs, &srv.LastSpeed, &useOB, &srv.CreatedAt,
		); err != nil {
			return nil, err
		}
		srv.HasPassword = hasPass == 1
		srv.CoreInstalled = inst == 1
		srv.UseOutbound = useOB == 1
		list = append(list, srv)
	}
	if list == nil {
		list = []Server{}
	}
	return list, nil
}

func (s *Store) GetServerWithSecret(id int64) (*Server, error) {
	var srv Server
	var encPass string
	var inst, useOB int
	err := s.db.QueryRow(`
		SELECT id, name, role, host, port, username, password_enc,
		       COALESCE(auth_type,'password'), COALESCE(host_key,''), COALESCE(last_error,''),
		       country, country_code, datacenter,
		       core_installed, core_version, status, cpu, ram, uptime,
		       COALESCE(ipv4,''), COALESCE(ipv6,''), COALESCE(net_rx,'0 B/s'), COALESCE(net_tx,'0 B/s'), COALESCE(installed_tools,''),
		       COALESCE(auth_mode,'ssh'), COALESCE(peer_code,''), COALESCE(agent_port,2054), COALESCE(ping_ms,'---'), COALESCE(outbound_ping_ms,''), COALESCE(reverse_ping_ms,''), COALESCE(last_speed,''), COALESCE(use_outbound,0), created_at
		FROM servers WHERE id = ?`, id).Scan(
		&srv.ID, &srv.Name, &srv.Role, &srv.Host, &srv.Port, &srv.Username, &encPass,
		&srv.AuthType, &srv.HostKey, &srv.LastError,
		&srv.Country, &srv.CountryCode, &srv.Datacenter,
		&inst, &srv.CoreVersion, &srv.Status, &srv.CPU, &srv.RAM, &srv.Uptime,
		&srv.IPv4, &srv.IPv6, &srv.NetRx, &srv.NetTx, &srv.InstalledTools,
		&srv.AuthMode, &srv.PeerCode, &srv.AgentPort, &srv.PingMs, &srv.OutboundPingMs, &srv.ReversePingMs, &srv.LastSpeed, &useOB, &srv.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	srv.CoreInstalled = inst == 1
	srv.UseOutbound = useOB == 1
	if encPass != "" {
		pass, err := s.Decrypt(encPass)
		if err == nil {
			srv.Password = pass
			srv.HasPassword = strings.TrimSpace(pass) != ""
		}
	}
	if strings.HasPrefix(srv.PeerCode, "enc:") {
		if dec, derr := s.Decrypt(strings.TrimPrefix(srv.PeerCode, "enc:")); derr == nil {
			srv.PeerCode = dec
		}
	}
	return &srv, nil
}

func (s *Store) UpdateServerRuntime(id int64, status, cpu, ram, uptime, ipv4, ipv6, netRx, netTx, tools, pingMs string, coreInstalled bool, coreVer, lastErr string) error {
	inst := 0
	if coreInstalled {
		inst = 1
	}
	_, err := s.db.Exec(`
		UPDATE servers SET status=?, cpu=?, ram=?, uptime=?, ipv4=?, ipv6=?, net_rx=?, net_tx=?, installed_tools=?, ping_ms=?, core_installed=?, core_version=?, last_error=?
		WHERE id=?`, status, cpu, ram, uptime, ipv4, ipv6, netRx, netTx, tools, pingMs, inst, coreVer, lastErr, id)
	return err
}

func (s *Store) UpdatePanelAddress(webPath string, port int, listenDomain string, strictDomain bool) error {
	webPath = strings.Trim(strings.TrimSpace(webPath), "/")
	listenDomain = strings.ToLower(strings.TrimSpace(listenDomain))
	if port < 1 || port > 65535 {
		return errors.New("invalid port number")
	}
	if err := s.setSetting("web_path", webPath); err != nil {
		return err
	}
	if err := s.setSetting("listen_domain", listenDomain); err != nil {
		return err
	}
	sd := "0"
	if strictDomain {
		sd = "1"
	}
	if err := s.setSetting("strict_domain", sd); err != nil {
		return err
	}
	return s.setSetting("panel_port", strconv.Itoa(port))
}

func (s *Store) SetListenDomain(domain string) error {
	return s.setSetting("listen_domain", strings.ToLower(strings.TrimSpace(domain)))
}

func (s *Store) GetDomainConfig() (domain string, strict bool) {
	return strings.ToLower(strings.TrimSpace(s.getSetting("listen_domain"))), s.getSetting("strict_domain") == "1"
}

func (s *Store) UpdateUsername(oldUser, newUser string) error {
	newUser = strings.TrimSpace(newUser)
	if len(newUser) < 3 || len(newUser) > 64 {
		return errors.New("username must be 3-64 characters")
	}
	_, err := s.db.Exec("UPDATE users SET username = ? WHERE username = ?", newUser, oldUser)
	return err
}

func (s *Store) Set2FA(enabled bool, secret string) error {
	val := "0"
	if enabled {
		val = "1"
	}
	if err := s.setSetting("twofa_enabled", val); err != nil {
		return err
	}
	if secret != "" {
		enc, err := s.Encrypt(secret)
		if err != nil {
			return err
		}
		return s.setSetting("twofa_secret", "enc:"+enc)
	}
	return nil
}

func (s *Store) DeleteServer(id int64) error {
	_, err := s.db.Exec("DELETE FROM servers WHERE id = ?", id)
	return err
}

func (s *Store) InvalidateSettingsCache() {
	s.settingsMu.Lock()
	s.settingsCache = nil
	s.settingsMu.Unlock()
}

func (s *Store) loadSettingsCacheLocked() {
	m := make(map[string]string, 32)
	rows, err := s.db.Query("SELECT key, value FROM settings")
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if rows.Scan(&k, &v) == nil {
			m[k] = v
		}
	}
	if rows.Err() == nil {
		s.settingsCache = m
	}
}

func (s *Store) getSetting(key string) string {
	s.settingsMu.RLock()
	if s.settingsCache != nil {
		v := s.settingsCache[key]
		s.settingsMu.RUnlock()
		return v
	}
	s.settingsMu.RUnlock()

	s.settingsMu.Lock()
	if s.settingsCache == nil {
		s.loadSettingsCacheLocked()
	}
	if s.settingsCache != nil {
		v := s.settingsCache[key]
		s.settingsMu.Unlock()
		return v
	}
	s.settingsMu.Unlock()

	var v string
	_ = s.db.QueryRow("SELECT value FROM settings WHERE key=?", key).Scan(&v)
	return v
}

func (s *Store) setSetting(key, value string) error {
	_, err := s.db.Exec("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", key, value)
	if err == nil {
		s.settingsMu.Lock()
		if s.settingsCache != nil {
			s.settingsCache[key] = value
		}
		s.settingsMu.Unlock()
	}
	return err
}

func (s *Store) GetSetting(key string) string {
	return s.getSetting(key)
}

func (s *Store) SetSetting(key, value string) error {
	return s.setSetting(key, value)
}

func (s *Store) GetSettings() Settings {
	st := Settings{
		GitHubRepoURL:   s.getSetting("github_repo_url"),
		IranMirrorURL:   s.getSetting("iran_mirror_url"),
		PanelGitHubURL:  s.getSetting("panel_github_url"),
		PanelMirrorURL:  s.getSetting("panel_mirror_url"),
		WebPath:         s.getSetting("web_path"),
		PanelPort:       s.getSetting("panel_port"),
		ServiceName:     s.getSetting("service_name"),
		AllowUnverified: s.getSetting("allow_unverified") == "1",
		BetaBuilds:      s.getSetting("beta_builds") == "1",
	}
	st.ProbeInterval, _ = strconv.Atoi(s.getSetting("probe_interval"))
	st.InstalledBetaBuild, _ = strconv.Atoi(s.getSetting("installed_beta_build"))
	if st.ServiceName == "" {
		st.ServiceName = "mcontrol-agent"
	}
	_ = s.db.QueryRow("SELECT username FROM users LIMIT 1").Scan(&st.Username)
	st.TwoFAEnabled = s.getSetting("twofa_enabled") == "1"
	raw2FA := s.getSetting("twofa_secret")
	if strings.HasPrefix(raw2FA, "enc:") {
		if dec, derr := s.Decrypt(strings.TrimPrefix(raw2FA, "enc:")); derr == nil {
			raw2FA = dec
		}
	}
	st.TwoFASecret = raw2FA
	st.DefaultSSHUser = s.getSetting("default_ssh_user")
	if st.DefaultSSHUser == "" {
		st.DefaultSSHUser = "root"
	}
	st.DefaultSSHPort, _ = strconv.Atoi(s.getSetting("default_ssh_port"))
	if st.DefaultSSHPort <= 0 {
		st.DefaultSSHPort = 22
	}
	if enc := s.getSetting("default_ssh_pass_enc"); enc != "" {
		st.HasDefaultPass = true
		if dec, err := s.Decrypt(enc); err == nil {
			st.DefaultSSHPass = dec
		}
	}
	st.SavedPorts = s.getSetting("saved_ports")
	st.PanelName = s.getSetting("panel_name")
	st.ListenDomain = s.getSetting("listen_domain")
	st.StrictDomain = s.getSetting("strict_domain") == "1"
	st.TenantsEnabled = s.getSetting("tenants_enabled") != "0"
	return st
}

// SaveSettings stores the editable settings. Empty URL values are ignored (kept as-is).
func (s *Store) SaveSettings(st Settings) error {
	urls := [][2]string{
		{"github_repo_url", st.GitHubRepoURL},
		{"iran_mirror_url", st.IranMirrorURL},
		{"panel_github_url", st.PanelGitHubURL},
		{"panel_mirror_url", st.PanelMirrorURL},
	}
	for _, kv := range urls {
		if kv[1] != "" {
			if err := s.setSetting(kv[0], kv[1]); err != nil {
				return err
			}
		}
	}
	if st.ServiceName != "" {
		if err := s.setSetting("service_name", st.ServiceName); err != nil {
			return err
		}
	}
	if err := s.setSetting("probe_interval", strconv.Itoa(st.ProbeInterval)); err != nil {
		return err
	}
	unv := "0"
	if st.AllowUnverified {
		unv = "1"
	}
	if err := s.setSetting("allow_unverified", unv); err != nil {
		return err
	}
	bb := "0"
	if st.BetaBuilds {
		bb = "1"
	}
	if err := s.setSetting("beta_builds", bb); err != nil {
		return err
	}
	te := "0"
	if st.TenantsEnabled {
		te = "1"
	}
	return s.setSetting("tenants_enabled", te)
}

func (s *Store) IsTenantsEnabled() bool {
	return s.getSetting("tenants_enabled") != "0"
}

func (s *Store) SetServerPeerMode(id int64, peerCode string, agentPort int) error {
	stored := peerCode
	if peerCode != "" {
		if enc, err := s.Encrypt(peerCode); err == nil {
			stored = "enc:" + enc
		}
	}
	// Preserve password_enc so editing the server later (e.g. changing IP with empty password) can reuse the previous SSH credential.
	_, err := s.db.Exec("UPDATE servers SET auth_mode='peer', peer_code=?, agent_port=?, core_installed=1 WHERE id=?", stored, agentPort, id)
	return err
}

func (s *Store) UpdateServerPing(id int64, pingMs string) error {
	_, err := s.db.Exec("UPDATE servers SET ping_ms=? WHERE id=?", pingMs, id)
	return err
}

func (s *Store) UpdateServerGeo(id int64, country, countryCode, datacenter string) error {
	_, err := s.db.Exec("UPDATE servers SET country=?, country_code=?, datacenter=? WHERE id=?", country, countryCode, datacenter, id)
	return err
}

func (s *Store) UpdateServerPings(id int64, pingMs, outboundPingMs, reversePingMs string) error {
	_, err := s.db.Exec("UPDATE servers SET ping_ms=?, outbound_ping_ms=?, reverse_ping_ms=? WHERE id=?", pingMs, outboundPingMs, reversePingMs, id)
	return err
}

func (s *Store) SetServerUseOutbound(id int64, use bool) error {
	v := 0
	if use {
		v = 1
	}
	_, err := s.db.Exec("UPDATE servers SET use_outbound=? WHERE id=?", v, id)
	return err
}

func (s *Store) SaveDefaults(user string, port int, pass string, clearPass bool, savedPorts string) error {
	user = strings.TrimSpace(user)
	if user == "" {
		user = "root"
	}
	if port < 1 || port > 65535 {
		port = 22
	}
	if err := s.setSetting("default_ssh_user", user); err != nil {
		return err
	}
	if err := s.setSetting("default_ssh_port", strconv.Itoa(port)); err != nil {
		return err
	}
	if clearPass {
		if err := s.setSetting("default_ssh_pass_enc", ""); err != nil {
			return err
		}
	} else if pass != "" {
		enc, err := s.Encrypt(pass)
		if err != nil {
			return err
		}
		if err := s.setSetting("default_ssh_pass_enc", enc); err != nil {
			return err
		}
	}
	return s.setSetting("saved_ports", savedPorts)
}

func (s *Store) SetServerSpeed(id int64, speedStr string) error {
	_, err := s.db.Exec("UPDATE servers SET last_speed=? WHERE id=?", speedStr, id)
	return err
}

func (s *Store) ListSSHProfiles() ([]SSHProfile, error) {
	rows, err := s.db.Query("SELECT id, name, username, port, created_at FROM ssh_profiles ORDER BY id DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []SSHProfile
	for rows.Next() {
		var p SSHProfile
		if err := rows.Scan(&p.ID, &p.Name, &p.Username, &p.Port, &p.CreatedAt); err != nil {
			return nil, err
		}
		list = append(list, p)
	}
	if list == nil {
		list = []SSHProfile{}
	}
	return list, nil
}

func (s *Store) GetSSHProfileWithSecret(id int64) (*SSHProfile, error) {
	var p SSHProfile
	var enc string
	err := s.db.QueryRow("SELECT id, name, username, password_enc, port, created_at FROM ssh_profiles WHERE id=?", id).Scan(&p.ID, &p.Name, &p.Username, &enc, &p.Port, &p.CreatedAt)
	if err != nil {
		return nil, err
	}
	if enc != "" {
		if dec, err := s.Decrypt(enc); err == nil {
			p.Password = dec
		}
	}
	return &p, nil
}

func (s *Store) AddSSHProfile(name, username, password string, port int) (int64, error) {
	enc, err := s.Encrypt(password)
	if err != nil {
		return 0, err
	}
	res, err := s.db.Exec("INSERT INTO ssh_profiles (name, username, password_enc, port, created_at) VALUES (?, ?, ?, ?, ?)", name, username, enc, port, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) DeleteSSHProfile(id int64) error {
	_, err := s.db.Exec("DELETE FROM ssh_profiles WHERE id=?", id)
	return err
}

func (s *Store) ListPortProfiles() ([]PortProfile, error) {
	rows, err := s.db.Query("SELECT id, name, ports, created_at FROM port_profiles ORDER BY id DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []PortProfile
	for rows.Next() {
		var p PortProfile
		if err := rows.Scan(&p.ID, &p.Name, &p.Ports, &p.CreatedAt); err != nil {
			return nil, err
		}
		list = append(list, p)
	}
	if list == nil {
		list = []PortProfile{}
	}
	return list, nil
}

func (s *Store) AddPortProfile(name, ports string) (int64, error) {
	res, err := s.db.Exec("INSERT INTO port_profiles (name, ports, created_at) VALUES (?, ?, ?)", name, ports, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) DeletePortProfile(id int64) error {
	_, err := s.db.Exec("DELETE FROM port_profiles WHERE id=?", id)
	return err
}

func (s *Store) DataDir() string {
	return filepath.Dir(s.dbPath)
}

func (s *Store) UpdateSSHProfile(id int64, name, username, password string, port int) error {
	if password != "" {
		enc, err := s.Encrypt(password)
		if err != nil {
			return err
		}
		_, err = s.db.Exec("UPDATE ssh_profiles SET name=?, username=?, password_enc=?, port=? WHERE id=?", name, username, enc, port, id)
		return err
	}
	_, err := s.db.Exec("UPDATE ssh_profiles SET name=?, username=?, port=? WHERE id=?", name, username, port, id)
	return err
}

func (s *Store) UpdatePortProfile(id int64, name, ports string) error {
	_, err := s.db.Exec("UPDATE port_profiles SET name=?, ports=? WHERE id=?", name, ports, id)
	return err
}

func (s *Store) SetPanelName(name string) error {
	return s.setSetting("panel_name", strings.TrimSpace(name))
}

func (s *Store) ListTunnels() ([]Tunnel, error) {
	rows, err := s.db.Query(`
		SELECT t.id, t.name, t.engine, t.transport, t.iran_server_id, t.foreign_server_id,
			COALESCE(si.name, 'Deleted'), COALESCE(si.host, ''), COALESCE(si.ipv6, ''),
			COALESCE(sf.name, 'Deleted'), COALESCE(sf.host, ''), COALESCE(sf.ipv6, ''),
			t.tunnel_port, t.token, t.ports, t.forwarder, t.subnet, t.vip_targets, t.lb_mode, COALESCE(t.extra_json,''), t.status, t.last_error, t.created_at
		FROM tunnels t
		LEFT JOIN servers si ON si.id = t.iran_server_id
		LEFT JOIN servers sf ON sf.id = t.foreign_server_id
		ORDER BY LOWER(t.name) ASC, t.id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Tunnel
	for rows.Next() {
		var t Tunnel
		if err := rows.Scan(&t.ID, &t.Name, &t.Engine, &t.Transport, &t.IranServerID, &t.ForeignServerID,
			&t.IranName, &t.IranHost, &t.IranIPv6, &t.ForeignName, &t.ForeignHost, &t.ForeignIPv6,
			&t.TunnelPort, &t.Token, &t.Ports, &t.Forwarder, &t.Subnet, &t.VIPTargets, &t.LBMode, &t.ExtraJSON, &t.Status, &t.LastError, &t.CreatedAt); err != nil {
			return nil, err
		}
		list = append(list, t)
	}
	if list == nil {
		list = []Tunnel{}
	}
	return list, nil
}

func (s *Store) GetTunnel(id int64) (*Tunnel, error) {
	var t Tunnel
	err := s.db.QueryRow(`
		SELECT t.id, t.name, t.engine, t.transport, t.iran_server_id, t.foreign_server_id,
			COALESCE(si.name, 'Deleted'), COALESCE(si.host, ''), COALESCE(si.ipv6, ''),
			COALESCE(sf.name, 'Deleted'), COALESCE(sf.host, ''), COALESCE(sf.ipv6, ''),
			t.tunnel_port, t.token, t.ports, t.forwarder, t.subnet, t.vip_targets, t.lb_mode, COALESCE(t.extra_json,''), t.status, t.last_error, t.created_at
		FROM tunnels t
		LEFT JOIN servers si ON si.id = t.iran_server_id
		LEFT JOIN servers sf ON sf.id = t.foreign_server_id
		WHERE t.id = ?`, id).Scan(&t.ID, &t.Name, &t.Engine, &t.Transport, &t.IranServerID, &t.ForeignServerID,
		&t.IranName, &t.IranHost, &t.IranIPv6, &t.ForeignName, &t.ForeignHost, &t.ForeignIPv6,
		&t.TunnelPort, &t.Token, &t.Ports, &t.Forwarder, &t.Subnet, &t.VIPTargets, &t.LBMode, &t.ExtraJSON, &t.Status, &t.LastError, &t.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *Store) AddTunnel(t *Tunnel) (int64, error) {
	res, err := s.db.Exec(`
		INSERT INTO tunnels (name, engine, transport, iran_server_id, foreign_server_id, tunnel_port, token, ports, forwarder, subnet, vip_targets, lb_mode, extra_json, status, last_error, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		t.Name, t.Engine, t.Transport, t.IranServerID, t.ForeignServerID, t.TunnelPort, t.Token, t.Ports, t.Forwarder, t.Subnet, t.VIPTargets, t.LBMode, t.ExtraJSON, t.Status, t.LastError, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) UpdateTunnelSubnet(id int64, subnet string) error {
	_, err := s.db.Exec("UPDATE tunnels SET subnet=? WHERE id=?", subnet, id)
	return err
}

func (s *Store) UpdateTunnelStatus(id int64, status, lastErr string) error {
	_, err := s.db.Exec("UPDATE tunnels SET status=?, last_error=? WHERE id=?", status, lastErr, id)
	return err
}

func (s *Store) DeleteTunnel(id int64) error {
	_, _ = s.db.Exec("DELETE FROM tunnel_traffic WHERE tunnel_id=?", id)
	_, err := s.db.Exec("DELETE FROM tunnels WHERE id=?", id)
	return err
}

type TunnelTraffic struct {
	TunnelID  int64
	AccRx     uint64
	AccTx     uint64
	LastRawRx uint64
	LastRawTx uint64
	Source    string
	UpdatedAt int64
}

func (s *Store) ListTunnelTraffic() map[int64]TunnelTraffic {
	out := map[int64]TunnelTraffic{}
	rows, err := s.db.Query("SELECT tunnel_id, acc_rx, acc_tx, last_raw_rx, last_raw_tx, source, updated_at FROM tunnel_traffic")
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var tt TunnelTraffic
		var accRx, accTx, rawRx, rawTx int64
		if err := rows.Scan(&tt.TunnelID, &accRx, &accTx, &rawRx, &rawTx, &tt.Source, &tt.UpdatedAt); err == nil {
			if accRx > 0 {
				tt.AccRx = uint64(accRx)
			}
			if accTx > 0 {
				tt.AccTx = uint64(accTx)
			}
			if rawRx > 0 {
				tt.LastRawRx = uint64(rawRx)
			}
			if rawTx > 0 {
				tt.LastRawTx = uint64(rawTx)
			}
			out[tt.TunnelID] = tt
		}
	}
	return out
}

func (s *Store) GetTunnelTraffic(tunnelID int64) (TunnelTraffic, bool) {
	var tt TunnelTraffic
	var accRx, accTx, rawRx, rawTx int64
	err := s.db.QueryRow(
		"SELECT tunnel_id, acc_rx, acc_tx, last_raw_rx, last_raw_tx, source, updated_at FROM tunnel_traffic WHERE tunnel_id=?",
		tunnelID,
	).Scan(&tt.TunnelID, &accRx, &accTx, &rawRx, &rawTx, &tt.Source, &tt.UpdatedAt)
	if err != nil {
		return tt, false
	}
	if accRx > 0 {
		tt.AccRx = uint64(accRx)
	}
	if accTx > 0 {
		tt.AccTx = uint64(accTx)
	}
	if rawRx > 0 {
		tt.LastRawRx = uint64(rawRx)
	}
	if rawTx > 0 {
		tt.LastRawTx = uint64(rawTx)
	}
	return tt, true
}

func (s *Store) UpsertTunnelTraffic(tt TunnelTraffic) error {
	now := tt.UpdatedAt
	if now <= 0 {
		now = time.Now().Unix()
	}
	_, err := s.db.Exec(
		`INSERT INTO tunnel_traffic (tunnel_id, acc_rx, acc_tx, last_raw_rx, last_raw_tx, source, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(tunnel_id) DO UPDATE SET
		   acc_rx=excluded.acc_rx,
		   acc_tx=excluded.acc_tx,
		   last_raw_rx=excluded.last_raw_rx,
		   last_raw_tx=excluded.last_raw_tx,
		   source=excluded.source,
		   updated_at=excluded.updated_at`,
		tt.TunnelID, int64(tt.AccRx), int64(tt.AccTx), int64(tt.LastRawRx), int64(tt.LastRawTx), tt.Source, now,
	)
	return err
}

func (s *Store) DeleteTunnelTraffic(tunnelID int64) error {
	_, err := s.db.Exec("DELETE FROM tunnel_traffic WHERE tunnel_id=?", tunnelID)
	return err
}

func (s *Store) DeleteTunnelsByServer(serverID int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	_, _ = tx.Exec("DELETE FROM tunnel_traffic WHERE tunnel_id IN (SELECT id FROM tunnels WHERE iran_server_id=? OR foreign_server_id=?)", serverID, serverID)
	if _, err := tx.Exec("DELETE FROM tunnels WHERE iran_server_id=? OR foreign_server_id=?", serverID, serverID); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (s *Store) AddBenchmarkRun(r *BenchmarkRun) (int64, error) {
	res, err := s.db.Exec(
		"INSERT INTO benchmark_runs (iran_name, foreign_name, profile, results_json, logs_text, created_at) VALUES (?, ?, ?, ?, ?, ?)",
		r.IranName, r.ForeignName, r.Profile, r.ResultsJSON, r.LogsText, time.Now().Unix(),
	)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err == nil {
		_, _ = s.db.Exec("DELETE FROM benchmark_runs WHERE id NOT IN (SELECT id FROM benchmark_runs ORDER BY id DESC LIMIT 100)")
	}
	return id, err
}

func (s *Store) ListBenchmarkRuns(limit int) ([]BenchmarkRun, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.Query(
		"SELECT id, iran_name, foreign_name, profile, results_json, logs_text, created_at FROM benchmark_runs ORDER BY id DESC LIMIT ?",
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []BenchmarkRun
	for rows.Next() {
		var r BenchmarkRun
		if err := rows.Scan(&r.ID, &r.IranName, &r.ForeignName, &r.Profile, &r.ResultsJSON, &r.LogsText, &r.CreatedAt); err != nil {
			return nil, err
		}
		list = append(list, r)
	}
	if list == nil {
		list = []BenchmarkRun{}
	}
	return list, nil
}

func (s *Store) ClearBenchmarkRuns() error {
	_, err := s.db.Exec("DELETE FROM benchmark_runs")
	return err
}

func (s *Store) SetInstalledBetaBuild(build int) error {
	return s.setSetting("installed_beta_build", strconv.Itoa(build))
}

func (s *Store) UpdateTunnelEngineTransport(id int64, engine, transport string) error {
	_, err := s.db.Exec("UPDATE tunnels SET engine = ?, transport = ? WHERE id = ?", engine, transport, id)
	return err
}

func (s *Store) UpdateTunnelFull(t *Tunnel) error {
	_, err := s.db.Exec(`
		UPDATE tunnels
		SET name = ?, iran_server_id = ?, foreign_server_id = ?, transport = ?, tunnel_port = ?, token = ?, ports = ?, lb_mode = ?, vip_targets = ?, extra_json = ?, status = ?
		WHERE id = ?`,
		t.Name, t.IranServerID, t.ForeignServerID, t.Transport, t.TunnelPort, t.Token, t.Ports, t.LBMode, t.VIPTargets, t.ExtraJSON, t.Status, t.ID)
	return err
}

func (s *Store) UpdateServerCredentials(id int64, username string, port int, password string) error {
	enc, err := s.Encrypt(password)
	if err != nil {
		return err
	}
	if port <= 0 {
		port = 22
	}
	if strings.TrimSpace(username) == "" {
		username = "root"
	}
	_, err = s.db.Exec("UPDATE servers SET username = ?, port = ?, password_enc = ?, auth_type = 'password' WHERE id = ?",
		strings.TrimSpace(username), port, enc, id)
	return err
}
