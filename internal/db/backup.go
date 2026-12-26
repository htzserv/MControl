package db

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"fmt"
	"strings"
)

func decryptWithRawKey32(key32 []byte, encoded string) (string, error) {
	if len(key32) < 32 || encoded == "" {
		return "", fmt.Errorf("invalid key or empty ciphertext")
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key32[:32])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	ns := gcm.NonceSize()
	if len(raw) < ns+gcm.Overhead() {
		return "", fmt.Errorf("ciphertext too short")
	}
	pt, err := gcm.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// decryptWithKey derives the exact SHA-256 AES key used by Store.Open() from raw .secret.key bytes,
// falling back to raw key[:32] for legacy compatibility.
func decryptWithKey(key []byte, encoded string) (string, error) {
	if len(key) < 32 || encoded == "" {
		return "", fmt.Errorf("invalid key or empty ciphertext")
	}
	derived := sha256.Sum256(key)
	if pt, err := decryptWithRawKey32(derived[:], encoded); err == nil {
		return pt, nil
	}
	return decryptWithRawKey32(key[:32], encoded)
}

// PruneSnapshotForSections opens a temporary snapshot SQLite file and deletes
// rows from tables that do NOT belong to the requested backup sections.
func PruneSnapshotForSections(snapPath string, secs map[string]bool) error {
	tmp, err := sql.Open("sqlite", snapPath)
	if err != nil {
		return err
	}
	defer tmp.Close()
	tmp.SetMaxOpenConns(1)
	_, _ = tmp.Exec("PRAGMA busy_timeout=5000;")

	_, _ = tmp.Exec(`DELETE FROM metrics_history`)

	if !secs["settings"] {
		_, _ = tmp.Exec(`DELETE FROM users`)
	}
	if !secs["servers"] {
		_, _ = tmp.Exec(`DELETE FROM servers`)
		_, _ = tmp.Exec(`DELETE FROM ssh_profiles`)
	}
	if !secs["tunnels"] {
		_, _ = tmp.Exec(`DELETE FROM tunnels`)
		_, _ = tmp.Exec(`DELETE FROM tunnel_traffic`)
		_, _ = tmp.Exec(`DELETE FROM port_profiles`)
		_, _ = tmp.Exec(`DELETE FROM benchmark_runs`)
	}
	if !secs["monitors"] {
		_, _ = tmp.Exec(`DELETE FROM monitors`)
		_, _ = tmp.Exec(`DELETE FROM monitor_beats`)
		_, _ = tmp.Exec(`DELETE FROM monitor_incidents`)
	}
	if !secs["settings"] {
		var keepKeys []string
		if secs["servers"] {
			keepKeys = append(keepKeys, "'ui_server_groups_json'", "'term_custom_hosts'", "'agent_cert_pins_json'")
		}
		if secs["tunnels"] {
			keepKeys = append(keepKeys, "'smart_autofailover_json'", "'tunnel_healer_cfg'", "'tunnel_healer_log'")
		}
		if secs["monitors"] {
			keepKeys = append(keepKeys, "'uptime_notify_cfg_enc'", "'uptime_notify_cfg'")
		}
		if len(keepKeys) > 0 {
			_, _ = tmp.Exec(`DELETE FROM settings WHERE key NOT IN (` + strings.Join(keepKeys, ",") + `)`)
		} else {
			_, _ = tmp.Exec(`DELETE FROM settings`)
		}
	} else {
		_, _ = tmp.Exec(`DELETE FROM settings WHERE key IN ('setup_done','license_cfg_v2_enc','license_lease_v2_env','license_cut_active_tuns','license_cfg_enc','license_lease_env','license_installed_at')`)
	}
	_, _ = tmp.Exec(`VACUUM`)
	return nil
}

// SelectiveRestore replaces only the requested sections (servers, tunnels, monitors, settings)
// from a backup SQLite snapshot into the live database, re-encrypting any AES-GCM fields
// when srcKey differs from the current master key.
func (s *Store) SelectiveRestore(srcDBPath string, srcKey []byte, secs map[string]bool) ([]string, error) {
	src, err := sql.Open("sqlite", srcDBPath)
	if err != nil {
		return nil, fmt.Errorf("open backup db: %w", err)
	}
	defer src.Close()

	needReencrypt := false
	if len(srcKey) >= 32 {
		srcHash := sha256.Sum256(srcKey)
		needReencrypt = string(srcHash[:]) != string(s.encKey)
	}

	reencryptVal := func(v string) string {
		if !needReencrypt || v == "" {
			return v
		}
		if strings.HasPrefix(v, "enc:") {
			if plain, derr := decryptWithKey(srcKey, strings.TrimPrefix(v, "enc:")); derr == nil {
				if reenc, eerr := s.Encrypt(plain); eerr == nil {
					return "enc:" + reenc
				}
			}
			return v
		}
		if plain, derr := decryptWithKey(srcKey, v); derr == nil {
			if reenc, eerr := s.Encrypt(plain); eerr == nil {
				return reenc
			}
		}
		return v
	}

	copyTable := func(tx *sql.Tx, table string, skipIfEmpty bool) error {
		var name string
		if err := src.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name); err != nil {
			return nil
		}
		if skipIfEmpty {
			var cnt int
			if err := src.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&cnt); err != nil || cnt == 0 {
				return nil
			}
		}
		srcCols := map[string]bool{}
		rows, err := src.Query(`PRAGMA table_info(` + table + `)`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var cid int
			var cname, ctype string
			var notnull, pk int
			var dflt any
			if err := rows.Scan(&cid, &cname, &ctype, &notnull, &dflt, &pk); err == nil {
				srcCols[cname] = true
			}
		}
		rows.Close()

		var cols []string
		dRows, err := tx.Query(`PRAGMA table_info(` + table + `)`)
		if err != nil {
			return err
		}
		for dRows.Next() {
			var cid int
			var cname, ctype string
			var notnull, pk int
			var dflt any
			if err := dRows.Scan(&cid, &cname, &ctype, &notnull, &dflt, &pk); err == nil {
				if srcCols[cname] {
					cols = append(cols, cname)
				}
			}
		}
		dRows.Close()
		if len(cols) == 0 {
			return nil
		}

		if _, err := tx.Exec(`DELETE FROM ` + table); err != nil {
			return err
		}

		colList := strings.Join(cols, ", ")
		qMarks := make([]string, len(cols))
		for i := range qMarks {
			qMarks[i] = "?"
		}
		insSQL := fmt.Sprintf("INSERT OR REPLACE INTO %s (%s) VALUES (%s)", table, colList, strings.Join(qMarks, ", "))
		stmt, err := tx.Prepare(insSQL)
		if err != nil {
			return err
		}
		defer stmt.Close()

		sRows, err := src.Query(`SELECT ` + colList + ` FROM ` + table)
		if err != nil {
			return err
		}
		defer sRows.Close()

		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}

		for sRows.Next() {
			if err := sRows.Scan(ptrs...); err != nil {
				return err
			}
			if needReencrypt {
				for i, c := range cols {
					if strings.HasSuffix(c, "_enc") || c == "peer_code" {
						if str, ok := vals[i].(string); ok && str != "" {
							vals[i] = reencryptVal(str)
						}
					}
				}
			}
			if _, err := stmt.Exec(vals...); err != nil {
				return err
			}
		}
		return sRows.Err()
	}

	copySettingKey := func(tx *sql.Tx, key string) {
		var val string
		if err := src.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&val); err == nil && val != "" {
			val = reencryptVal(val)
			_, _ = tx.Exec(`INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)`, key, val)
		}
	}

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	restored := []string{}

	if secs["servers"] {
		if err := copyTable(tx, "servers", false); err != nil {
			return nil, fmt.Errorf("restore servers: %w", err)
		}
		if err := copyTable(tx, "ssh_profiles", false); err != nil {
			return nil, fmt.Errorf("restore ssh_profiles: %w", err)
		}
		copySettingKey(tx, "ui_server_groups_json")
		copySettingKey(tx, "term_custom_hosts")
		copySettingKey(tx, "agent_cert_pins_json")
		restored = append(restored, "servers")
	}

	if secs["tunnels"] {
		if err := copyTable(tx, "tunnels", false); err != nil {
			return nil, fmt.Errorf("restore tunnels: %w", err)
		}
		_ = copyTable(tx, "tunnel_traffic", false)
		if err := copyTable(tx, "port_profiles", false); err != nil {
			return nil, fmt.Errorf("restore port_profiles: %w", err)
		}
		_ = copyTable(tx, "benchmark_runs", false)
		copySettingKey(tx, "smart_autofailover_json")
		copySettingKey(tx, "tunnel_healer_cfg")
		copySettingKey(tx, "tunnel_healer_log")
		restored = append(restored, "tunnels")
	}

	if secs["monitors"] {
		if err := copyTable(tx, "monitors", false); err != nil {
			return nil, fmt.Errorf("restore monitors: %w", err)
		}
		_ = copyTable(tx, "monitor_beats", false)
		_ = copyTable(tx, "monitor_incidents", false)
		copySettingKey(tx, "uptime_notify_cfg_enc")
		copySettingKey(tx, "uptime_notify_cfg")
		restored = append(restored, "monitors")
	}

	if secs["settings"] {
		var tblName string
		if err := src.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='settings'`).Scan(&tblName); err == nil {
			rows, err := src.Query(`SELECT key, value FROM settings`)
			if err != nil {
				return nil, fmt.Errorf("read backup settings: %w", err)
			}
			skipKeys := map[string]bool{
				"setup_done":              true,
				"license_cfg_v2_enc":      true,
				"license_lease_v2_env":    true,
				"license_cut_active_tuns": true,
				"license_cfg_enc":         true,
				"license_lease_env":       true,
				"license_installed_at":    true,
			}
			for rows.Next() {
				var k, v string
				if err := rows.Scan(&k, &v); err != nil {
					continue
				}
				if skipKeys[k] {
					continue
				}
				v = reencryptVal(v)
				if _, err := tx.Exec(`INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)`, k, v); err != nil {
					rows.Close()
					return nil, fmt.Errorf("restore setting %s: %w", k, err)
				}
			}
			rows.Close()
			// Also restore panel login users if present in backup (skipIfEmpty=true so we never lock out admin)
			_ = copyTable(tx, "users", true)
			restored = append(restored, "settings")
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	s.InvalidateSettingsCache()
	return restored, nil
}

// BackupDBSummary contains verified integrity & inventory metadata extracted directly from a SQLite backup.
type BackupDBSummary struct {
	IntegrityOK   bool   `json:"integrity_ok"`
	Servers       int    `json:"servers"`
	Tunnels       int    `json:"tunnels"`
	Monitors      int    `json:"monitors"`
	SSHProfiles   int    `json:"ssh_profiles"`
	PortProfiles  int    `json:"port_profiles"`
	Users         int    `json:"users"`
	PanelName     string `json:"panel_name,omitempty"`
	PanelPort     string `json:"panel_port,omitempty"`
	WebPath       string `json:"web_path,omitempty"`
	ListenDomain  string `json:"listen_domain,omitempty"`
	StrictDomain  bool   `json:"strict_domain,omitempty"`
	HasOutbound   bool   `json:"has_outbound,omitempty"`
	HasTelegram   bool   `json:"has_telegram,omitempty"`
}

// SnapshotFile creates a clean, WAL-free SQLite snapshot of any SQLite database file using VACUUM INTO.
func SnapshotFile(srcDBPath, dstDBPath string) error {
	src, err := sql.Open("sqlite", srcDBPath)
	if err != nil {
		return err
	}
	defer src.Close()
	src.SetMaxOpenConns(1)
	_, _ = src.Exec("PRAGMA busy_timeout=5000;")
	q := "VACUUM INTO '" + strings.ReplaceAll(dstDBPath, "'", "''") + "'"
	_, err = src.Exec(q)
	return err
}

// InspectSQLiteBackup runs PRAGMA quick_check and reads exact table counts and panel endpoint settings.
func InspectSQLiteBackup(dbPath string) (BackupDBSummary, error) {
	var out BackupDBSummary
	conn, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return out, fmt.Errorf("open sqlite backup: %w", err)
	}
	defer conn.Close()
	conn.SetMaxOpenConns(1)
	_, _ = conn.Exec("PRAGMA busy_timeout=5000;")

	var qc string
	if err := conn.QueryRow("PRAGMA quick_check").Scan(&qc); err != nil {
		return out, fmt.Errorf("sqlite integrity check failed: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(qc), "ok") {
		return out, fmt.Errorf("corrupt sqlite database: %s", qc)
	}
	out.IntegrityOK = true

	countTbl := func(tbl string) int {
		var c int
		_ = conn.QueryRow("SELECT COUNT(*) FROM " + tbl).Scan(&c)
		return c
	}
	out.Servers = countTbl("servers")
	out.Tunnels = countTbl("tunnels")
	out.Monitors = countTbl("monitors")
	out.SSHProfiles = countTbl("ssh_profiles")
	out.PortProfiles = countTbl("port_profiles")
	out.Users = countTbl("users")

	getSet := func(k string) string {
		var v string
		_ = conn.QueryRow("SELECT value FROM settings WHERE key=?", k).Scan(&v)
		return strings.TrimSpace(v)
	}
	out.PanelName = getSet("panel_name")
	out.PanelPort = getSet("panel_port")
	out.WebPath = strings.Trim(getSet("web_path"), "/")
	out.ListenDomain = strings.ToLower(getSet("listen_domain"))
	out.StrictDomain = getSet("strict_domain") == "1"
	if ob := getSet("master_outbound_json"); ob != "" && strings.Contains(ob, `"enabled":true`) {
		out.HasOutbound = true
	}
	if tg := getSet("telegram_bot_json"); tg != "" && strings.Contains(tg, `"enabled":true`) {
		out.HasTelegram = true
	}
	return out, nil
}
