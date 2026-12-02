package db

import (
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"encoding/base64"
	"fmt"
	"strings"
)

func decryptWithKey(key []byte, encoded string) (string, error) {
	if len(key) < 32 || encoded == "" {
		return "", fmt.Errorf("invalid key or empty ciphertext")
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key[:32])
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

// PruneSnapshotForSections opens a temporary snapshot SQLite file and deletes
// rows from tables that do NOT belong to the requested backup sections.
func PruneSnapshotForSections(snapPath string, secs map[string]bool) error {
	tmp, err := sql.Open("sqlite", snapPath)
	if err != nil {
		return err
	}
	defer tmp.Close()

	// Always remove users table from partial backups for safety
	_, _ = tmp.Exec(`DELETE FROM users`)
	_, _ = tmp.Exec(`DELETE FROM metrics_history`)

	if !secs["servers"] {
		_, _ = tmp.Exec(`DELETE FROM servers`)
		_, _ = tmp.Exec(`DELETE FROM ssh_profiles`)
	}
	if !secs["tunnels"] {
		_, _ = tmp.Exec(`DELETE FROM tunnels`)
		_, _ = tmp.Exec(`DELETE FROM port_profiles`)
		_, _ = tmp.Exec(`DELETE FROM benchmark_runs`)
	}
	if !secs["monitors"] {
		_, _ = tmp.Exec(`DELETE FROM monitors`)
		_, _ = tmp.Exec(`DELETE FROM monitor_beats`)
		_, _ = tmp.Exec(`DELETE FROM monitor_incidents`)
	}
	if !secs["settings"] {
		if secs["servers"] {
			_, _ = tmp.Exec(`DELETE FROM settings WHERE key != 'ui_server_groups_json'`)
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

	needReencrypt := len(srcKey) >= 32 && string(srcKey[:32]) != string(s.encKey)

	copyTable := func(tx *sql.Tx, table string) error {
		// Check table exists in source DB
		var name string
		if err := src.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name); err != nil {
			return nil
		}
		// Intersect source columns and destination columns so schema upgrades stay compatible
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
			// Re-encrypt *_enc columns if migrating from another master key
			if needReencrypt {
				for i, c := range cols {
					if strings.HasSuffix(c, "_enc") {
						if str, ok := vals[i].(string); ok && str != "" {
							if plain, derr := decryptWithKey(srcKey, str); derr == nil {
								if reenc, eerr := s.Encrypt(plain); eerr == nil {
									vals[i] = reenc
								}
							}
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

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	restored := []string{}

	if secs["servers"] {
		if err := copyTable(tx, "servers"); err != nil {
			return nil, fmt.Errorf("restore servers: %w", err)
		}
		if err := copyTable(tx, "ssh_profiles"); err != nil {
			return nil, fmt.Errorf("restore ssh_profiles: %w", err)
		}
		// Also restore custom server flag-dock groups alongside servers
		var grpVal string
		if err := src.QueryRow(`SELECT value FROM settings WHERE key='ui_server_groups_json'`).Scan(&grpVal); err == nil && grpVal != "" {
			_, _ = tx.Exec(`INSERT OR REPLACE INTO settings (key, value) VALUES ('ui_server_groups_json', ?)`, grpVal)
		}
		restored = append(restored, "servers")
	}

	if secs["tunnels"] {
		if err := copyTable(tx, "tunnels"); err != nil {
			return nil, fmt.Errorf("restore tunnels: %w", err)
		}
		if err := copyTable(tx, "port_profiles"); err != nil {
			return nil, fmt.Errorf("restore port_profiles: %w", err)
		}
		_ = copyTable(tx, "benchmark_runs")
		restored = append(restored, "tunnels")
	}

	if secs["monitors"] {
		if err := copyTable(tx, "monitors"); err != nil {
			return nil, fmt.Errorf("restore monitors: %w", err)
		}
		_ = copyTable(tx, "monitor_beats")
		_ = copyTable(tx, "monitor_incidents")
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
				if needReencrypt && v != "" {
					if plain, derr := decryptWithKey(srcKey, v); derr == nil {
						if reenc, eerr := s.Encrypt(plain); eerr == nil {
							v = reenc
						}
					}
				}
				if _, err := tx.Exec(`INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)`, k, v); err != nil {
					rows.Close()
					return nil, fmt.Errorf("restore setting %s: %w", k, err)
				}
			}
			rows.Close()
			restored = append(restored, "settings")
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return restored, nil
}
