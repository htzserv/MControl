package db

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestVerifyKeyMatchesDB(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := st.AddServer(&Server{
		Name: "IR-1", Role: "iran", Host: "1.2.3.4", Port: 22, Username: "root",
		Password: "SuperSecretSSHPassword!", AuthType: "password",
	}); err != nil {
		t.Fatalf("AddServer: %v", err)
	}
	snap := filepath.Join(t.TempDir(), "snap.db")
	if err := st.Snapshot(snap); err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	validKey, err := os.ReadFile(st.KeyPath())
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	st.Close()

	if err := VerifyKeyMatchesDB(snap, validKey); err != nil {
		t.Fatalf("VerifyKeyMatchesDB(validKey) failed: %v", err)
	}
	wrongKey := make([]byte, 32)
	for i := range wrongKey {
		wrongKey[i] = byte(i + 7)
	}
	if err := VerifyKeyMatchesDB(snap, wrongKey); err == nil {
		t.Fatalf("expected VerifyKeyMatchesDB(wrongKey) to fail")
	}
	if err := VerifyKeyMatchesDB(snap, []byte("short")); err == nil {
		t.Fatalf("expected VerifyKeyMatchesDB(short) to fail")
	}
}

func TestReplaceFilesLicensePreservationAndMigrationGrace(t *testing.T) {
	// Source server A with admin, server secret, and a cloned license
	dirA := t.TempDir()
	stA, err := Open(dirA)
	if err != nil {
		t.Fatalf("Open A: %v", err)
	}
	if err := stA.CompleteSetup("admin", "AdminPass123!", "panel", 2053); err != nil {
		t.Fatalf("CompleteSetup A: %v", err)
	}
	srvID, err := stA.AddServer(&Server{
		Name: "DE-1", Role: "foreign", Host: "5.6.7.8", Port: 22, Username: "root",
		Password: "SourceServerSecret!", AuthType: "password",
	})
	if err != nil {
		t.Fatalf("AddServer A: %v", err)
	}
	if err := stA.SetServerPeerMode(srvID, "peer-secret-code-123", 2054); err != nil {
		t.Fatalf("SetServerPeerMode: %v", err)
	}
	clonedCfgEnc, err := stA.Encrypt(`{"key":"CLONED-KEY-FROM-A"}`)
	if err != nil {
		t.Fatalf("Encrypt cloned license: %v", err)
	}
	_ = stA.SetSetting("license_cfg_v2_enc", clonedCfgEnc)
	_ = stA.SetSetting("license_lease_v2_env", "CLONED-LEASE-A")

	snapA := filepath.Join(t.TempDir(), "snapA.db")
	if err := stA.Snapshot(snapA); err != nil {
		t.Fatalf("Snapshot A: %v", err)
	}
	keyA, err := os.ReadFile(stA.KeyPath())
	if err != nil {
		t.Fatalf("read keyA: %v", err)
	}
	stA.Close()

	// Case 1: Same-server restore onto server B that already has its OWN license (different key!)
	dirB := t.TempDir()
	stB, err := Open(dirB)
	if err != nil {
		t.Fatalf("Open B: %v", err)
	}
	ownCfgEnc, err := stB.Encrypt(`{"key":"OWN-LIVE-SERVER-KEY"}`)
	if err != nil {
		t.Fatalf("Encrypt own license: %v", err)
	}
	_ = stB.SetSetting("license_cfg_v2_enc", ownCfgEnc)
	_ = stB.SetSetting("license_lease_v2_env", "OWN-LIVE-LEASE")

	copySnap1 := filepath.Join(dirB, "restore1.tmp")
	rawSnap, _ := os.ReadFile(snapA)
	_ = os.WriteFile(copySnap1, rawSnap, 0600)
	if err := stB.ReplaceFiles(copySnap1, keyA); err != nil {
		t.Fatalf("ReplaceFiles B: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dirB, "mcontrol.db.bak")); err != nil {
		t.Fatalf("expected WAL-safe mcontrol.db.bak: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dirB, ".secret.key.bak")); err != nil {
		t.Fatalf("expected .secret.key.bak: %v", err)
	}

	stB2, err := Open(dirB)
	if err != nil {
		t.Fatalf("Reopen B: %v", err)
	}
	defer stB2.Close()

	gotSrv, err := stB2.GetServerWithSecret(srvID)
	if err != nil || gotSrv.Password != "SourceServerSecret!" || gotSrv.PeerCode != "peer-secret-code-123" {
		t.Fatalf("restored server secret mismatch: %+v err=%v", gotSrv, err)
	}
	gotLicPlain, err := stB2.Decrypt(stB2.GetSetting("license_cfg_v2_enc"))
	if err != nil || gotLicPlain != `{"key":"OWN-LIVE-SERVER-KEY"}` {
		t.Fatalf("same-server own license not preserved/re-encrypted: plain=%q err=%v", gotLicPlain, err)
	}
	if gotLease := stB2.GetSetting("license_lease_v2_env"); gotLease != "OWN-LIVE-LEASE" {
		t.Fatalf("same-server own lease not preserved: %q", gotLease)
	}
	if stB2.GetSetting("post_restore_sync_agents") != "1" {
		t.Fatalf("expected post_restore_sync_agents=1")
	}
	graceUntil, _ := strconv.ParseInt(stB2.GetSetting("license_restore_grace_until"), 10, 64)
	if graceUntil < time.Now().Unix()+20*3600 {
		t.Fatalf("expected ~24h license_restore_grace_until, got %d", graceUntil)
	}

	// Case 2: Brand-new server C (no existing license) -> cloned license from A MUST be stripped, grace MUST be set!
	dirC := t.TempDir()
	stC, err := Open(dirC)
	if err != nil {
		t.Fatalf("Open C: %v", err)
	}
	copySnap2 := filepath.Join(dirC, "restore2.tmp")
	_ = os.WriteFile(copySnap2, rawSnap, 0600)
	if err := stC.ReplaceFiles(copySnap2, keyA); err != nil {
		t.Fatalf("ReplaceFiles C: %v", err)
	}
	stC2, err := Open(dirC)
	if err != nil {
		t.Fatalf("Reopen C: %v", err)
	}
	defer stC2.Close()

	if stC2.GetSetting("license_cfg_v2_enc") != "" || stC2.GetSetting("license_lease_v2_env") != "" {
		t.Fatalf("cloned license leaked onto new server C!")
	}
	graceC, _ := strconv.ParseInt(stC2.GetSetting("license_restore_grace_until"), 10, 64)
	if graceC < time.Now().Unix()+20*3600 {
		t.Fatalf("expected ~24h grace window on new server C, got %d", graceC)
	}
}

func TestSelectiveRestoreCrossKeyAndSettingKeys(t *testing.T) {
	dirSrc := t.TempDir()
	stSrc, err := Open(dirSrc)
	if err != nil {
		t.Fatalf("Open src: %v", err)
	}
	srvID, err := stSrc.AddServer(&Server{
		Name: "Edge-1", Role: "iran", Host: "10.0.0.1", Port: 22, Username: "root",
		Password: "EdgeSecretPassword!", AuthType: "password",
	})
	if err != nil {
		t.Fatalf("AddServer src: %v", err)
	}
	_ = stSrc.SetServerPeerMode(srvID, "edge-peer-999", 2054)
	profID, err := stSrc.AddSSHProfile("ProdKey", "ubuntu", "ProfileSecret!", 2222)
	if err != nil {
		t.Fatalf("AddSSHProfile: %v", err)
	}
	_, err = stSrc.AddTunnel(&Tunnel{
		Name: "T1", Engine: "rathole", Transport: "tcp", IranServerID: srvID, ForeignServerID: srvID,
		TunnelPort: 443, Token: "tun-tok", Ports: "8443", Status: "running",
	})
	if err != nil {
		t.Fatalf("AddTunnel: %v", err)
	}
	_, err = stSrc.AddMonitor(&Monitor{
		Name: "SiteCheck", Type: "http", Target: "https://example.com", IntervalSec: 60, TimeoutSec: 10, Enabled: true,
	})
	if err != nil {
		t.Fatalf("AddMonitor: %v", err)
	}
	_ = stSrc.SetSetting("server_tags_json", `{"1":["prod"]}`)
	_ = stSrc.SetSetting("server_quotas_json", `{"1":{"limit_gb":500}}`)
	_ = stSrc.SetSetting("term_host_keys_json", `{"1":"SHA256:abc"}`)
	_ = stSrc.SetSetting("sb_push_1", `{"dst":"/root/cer"}`)
	_ = stSrc.SetSetting("svc_watch_1", `["xray"]`)
	_ = stSrc.SetSetting("ui_order_servers", `[1]`)
	_ = stSrc.SetSetting("ui_order_tunnels", `[1]`)
	_ = stSrc.SetSetting("ui_public_theme_json", `{"accent":"#00ffaa"}`)
	tgEnc, _ := stSrc.Encrypt(`{"bot_token":"tg-secret-123"}`)
	_ = stSrc.SetSetting("telegram_cfg_enc", tgEnc)

	snapSrc := filepath.Join(t.TempDir(), "src.db")
	if err := stSrc.Snapshot(snapSrc); err != nil {
		t.Fatalf("Snapshot src: %v", err)
	}
	keySrc, _ := os.ReadFile(stSrc.KeyPath())
	stSrc.Close()

	// Target server has its OWN different .secret.key and existing license
	dirDst := t.TempDir()
	stDst, err := Open(dirDst)
	if err != nil {
		t.Fatalf("Open dst: %v", err)
	}
	defer stDst.Close()
	_ = stDst.SetSetting("license_restore_grace_until", "9999999999")

	// Reject mismatched key before modifying live DB
	badKey := make([]byte, 32)
	if _, err := stDst.SelectiveRestore(snapSrc, badKey, map[string]bool{"servers": true}); err == nil {
		t.Fatalf("expected SelectiveRestore with wrong key to fail")
	}

	secs := map[string]bool{"servers": true, "tunnels": true, "monitors": true, "settings": true}
	restored, err := stDst.SelectiveRestore(snapSrc, keySrc, secs)
	if err != nil {
		t.Fatalf("SelectiveRestore failed: %v", err)
	}
	if len(restored) != 4 {
		t.Fatalf("expected 4 restored sections, got %v", restored)
	}

	// Verify secrets re-encrypted cleanly under destination key
	srvDst, err := stDst.GetServerWithSecret(srvID)
	if err != nil || srvDst.Password != "EdgeSecretPassword!" || srvDst.PeerCode != "edge-peer-999" {
		t.Fatalf("destination server secret mismatch: %+v err=%v", srvDst, err)
	}
	profDst, err := stDst.GetSSHProfileWithSecret(profID)
	if err != nil || profDst.Password != "ProfileSecret!" {
		t.Fatalf("destination ssh profile secret mismatch: %+v err=%v", profDst, err)
	}
	tgPlain, err := stDst.Decrypt(stDst.GetSetting("telegram_cfg_enc"))
	if err != nil || tgPlain != `{"bot_token":"tg-secret-123"}` {
		t.Fatalf("destination telegram_cfg_enc mismatch: %q err=%v", tgPlain, err)
	}

	// Verify previously-missed setting keys were restored
	for k, want := range map[string]string{
		"server_tags_json":     `{"1":["prod"]}`,
		"server_quotas_json":   `{"1":{"limit_gb":500}}`,
		"term_host_keys_json":  `{"1":"SHA256:abc"}`,
		"sb_push_1":            `{"dst":"/root/cer"}`,
		"svc_watch_1":          `["xray"]`,
		"ui_order_servers":     `[1]`,
		"ui_order_tunnels":     `[1]`,
		"ui_public_theme_json": `{"accent":"#00ffaa"}`,
	} {
		if got := stDst.GetSetting(k); got != want {
			t.Fatalf("setting %q = %q, want %q", k, got, want)
		}
	}
	// Verify device-bound grace key was not clobbered by settings restore
	if got := stDst.GetSetting("license_restore_grace_until"); got != "9999999999" {
		t.Fatalf("license_restore_grace_until clobbered: %q", got)
	}
}
