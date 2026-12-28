package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/htzserv/MControl/internal/db"
)

func makeTestSelfSignedPEM(t *testing.T) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "panel.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"panel.example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func TestFullBackupAndCLIRestoreEndToEnd(t *testing.T) {
	dir1 := t.TempDir()
	st1, err := db.Open(dir1)
	if err != nil {
		t.Fatalf("Open dir1: %v", err)
	}
	if err := st1.CompleteSetup("superadmin", "SuperPass123!", "secretpath", 2443); err != nil {
		t.Fatalf("CompleteSetup: %v", err)
	}
	_ = st1.UpdatePanelAddress("secretpath", 2443, "panel.example.com", true)
	srvID, err := st1.AddServer(&db.Server{
		Name: "IR-Main", Role: "iran", Host: "198.51.100.10", Port: 22, Username: "root",
		Password: "TopSecretSSHPassword!", AuthType: "password",
	})
	if err != nil {
		t.Fatalf("AddServer: %v", err)
	}

	certPEM, keyPEM := makeTestSelfSignedPEM(t)
	_ = os.WriteFile(filepath.Join(dir1, "tls.crt"), certPEM, 0600)
	_ = os.WriteFile(filepath.Join(dir1, "tls.key"), keyPEM, 0600)

	h1 := New(st1, "2443")
	defer h1.Stop()

	// Seed Storage Box cert + file
	if _, err := h1.exportCertToStorageBox("panel.example.com", certPEM, keyPEM); err != nil {
		t.Fatalf("exportCertToStorageBox: %v", err)
	}
	// Seed SaaS tenant DB + key
	tDir := filepath.Join(dir1, "tenants", "u_1")
	stT, err := db.Open(tDir)
	if err != nil {
		t.Fatalf("Open tenant u_1: %v", err)
	}
	_, _ = stT.AddServer(&db.Server{Name: "TenantSrv", Role: "foreign", Host: "203.0.113.5", Port: 22, Username: "root", Password: "TenantPassword!", AuthType: "password"})
	stT.Close()

	// Verify masterBaseURL prefers ListenDomain
	if gotURL := h1.masterBaseURL(); gotURL != "https://panel.example.com:2443" {
		t.Fatalf("masterBaseURL = %q, want https://panel.example.com:2443", gotURL)
	}

	// Write full backup archive via CLI backup path
	bakFile := filepath.Join(t.TempDir(), "full.zip")
	writtenPath, err := h1.WriteCLIBackup(bakFile)
	if err != nil {
		t.Fatalf("WriteCLIBackup: %v", err)
	}

	// Also build a compact archive (omitting Storage Box & SaaS like Telegram fallback)
	compactBytes, _, _, err := h1.buildBackupArchiveOpts("full", backupArchiveOpts{
		skipStorageBox: true,
		skipTenants:    true,
		skipProtect:    true,
	})
	if err != nil {
		t.Fatalf("buildBackupArchiveOpts(compact): %v", err)
	}
	st1.Close()

	// 1. Restore full backup onto fresh server dir2 via ApplyCLIRestore
	dir2 := t.TempDir()
	st2, err := db.Open(dir2)
	if err != nil {
		t.Fatalf("Open dir2: %v", err)
	}
	h2 := New(st2, "2053")
	beforeRestoreFired := false
	h2.SetBeforeRestoreFunc(func() { beforeRestoreFired = true })

	summaryMsg, err := h2.ApplyCLIRestore(writtenPath, "")
	if err != nil {
		t.Fatalf("ApplyCLIRestore: %v", err)
	}
	if !beforeRestoreFired || summaryMsg == "" {
		t.Fatalf("beforeRestoreFired=%v summaryMsg=%q", beforeRestoreFired, summaryMsg)
	}

	// Verify restored TLS, Storage Box, SaaS tenant, and main DB credentials
	if _, err := os.Stat(filepath.Join(dir2, "tls.crt")); err != nil {
		t.Fatalf("tls.crt not restored: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir2, "cache", "storage-box", "cert", "panel.example.com", "fullchain.pem")); err != nil {
		t.Fatalf("storage-box cert not restored: %v", err)
	}
	stT2, err := db.Open(filepath.Join(dir2, "tenants", "u_1"))
	if err != nil {
		t.Fatalf("reopen restored tenant u_1: %v", err)
	}
	tSrvs, _ := stT2.ListServers()
	if len(tSrvs) != 1 {
		t.Fatalf("restored tenant u_1 servers count=%d, want 1", len(tSrvs))
	}
	if tsFull, err := stT2.GetServerWithSecret(tSrvs[0].ID); err != nil || tsFull.Password != "TenantPassword!" {
		t.Fatalf("restored tenant u_1 secret mismatch: %+v err=%v", tsFull, err)
	}
	stT2.Close()

	st2Reopen, err := db.Open(dir2)
	if err != nil {
		t.Fatalf("reopen dir2: %v", err)
	}
	srv2, err := st2Reopen.GetServerWithSecret(srvID)
	if err != nil || srv2.Password != "TopSecretSSHPassword!" {
		t.Fatalf("restored main server secret mismatch: %+v err=%v", srv2, err)
	}
	st2Reopen.Close()

	// 2. Restore compact archive onto dir3 that ALREADY has Storage Box & SaaS -> MUST preserve them!
	dir3 := t.TempDir()
	st3, err := db.Open(dir3)
	if err != nil {
		t.Fatalf("Open dir3: %v", err)
	}
	h3 := New(st3, "2053")
	keepSB := filepath.Join(h3.storageBoxDir(), "keep.txt")
	_ = os.MkdirAll(filepath.Dir(keepSB), 0750)
	_ = os.WriteFile(keepSB, []byte("PRESERVE-ME"), 0640)
	keepTenant := filepath.Join(dir3, "tenants", "u_9", "marker.txt")
	_ = os.MkdirAll(filepath.Dir(keepTenant), 0700)
	_ = os.WriteFile(keepTenant, []byte("KEEP-TENANT"), 0600)

	if _, _, err := h3.applyFullRestoreBytes(compactBytes, "", "test-compact"); err != nil {
		t.Fatalf("applyFullRestoreBytes(compact): %v", err)
	}
	if b, err := os.ReadFile(keepSB); err != nil || string(b) != "PRESERVE-ME" {
		t.Fatalf("compact restore wiped existing Storage Box: %q err=%v", string(b), err)
	}
	if b, err := os.ReadFile(keepTenant); err != nil || string(b) != "KEEP-TENANT" {
		t.Fatalf("compact restore wiped existing SaaS tenants: %q err=%v", string(b), err)
	}
}
