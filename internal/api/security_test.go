package api

import (
	"bytes"
	"net"
	"net/http"
	"testing"
)

func TestBackupSealRoundTrip(t *testing.T) {
	plain := []byte("PK\x03\x04 pretend zip")
	sealed, err := sealBackup(plain, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, plain) {
		t.Fatal("plaintext leaked")
	}
	got, err := openBackup(sealed, "correct horse battery")
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("round trip failed: %v", err)
	}
	if _, err := openBackup(sealed, "wrong passphrase"); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	if got, _ := openBackup(plain, ""); !bytes.Equal(got, plain) {
		t.Fatal("plain backups must still restore")
	}
}

func TestRestrictedAllowList(t *testing.T) {
	for _, p := range []string{"/api/servers", "/api/tunnels", "/api/tunnels/7/metrics"} {
		if !restrictedGETAllowed(p) {
			t.Errorf("%s should be allowed", p)
		}
	}
	for _, p := range []string{"/api/backup/db", "/api/pro/scripts", "/api/tunnels/7/mikrotik", "/api/servers/1/mcontrol/scan", "/api/new-route"} {
		if restrictedGETAllowed(p) {
			t.Errorf("%s should be denied", p)
		}
	}
}

func TestScrubJSON(t *testing.T) {
	out := scrubJSON(`{"mtu":1400,"a":[{"private_key":"x","password":"y"}]}`)
	if bytes.Contains([]byte(out), []byte(`"x"`)) || bytes.Contains([]byte(out), []byte(`"y"`)) {
		t.Fatal(out)
	}
}

func TestProxiedClientIP(t *testing.T) {
	h := http.Header{}
	h.Set("X-Forwarded-For", "1.1.1.1, 9.9.9.9")
	h.Set("CF-Connecting-IP", "8.8.8.8")
	for peer, want := range map[string]string{"127.0.0.1": "9.9.9.9", "104.16.1.1": "8.8.8.8", "5.5.5.5": "5.5.5.5"} {
		if got := proxiedClientIP(peer, h); got != want {
			t.Errorf("%s: got %s want %s", peer, got, want)
		}
	}
}

func TestInternalIP(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "::1", "::ffff:127.0.0.1"} {
		if !isInternalIP(net.ParseIP(s)) {
			t.Errorf("%s must be blocked", s)
		}
	}
	if isInternalIP(net.ParseIP("1.1.1.1")) {
		t.Error("public address blocked")
	}
}
