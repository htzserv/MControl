package api

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDedupeNonEmpty(t *testing.T) {
	got := dedupeNonEmpty(" https://a ", "", "https://b", "https://a", "  ", "https://c", "https://b")
	want := []string{"https://a", "https://b", "https://c"}
	if len(got) != len(want) {
		t.Fatalf("len=%d want=%d (%v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("idx %d: got %q want %q", i, got[i], want[i])
		}
	}
}

func TestIsMirrorURL(t *testing.T) {
	irBase := "https://mirror.example.ir/MControl"
	cases := []struct {
		url  string
		want bool
	}{
		{"https://c107328.parspack.net/c107328/MControl/mpulse/VERSION", true},
		{"https://mirror.example.ir/MControl/bundle-manifest.json", true},
		{"https://github.com/htzserv/MControl/releases/download/bundle-latest/mpulse-linux-amd64", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := isMirrorURL(tc.url, irBase); got != tc.want {
			t.Fatalf("isMirrorURL(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}
}

func TestIsELFForArch(t *testing.T) {
	dir := t.TempDir()
	makeBin := func(name string, machine uint16, size int) string {
		buf := make([]byte, size)
		buf[0], buf[1], buf[2], buf[3] = 0x7f, 'E', 'L', 'F'
		buf[5] = 1 // ELFDATA2LSB
		binary.LittleEndian.PutUint16(buf[18:20], machine)
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, buf, 0755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	amdBin := makeBin("amd64", 62, 70000)
	armBin := makeBin("arm64", 183, 70000)
	tinyBin := makeBin("tiny", 62, 128)

	if !isELFForArch(amdBin, "amd64") {
		t.Fatal("expected valid amd64 ELF")
	}
	if isELFForArch(amdBin, "arm64") {
		t.Fatal("expected amd64 ELF to fail arm64 check")
	}
	if !isELFForArch(armBin, "aarch64") {
		t.Fatal("expected valid arm64 ELF")
	}
	if isELFForArch(tinyBin, "amd64") {
		t.Fatal("expected tiny ELF to fail size check")
	}
}

func TestStallCheckReader(t *testing.T) {
	// Fast read passes
	fast := &stallCheckReader{
		r:         bytes.NewReader(make([]byte, 32768)),
		startedAt: time.Now(),
		minBytes:  16384,
		grace:     5 * time.Second,
	}
	if _, err := io.Copy(io.Discard, fast); err != nil {
		t.Fatalf("fast read failed: %v", err)
	}

	// Stalled read fails once grace period elapsed with < minBytes
	stalled := &stallCheckReader{
		r:         bytes.NewReader(make([]byte, 1024)),
		startedAt: time.Now().Add(-10 * time.Second),
		minBytes:  16384,
		grace:     5 * time.Second,
	}
	if _, err := io.Copy(io.Discard, stalled); err == nil {
		t.Fatal("expected stall error, got nil")
	}
}

func TestBinVersionsDifferAndEvaluate(t *testing.T) {
	cases := []struct {
		cur  string
		lat  string
		want bool
	}{
		{"0.18.2", "v0.18.3", true},
		{"v0.18.3", "v0.18.3", false},
		{"v1.0.0-alpha.22", "v3.12.9", true},
		{"v1.0.0-alpha.19", "v1.0.0-alpha.22", true},
		{"v1.0.0-alpha.22", "v1.0.0-alpha.22", false},
		{"v1.0.0-alpha.22", "v1.0.0", true},
		{"v1.0.0", "v1.0.0-alpha.22", false},
		{"0.5.0", "v0.5.0+main-a292f7e", false},
		{"v3.12.9", "v3.12.9", false},
		{"", "v3.12.9", false},
	}
	for _, tc := range cases {
		if got := binVersionsDiffer(tc.cur, tc.lat); got != tc.want {
			t.Fatalf("binVersionsDiffer(%q, %q) = %v, want %v", tc.cur, tc.lat, got, tc.want)
		}
	}

	installed := map[string]bool{
		"mpulse": true, "backpack": true, "eztunnel": true, "wattun": true,
		"backhaul": true, "xray": true, "rathole": true, "paqet": true,
	}
	versions := map[string]string{
		"mpulse": "v2.0.2", "backpack": "v2.2.0", "eztunnel": "0.18.2", "wattun": "5.0.2",
		"backhaul": "v1.3.5", "xray": "26.12.31", "rathole": "0.5.0", "paqet": "v1.0.0-alpha.22",
	}
	latest := map[string]string{
		"mpulse": "2.0.2", "backpack": "v2.2.0", "eztunnel": "v0.18.3", "wattun": "v5.0.2",
		"backhaul": "v1.3.5", "xray": "v26.12.31", "rathole": "v0.5.0+main-a292f7e", "paqet": "v3.12.9",
	}
	needs, outdated, missing := evaluateBinInfo(installed, versions, latest)
	if !needs || len(missing) != 0 || len(outdated) != 2 {
		t.Fatalf("evaluateBinInfo = needs:%v outdated:%v missing:%v", needs, outdated, missing)
	}

	// Static Paqet fallback on older GLIBC/OS hosts must not trigger an infinite update loop.
	versions["eztunnel"] = "0.18.3"
	versions["paqet"] = "v1.0.0-alpha.22 (static)"
	needs, outdated, missing = evaluateBinInfo(installed, versions, latest)
	if needs || len(missing) != 0 || len(outdated) != 0 {
		t.Fatalf("evaluateBinInfo static paqet = needs:%v outdated:%v missing:%v", needs, outdated, missing)
	}
}
