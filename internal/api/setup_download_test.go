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
