package api

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestParseLinkToXrayOutboundFlatSettings(t *testing.T) {
	// On environments without an older xray binary, xrayUsesFlatOutbound() defaults to true (Xray 26.x).
	if !xrayUsesFlatOutbound() {
		t.Skip("local xray binary is legacy (<25.10)")
	}

	// 1. VMess must emit flat settings (no settings.vnext)
	vmRaw, _ := json.Marshal(map[string]any{
		"v": "2", "ps": "test-vmess", "add": "example.com", "port": "443",
		"id": "11111111-2222-3333-4444-555555555555", "scy": "auto", "net": "ws", "tls": "tls", "path": "/ws",
	})
	vmURI := "vmess://" + base64.StdEncoding.EncodeToString(vmRaw)
	vmOut, err := parseLinkToXrayOutbound(vmURI, "proxy-0")
	if err != nil {
		t.Fatalf("vmess parse failed: %v", err)
	}
	vmSet, _ := vmOut["settings"].(map[string]any)
	if _, hasLegacy := vmSet["vnext"]; hasLegacy {
		t.Fatalf("vmess still contains legacy settings.vnext: %#v", vmSet)
	}
	if vmSet["address"] != "example.com" || vmSet["port"] != 443 || vmSet["id"] != "11111111-2222-3333-4444-555555555555" || vmSet["security"] != "auto" {
		t.Fatalf("unexpected flat vmess settings: %#v", vmSet)
	}

	// 2. Trojan must emit flat settings (no settings.servers)
	trOut, err := parseLinkToXrayOutbound("trojan://secretpass@tr.example.com:443?security=tls&sni=tr.example.com#tr", "proxy-1")
	if err != nil {
		t.Fatalf("trojan parse failed: %v", err)
	}
	trSet, _ := trOut["settings"].(map[string]any)
	if _, hasLegacy := trSet["servers"]; hasLegacy {
		t.Fatalf("trojan still contains legacy settings.servers: %#v", trSet)
	}
	if trSet["address"] != "tr.example.com" || trSet["port"] != 443 || trSet["password"] != "secretpass" {
		t.Fatalf("unexpected flat trojan settings: %#v", trSet)
	}

	// 3. Shadowsocks must emit flat settings (no settings.servers)
	ssOut, err := parseLinkToXrayOutbound("ss://aes-256-gcm:sspass@ss.example.com:8388#ss", "proxy-2")
	if err != nil {
		t.Fatalf("ss parse failed: %v", err)
	}
	ssSet, _ := ssOut["settings"].(map[string]any)
	if _, hasLegacy := ssSet["servers"]; hasLegacy {
		t.Fatalf("shadowsocks still contains legacy settings.servers: %#v", ssSet)
	}
	if ssSet["address"] != "ss.example.com" || ssSet["port"] != 8388 || ssSet["method"] != "aes-256-gcm" || ssSet["password"] != "sspass" {
		t.Fatalf("unexpected flat shadowsocks settings: %#v", ssSet)
	}

	// 4. SOCKS5 must emit flat settings (no settings.servers)
	skOut, err := parseLinkToXrayOutbound("socks5://alice:bob@1.2.3.4:1080#sk", "proxy-3")
	if err != nil {
		t.Fatalf("socks5 parse failed: %v", err)
	}
	skSet, _ := skOut["settings"].(map[string]any)
	if _, hasLegacy := skSet["servers"]; hasLegacy {
		t.Fatalf("socks5 still contains legacy settings.servers: %#v", skSet)
	}
	if skSet["address"] != "1.2.3.4" || skSet["port"] != 1080 || skSet["user"] != "alice" || skSet["pass"] != "bob" {
		t.Fatalf("unexpected flat socks5 settings: %#v", skSet)
	}
}
