package api

import (
	"archive/zip"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/htzserv/MControl/internal/db"
	"github.com/htzserv/MControl/internal/sysinfo"
	"github.com/htzserv/MControl/internal/updater"
	"github.com/htzserv/MControl/internal/version"
)

type telegramConfig struct {
	Enabled            bool   `json:"enabled"`
	BotToken           string `json:"bot_token"`
	AdminIDs           string `json:"admin_ids"`
	BackupChatID       string `json:"backup_chat_id"`
	AutoBackupHours    int    `json:"auto_backup_hours"` // 0=off, 6, 12, 24, 48, 168
	BackupBeforeUpdate bool   `json:"backup_before_update"`
	AlertServers       bool   `json:"alert_servers"`
	AlertTunnels       bool   `json:"alert_tunnels"`
	AlertDomainExpiry  bool   `json:"alert_domain_expiry"`
	DailyDigest        bool   `json:"daily_digest"`
	DigestHour         int    `json:"digest_hour"` // 0..23 Iran time (UTC+3:30)

	// Bot v2 UX & Security options
	MiniAppURL         string `json:"miniapp_url"`         // Optional HTTPS URL for Telegram Mini App (auto-derived from domain if empty)
	Language           string `json:"language"`            // "fa" | "en"
	PageSize           int    `json:"page_size"`           // 4..10 (default 6)
	SingleMessageMode  *bool  `json:"single_message_mode"` // default true (editMessageText)
	AutoDeleteSecrets  *bool  `json:"auto_delete_secrets"` // default true (delete password/key messages)
	ConfirmDestructive *bool  `json:"confirm_destructive"` // default true (2-step confirm)

	// Module Permissions (default true when nil)
	AllowServers  *bool `json:"allow_servers"`
	AllowTunnels  *bool `json:"allow_tunnels"`
	AllowMonitors *bool `json:"allow_monitors"`
	AllowDomains  *bool `json:"allow_domains"`
	AllowBackup   *bool `json:"allow_backup"`
	AllowSystem   *bool `json:"allow_system"`
}

func tgBoolDefault(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

func boolPtr(v bool) *bool { return &v }

func (c telegramConfig) isFA() bool {
	return strings.ToLower(strings.TrimSpace(c.Language)) != "en"
}

func (c telegramConfig) pageSize() int {
	if c.PageSize < 4 {
		return 6
	}
	if c.PageSize > 10 {
		return 10
	}
	return c.PageSize
}

func (c telegramConfig) singleMsg() bool    { return tgBoolDefault(c.SingleMessageMode, true) }
func (c telegramConfig) delSecrets() bool   { return tgBoolDefault(c.AutoDeleteSecrets, true) }
func (c telegramConfig) confirmDestr() bool { return tgBoolDefault(c.ConfirmDestructive, true) }
func (c telegramConfig) canServers() bool   { return tgBoolDefault(c.AllowServers, true) }
func (c telegramConfig) canTunnels() bool   { return tgBoolDefault(c.AllowTunnels, true) }
func (c telegramConfig) canMonitors() bool  { return tgBoolDefault(c.AllowMonitors, true) }
func (c telegramConfig) canDomains() bool   { return tgBoolDefault(c.AllowDomains, true) }
func (c telegramConfig) canBackup() bool    { return tgBoolDefault(c.AllowBackup, true) }
func (c telegramConfig) canSystem() bool    { return tgBoolDefault(c.AllowSystem, true) }

func tgT(cfg telegramConfig, fa, en string) string {
	if cfg.isFA() {
		return fa
	}
	return en
}

type tgWizard struct {
	Kind      string // "add_srv" | "srv_exec" | "new_tun" | "smart_tun" | "edit_tun_ports" | "add_mon" | "add_dns"
	Step      string
	MenuMsgID int64
	Created   time.Time

	// Server wizard / exec fields
	ServerID int64
	Role     string
	Name     string
	Host     string
	SSHPort  int
	Username string
	AuthType string
	Secret   string
	ProfID   int64

	// Tunnel wizard fields
	TunnelID   int64
	IranID     int64
	ForID      int64
	Engine     string
	Transport  string
	Preset     string
	IPMode     string
	TunnelPort int
	Ports      string

	// Monitor wizard fields
	MonType   string
	MonName   string
	MonTarget string

	// DNS wizard fields
	ZoneID     string
	ZoneName   string
	DNSProv    string
	DNSType    string
	DNSName    string
	DNSContent string
	DNSProxied bool
}

type tgRuntime struct {
	mu             sync.Mutex
	connected      bool
	botUsername    string
	viaOutbound    bool
	lastError           string
	lastBackupAt        int64
	lastBackupAttemptAt int64
	lastDigestDate      string
	reloadCh       chan struct{}
	wizards        map[int64]*tgWizard
	lastMenuMsgID  map[int64]int64
	pendingRestore map[int64]string // chatID -> temp zip path
	srvPrevStatus  map[int64]string
	srvAlertedDown map[int64]bool
	alertCooldown  map[string]time.Time
	cbTokens       map[string]string
	cbRev          map[string]string
	cbOrder        []string
	cbSeq          uint64
}

func newTgRuntime() *tgRuntime {
	return &tgRuntime{
		reloadCh:       make(chan struct{}, 2),
		wizards:        map[int64]*tgWizard{},
		lastMenuMsgID:  map[int64]int64{},
		pendingRestore: map[int64]string{},
		srvPrevStatus:  map[int64]string{},
		srvAlertedDown: map[int64]bool{},
		alertCooldown:  map[string]time.Time{},
		cbTokens:       map[string]string{},
		cbRev:          map[string]string{},
	}
}

// tgPutTok maps an arbitrary string (filename, domain, zoneID) to a compact <=8-byte
// token so Telegram inline button callback_data never exceeds the 64-byte API limit.
func (h *Handler) tgPutTok(val string) string {
	rt := h.tg()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.cbTokens == nil {
		rt.cbTokens = map[string]string{}
		rt.cbRev = map[string]string{}
	}
	if existing, ok := rt.cbRev[val]; ok {
		return existing
	}
	rt.cbSeq++
	tok := "t" + strconv.FormatUint(rt.cbSeq, 36)
	rt.cbTokens[tok] = val
	rt.cbRev[val] = tok
	rt.cbOrder = append(rt.cbOrder, tok)
	for len(rt.cbOrder) > 1024 {
		old := rt.cbOrder[0]
		rt.cbOrder = rt.cbOrder[1:]
		if ov, ok := rt.cbTokens[old]; ok {
			delete(rt.cbRev, ov)
			delete(rt.cbTokens, old)
		}
	}
	return tok
}

func (h *Handler) tgGetTok(tok string) string {
	rt := h.tg()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.cbTokens[tok]
}

func (h *Handler) tg() *tgRuntime {
	if h.tgRT == nil {
		h.tgRT = newTgRuntime()
	}
	return h.tgRT
}

func (h *Handler) loadTelegramCfg() telegramConfig {
	raw := h.store.GetSetting("telegram_bot_json")
	cfg := telegramConfig{
		BackupBeforeUpdate: true,
		AlertServers:       true,
		AlertTunnels:       true,
		AlertDomainExpiry:  true,
		DigestHour:         0,
		Language:           "fa",
		PageSize:           6,
		SingleMessageMode:  boolPtr(true),
		AutoDeleteSecrets:  boolPtr(true),
		ConfirmDestructive: boolPtr(true),
		AllowServers:       boolPtr(true),
		AllowTunnels:       boolPtr(true),
		AllowMonitors:      boolPtr(true),
		AllowDomains:       boolPtr(true),
		AllowBackup:        boolPtr(true),
		AllowSystem:        boolPtr(true),
	}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	if cfg.Language != "en" && cfg.Language != "fa" {
		cfg.Language = "fa"
	}
	cfg.PageSize = cfg.pageSize()
	if cfg.SingleMessageMode == nil {
		cfg.SingleMessageMode = boolPtr(true)
	}
	if cfg.AutoDeleteSecrets == nil {
		cfg.AutoDeleteSecrets = boolPtr(true)
	}
	if cfg.ConfirmDestructive == nil {
		cfg.ConfirmDestructive = boolPtr(true)
	}
	if cfg.AllowServers == nil {
		cfg.AllowServers = boolPtr(true)
	}
	if cfg.AllowTunnels == nil {
		cfg.AllowTunnels = boolPtr(true)
	}
	if cfg.AllowMonitors == nil {
		cfg.AllowMonitors = boolPtr(true)
	}
	if cfg.AllowDomains == nil {
		cfg.AllowDomains = boolPtr(true)
	}
	if cfg.AllowBackup == nil {
		cfg.AllowBackup = boolPtr(true)
	}
	if cfg.AllowSystem == nil {
		cfg.AllowSystem = boolPtr(true)
	}
	return cfg
}

func (h *Handler) saveTelegramCfg(cfg telegramConfig) {
	if b, err := json.Marshal(cfg); err == nil {
		_ = h.store.SetSetting("telegram_bot_json", string(b))
	}
}

func parseAdminIDs(raw string) map[int64]bool {
	out := map[int64]bool{}
	for _, p := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == ';' }) {
		if id, err := strconv.ParseInt(strings.TrimSpace(p), 10, 64); err == nil && id != 0 {
			out[id] = true
		}
	}
	return out
}

func tgAdminChatIDs(cfg telegramConfig) []int64 {
	seen := map[int64]bool{}
	var out []int64
	for _, p := range strings.FieldsFunc(cfg.AdminIDs, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == ';' }) {
		if id, err := strconv.ParseInt(strings.TrimSpace(p), 10, 64); err == nil && id != 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func (h *Handler) tgBroadcastAdmins(cfg telegramConfig, text string, kb [][]map[string]string) {
	for _, cid := range tgAdminChatIDs(cfg) {
		_ = h.tgSendMessage(cfg.BotToken, cid, text, kb)
	}
}

func firstTargetChat(cfg telegramConfig, preferBackup bool) int64 {
	if preferBackup && strings.TrimSpace(cfg.BackupChatID) != "" {
		if id, err := strconv.ParseInt(strings.TrimSpace(cfg.BackupChatID), 10, 64); err == nil && id != 0 {
			return id
		}
	}
	for _, p := range strings.FieldsFunc(cfg.AdminIDs, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == ';' }) {
		if id, err := strconv.ParseInt(strings.TrimSpace(p), 10, 64); err == nil && id != 0 {
			return id
		}
	}
	return 0
}

func (h *Handler) tgHTTPDo(reqBuilder func() (*http.Request, error), timeout time.Duration) ([]byte, bool, error) {
	proxy := h.telegramSocksProxy()
	if proxy != "" {
		req, err := reqBuilder()
		if err != nil {
			return nil, false, err
		}
		client := updater.MakeHTTPClient(timeout, proxy)
		resp, err := client.Do(req)
		if err == nil {
			body, rerr := io.ReadAll(io.LimitReader(resp.Body, 25<<20))
			resp.Body.Close()
			if rerr == nil {
				return body, true, nil
			}
		}
	}
	req, err := reqBuilder()
	if err != nil {
		return nil, false, err
	}
	client := updater.MakeHTTPClient(timeout, "")
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 25<<20))
	return body, false, err
}

func (h *Handler) tgAPIJSON(token, method string, payload any, timeout time.Duration) (map[string]any, bool, error) {
	var bodyBytes []byte
	if payload != nil {
		bodyBytes, _ = json.Marshal(payload)
	}
	urlStr := fmt.Sprintf("https://api.telegram.org/bot%s/%s", token, method)
	raw, viaOB, err := h.tgHTTPDo(func() (*http.Request, error) {
		if payload != nil {
			req, err := http.NewRequest("POST", urlStr, bytes.NewReader(bodyBytes))
			if err == nil {
				req.Header.Set("Content-Type", "application/json")
			}
			return req, err
		}
		return http.NewRequest("GET", urlStr, nil)
	}, timeout)
	if err != nil {
		return nil, viaOB, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, viaOB, fmt.Errorf("invalid telegram response")
	}
	if okVal, _ := out["ok"].(bool); !okVal {
		desc, _ := out["description"].(string)
		if desc == "" {
			desc = "telegram API error"
		}
		return out, viaOB, fmt.Errorf("%s", desc)
	}
	return out, viaOB, nil
}

func tgExtractMsgID(res map[string]any) int64 {
	if res == nil {
		return 0
	}
	if rm, ok := res["result"].(map[string]any); ok {
		if f, ok := rm["message_id"].(float64); ok {
			return int64(f)
		}
	}
	return 0
}

func tgSerializeKB(kb [][]map[string]string) [][]map[string]any {
	if len(kb) == 0 {
		return nil
	}
	out := make([][]map[string]any, 0, len(kb))
	for _, row := range kb {
		r := make([]map[string]any, 0, len(row))
		for _, btn := range row {
			if wu := strings.TrimSpace(btn["__web_app_url"]); wu != "" {
				r = append(r, map[string]any{
					"text":    btn["text"],
					"web_app": map[string]string{"url": wu},
				})
				continue
			}
			m := make(map[string]any, len(btn))
			for k, v := range btn {
				m[k] = v
			}
			r = append(r, m)
		}
		if len(r) > 0 {
			out = append(out, r)
		}
	}
	return out
}

func (h *Handler) tgSendMessage(token string, chatID int64, text string, kb [][]map[string]string) error {
	_, err := h.tgSendMessageID(token, chatID, text, kb)
	return err
}

func (h *Handler) tgSendMessageID(token string, chatID int64, text string, kb [][]map[string]string) (int64, error) {
	payload := map[string]any{
		"chat_id":                  chatID,
		"text":                     text,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}
	if ser := tgSerializeKB(kb); len(ser) > 0 {
		payload["reply_markup"] = map[string]any{"inline_keyboard": ser}
	}
	res, _, err := h.tgAPIJSON(token, "sendMessage", payload, 15*time.Second)
	mid := tgExtractMsgID(res)
	if mid > 0 {
		h.tg().mu.Lock()
		h.tg().lastMenuMsgID[chatID] = mid
		h.tg().mu.Unlock()
	}
	return mid, err
}

func (h *Handler) tgEditMessage(token string, chatID, msgID int64, text string, kb [][]map[string]string) error {
	payload := map[string]any{
		"chat_id":                  chatID,
		"message_id":               msgID,
		"text":                     text,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}
	if ser := tgSerializeKB(kb); len(ser) > 0 {
		payload["reply_markup"] = map[string]any{"inline_keyboard": ser}
	}
	_, _, err := h.tgAPIJSON(token, "editMessageText", payload, 15*time.Second)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "message is not modified") {
		return nil
	}
	return err
}

func (h *Handler) tgRender(token string, chatID, msgID int64, text string, kb [][]map[string]string) int64 {
	cfg := h.loadTelegramCfg()
	if cfg.singleMsg() && msgID > 0 {
		if err := h.tgEditMessage(token, chatID, msgID, text, kb); err == nil {
			h.tg().mu.Lock()
			h.tg().lastMenuMsgID[chatID] = msgID
			h.tg().mu.Unlock()
			return msgID
		}
	}
	mid, _ := h.tgSendMessageID(token, chatID, text, kb)
	return mid
}

func (h *Handler) tgDeleteMessage(token string, chatID, msgID int64) {
	if msgID <= 0 || token == "" {
		return
	}
	_, _, _ = h.tgAPIJSON(token, "deleteMessage", map[string]any{
		"chat_id":    chatID,
		"message_id": msgID,
	}, 8*time.Second)
}

func (h *Handler) tgAnswerCallback(token, cbID, text string) {
	if cbID == "" {
		return
	}
	_, _, _ = h.tgAPIJSON(token, "answerCallbackQuery", map[string]any{
		"callback_query_id": cbID,
		"text":              text,
	}, 8*time.Second)
}

func (h *Handler) tgSyncCommands(token string, cfg telegramConfig) error {
	if strings.TrimSpace(token) == "" {
		return fmt.Errorf("bot token is empty")
	}
	cmds := []map[string]string{
		{"command": "menu", "description": tgT(cfg, "منوی اصلی کنترل پنل", "Open main control menu")},
		{"command": "app", "description": tgT(cfg, "باز کردن مینی‌اپ مدیریت MControl", "Open MControl Mini App")},
		{"command": "status", "description": tgT(cfg, "وضعیت زنده مستر، سرورها و تانل‌ها", "Live Master, server & tunnel status")},
		{"command": "servers", "description": tgT(cfg, "مدیریت و افزودن سرورها", "Manage & add servers")},
		{"command": "tunnels", "description": tgT(cfg, "مدیریت و ساخت تانل‌ها", "Manage & deploy tunnels")},
		{"command": "backup", "description": tgT(cfg, "دریافت بکاپ رمزنگاری‌شده فوری", "Create & send backup archive")},
	}
	_, _, err := h.tgAPIJSON(token, "setMyCommands", map[string]any{"commands": cmds}, 12*time.Second)
	h.tgSyncChatMenuButton(token, cfg)
	return err
}

func (h *Handler) tgSetWizard(chatID int64, w *tgWizard) {
	h.tg().mu.Lock()
	if w == nil {
		delete(h.tg().wizards, chatID)
	} else {
		w.Created = time.Now()
		h.tg().wizards[chatID] = w
	}
	h.tg().mu.Unlock()
}

func (h *Handler) tgGetWizard(chatID int64) *tgWizard {
	h.tg().mu.Lock()
	defer h.tg().mu.Unlock()
	w := h.tg().wizards[chatID]
	if w != nil && time.Since(w.Created) > 15*time.Minute {
		delete(h.tg().wizards, chatID)
		return nil
	}
	return w
}

func (h *Handler) tgLastMenuID(chatID int64) int64 {
	h.tg().mu.Lock()
	defer h.tg().mu.Unlock()
	return h.tg().lastMenuMsgID[chatID]
}

func (h *Handler) tgSendDocument(token string, chatID int64, filename string, data []byte, caption string) error {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("chat_id", strconv.FormatInt(chatID, 10))
	if caption != "" {
		_ = mw.WriteField("caption", caption)
		_ = mw.WriteField("parse_mode", "HTML")
	}
	fw, err := mw.CreateFormFile("document", filename)
	if err != nil {
		return err
	}
	if _, err := fw.Write(data); err != nil {
		return err
	}
	_ = mw.Close()

	ct := mw.FormDataContentType()
	rawPayload := buf.Bytes()
	urlStr := fmt.Sprintf("https://api.telegram.org/bot%s/sendDocument", token)
	raw, _, err := h.tgHTTPDo(func() (*http.Request, error) {
		req, err := http.NewRequest("POST", urlStr, bytes.NewReader(rawPayload))
		if err == nil {
			req.Header.Set("Content-Type", ct)
		}
		return req, err
	}, 60*time.Second)
	if err != nil {
		return err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return fmt.Errorf("invalid telegram response")
	}
	if okVal, _ := out["ok"].(bool); !okVal {
		desc, _ := out["description"].(string)
		return fmt.Errorf("telegram sendDocument failed: %s", desc)
	}
	return nil
}

// buildBackupZipBytes creates the exact same full encrypted backup ZIP as /api/backup/db.
func (h *Handler) buildBackupZipBytes() ([]byte, string, error) {
	return h.buildBackupZipBytesOpts(false)
}

func (h *Handler) buildBackupZipBytesOpts(compact bool) ([]byte, string, error) {
	tmpDir, err := os.MkdirTemp("", "mcontrol-tgbak-*")
	if err != nil {
		return nil, "", err
	}
	defer os.RemoveAll(tmpDir)

	snap := filepath.Join(tmpDir, "mcontrol.db")
	if err := h.store.Snapshot(snap); err != nil {
		return nil, "", err
	}
	dbBytes, err := os.ReadFile(snap)
	if err != nil {
		return nil, "", err
	}
	keyBytes, err := os.ReadFile(h.store.KeyPath())
	if err != nil {
		return nil, "", err
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	entries := []struct {
		name string
		data []byte
	}{{"mcontrol.db", dbBytes}, {".secret.key", keyBytes}}
	hasPanelSSL := false
	sbCnt := 0
	if bCrt, e1 := os.ReadFile(filepath.Join(h.store.DataDir(), "tls.crt")); e1 == nil && len(bCrt) > 0 {
		if bKey, e2 := os.ReadFile(filepath.Join(h.store.DataDir(), "tls.key")); e2 == nil && len(bKey) > 0 {
			entries = append(entries, struct{ name string; data []byte }{"tls.crt", bCrt})
			entries = append(entries, struct{ name string; data []byte }{"tls.key", bKey})
			hasPanelSSL = true
		}
	}
	var tBlobs []backupZipBlob
	tCnt := 0
	if !compact {
		for _, sbEnt := range h.collectStorageBoxZipEntries(20 << 20) {
			entries = append(entries, struct{ name string; data []byte }{sbEnt.name, sbEnt.data})
			sbCnt++
		}
		tBlobs, tCnt = h.collectSaaSTenantZipEntries(16 << 20)
		for _, tb := range tBlobs {
			entries = append(entries, struct{ name string; data []byte }{tb.name, tb.data})
		}
	}
	secsList := []string{"servers", "tunnels", "monitors", "settings"}
	if hasPanelSSL || sbCnt > 0 {
		secsList = append(secsList, "ssl")
	}
	if len(tBlobs) > 0 {
		secsList = append(secsList, "tenants")
	}
	var sumPtr *db.BackupDBSummary
	if s, serr := db.InspectSQLiteBackup(snap); serr == nil {
		sumPtr = &s
	}
	if metaB, merr := json.MarshalIndent(backupMeta{
		Version:         version.Current,
		Full:            true,
		Sections:        secsList,
		CreatedAt:       time.Now().Unix(),
		SHA256DB:        sha256HexBytes(dbBytes),
		SHA256Key:       sha256HexBytes(keyBytes),
		HasPanelSSL:     hasPanelSSL,
		StorageBoxFiles: sbCnt,
		TenantsCount:    tCnt,
		Summary:         sumPtr,
	}, "", "  "); merr == nil {
		entries = append(entries, struct{ name string; data []byte }{"backup-meta.json", metaB})
	}
	for _, f := range entries {
		fw, err := zw.Create(f.name)
		if err != nil {
			return nil, "", err
		}
		if _, err := fw.Write(f.data); err != nil {
			return nil, "", err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, "", err
	}
	fname := fmt.Sprintf("mcontrol-backup-%s.zip", time.Now().Format("20060102-150405"))
	return buf.Bytes(), fname, nil
}

func (h *Handler) sendTelegramBackup(chatID int64, reason string) error {
	cfg := h.loadTelegramCfg()
	if strings.TrimSpace(cfg.BotToken) == "" {
		return fmt.Errorf("bot token is not configured")
	}
	if chatID == 0 {
		chatID = firstTargetChat(cfg, true)
	}
	if chatID == 0 {
		return fmt.Errorf("no admin or backup chat ID configured")
	}
	data, fname, err := h.buildBackupZipBytesOpts(false)
	if err != nil {
		return err
	}
	if data, fname, err = h.protectBackup(data, fname); err != nil {
		return err
	}
	compactFallback := false
	// Telegram Bot API hard upload ceiling is 50 MB; gracefully drop Storage Box/SaaS if archive exceeds 48 MB.
	if len(data) > 48<<20 {
		if cData, cName, cErr := h.buildBackupZipBytesOpts(true); cErr == nil {
			if cProt, cProtName, pErr := h.protectBackup(cData, cName); pErr == nil {
				data, fname = cProt, cProtName
				compactFallback = true
			}
		}
	}
	if len(data) > 49<<20 {
		return fmt.Errorf("backup archive (%.1f MB) exceeds Telegram 50 MB upload limit", float64(len(data))/(1<<20))
	}
	srvs, _ := h.store.ListServers()
	tuns, _ := h.store.ListTunnels()
	st := h.store.GetSettings()
	panelName := st.PanelName
	if panelName == "" {
		panelName = "MControl"
	}
	caption := fmt.Sprintf(
		"📦 <b>%s Backup</b> (%s)\n• Version: <code>v%s</code>\n• Servers: <b>%d</b> | Tunnels: <b>%d</b>\n• Size: <code>%.1f KB</code>\n• Time: <code>%s</code>",
		tgEsc(panelName), tgEsc(reason), version.Current, len(srvs), len(tuns), float64(len(data))/1024.0, time.Now().Format("2006-01-02 15:04:05"),
	)
	if compactFallback {
		caption += "\nℹ️ Storage Box / SaaS omitted to stay under Telegram's 50 MB file limit."
	}
	if !strings.HasSuffix(fname, ".mcbak") {
		caption += "\n⚠️ Not encrypted: set a backup passphrase in Settings."
	}
	if err := h.tgSendDocument(cfg.BotToken, chatID, fname, data, caption); err != nil {
		return err
	}
	h.tg().mu.Lock()
	h.tg().lastBackupAt = time.Now().Unix()
	h.tg().mu.Unlock()
	_ = h.store.SetSetting("telegram_last_backup_at", strconv.FormatInt(time.Now().Unix(), 10))
	return nil
}

func (h *Handler) maybeSendPreUpdateBackup(source string) {
	cfg := h.loadTelegramCfg()
	if !cfg.Enabled || !cfg.BackupBeforeUpdate || strings.TrimSpace(cfg.BotToken) == "" {
		return
	}
	if err := h.sendTelegramBackup(0, "Pre-Update: "+source); err != nil {
		log.Printf("[telegram] pre-update backup warning: %v", err)
	}
}

func tgEsc(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}

func tgBtn(text, cb string) map[string]string {
	return map[string]string{"text": text, "callback_data": cb}
}

func tgWebAppBtn(text, webAppURL string) map[string]string {
	return map[string]string{"text": text, "__web_app_url": webAppURL}
}

func tgPaginate[T any](items []T, page, pageSize int) (slice []T, curPage, totalPages int) {
	if pageSize < 4 {
		pageSize = 6
	}
	total := len(items)
	if total == 0 {
		return nil, 0, 1
	}
	totalPages = (total + pageSize - 1) / pageSize
	if page < 0 {
		page = 0
	}
	if page >= totalPages {
		page = totalPages - 1
	}
	start := page * pageSize
	end := start + pageSize
	if end > total {
		end = total
	}
	return items[start:end], page, totalPages
}

func (h *Handler) mainMenuKB(cfg telegramConfig) [][]map[string]string {
	return h.mainMenuKBForChat(cfg, 0)
}

func (h *Handler) mainMenuKBForChat(cfg telegramConfig, chatID int64) [][]map[string]string {
	var rows [][]map[string]string
	if miniURL := h.resolveMiniAppURL(cfg, chatID); miniURL != "" {
		rows = append(rows, []map[string]string{
			tgWebAppBtn(tgT(cfg, "◈ باز کردن مینی‌اپ MControl", "◈ Open MControl Mini App"), miniURL),
		})
	}
	var cur []map[string]string
	push := func(text, cb string) {
		cur = append(cur, tgBtn(text, cb))
		if len(cur) == 2 {
			rows = append(rows, cur)
			cur = nil
		}
	}
	if cfg.canServers() {
		push(tgT(cfg, "▪ سرورها", "▪ Servers"), "mc:srv:list:all:0")
	}
	if cfg.canTunnels() {
		push(tgT(cfg, "◆ تانل‌ها", "◆ Tunnels"), "mc:tun:list:0")
	}
	if cfg.canMonitors() {
		push(tgT(cfg, "◈ مانیتورینگ", "◈ Monitors"), "mc:mon:list:0")
	}
	if cfg.canDomains() {
		push(tgT(cfg, "◎ دامنه‌ها و SSL", "◎ Domains & SSL"), "mc:dom:home")
	}
	if cfg.canBackup() {
		push(tgT(cfg, "▫ ابزارها و بکاپ", "▫ Tools & Backup"), "mc:tools")
	}
	if cfg.canSystem() {
		push(tgT(cfg, "≡ سیستم و آپدیت", "≡ System & Updates"), "mc:sys")
	}
	if len(cur) > 0 {
		rows = append(rows, cur)
	}
	rows = append(rows, []map[string]string{
		tgBtn(tgT(cfg, "↻ بروزرسانی وضعیت", "↻ Refresh Status"), "mc:menu"),
	})
	return rows
}

func (h *Handler) buildMenuHeader(cfg telegramConfig) string {
	st := sysinfo.Collect()
	srvs, _ := h.store.ListServers()
	tuns, _ := h.store.ListTunnels()
	onS, actT := 0, 0
	for _, s := range srvs {
		if s.Status == "online" {
			onS++
		}
	}
	for _, t := range tuns {
		if t.Status == "active" {
			actT++
		}
	}
	obSt := tgT(cfg, "خاموش", "OFF")
	if isOutboundActive() {
		obSt = tgT(cfg, "فعال", "ON")
	}
	if cfg.isFA() {
		return fmt.Sprintf(
			"<b>MControl v%s</b> — <i>مرکز کنترل</i>\n"+
				"────────────────────\n"+
				"● <b>مستر:</b> <code>%s</code> | CPU <b>%.0f%%</b> · RAM <b>%.0f%%</b>\n"+
				"▪ <b>سرورها:</b> <b>%d/%d</b> آنلاین  |  ◆ <b>تانل‌ها:</b> <b>%d/%d</b> فعال\n"+
				"◈ <b>اوتباند:</b> <code>%s</code>\n\n"+
				"بخش مورد نظر را انتخاب کنید:",
			version.Current, tgEsc(st.Hostname), st.CPUPercent, st.RAMPercent,
			onS, len(srvs), actT, len(tuns), obSt,
		)
	}
	return fmt.Sprintf(
		"<b>MControl v%s</b> — <i>Control Center</i>\n"+
			"────────────────────\n"+
			"● <b>Master:</b> <code>%s</code> | CPU <b>%.0f%%</b> · RAM <b>%.0f%%</b>\n"+
			"▪ <b>Servers:</b> <b>%d/%d</b> online  |  ◆ <b>Tunnels:</b> <b>%d/%d</b> active\n"+
			"◈ <b>Outbound:</b> <code>%s</code>\n\n"+
			"Select a section:",
		version.Current, tgEsc(st.Hostname), st.CPUPercent, st.RAMPercent,
		onS, len(srvs), actT, len(tuns), obSt,
	)
}

func (h *Handler) buildStatusText() string {
	cfg := h.loadTelegramCfg()
	st := sysinfo.Collect()
	srvs, _ := h.store.ListServers()
	tuns, _ := h.store.ListTunnels()
	mons, _ := h.store.ListMonitors()
	onS, actT, upM := 0, 0, 0
	for _, s := range srvs {
		if s.Status == "online" {
			onS++
		}
	}
	for _, t := range tuns {
		if t.Status == "active" {
			actT++
		}
	}
	for _, m := range mons {
		if m.Status == "up" {
			upM++
		}
	}
	obState := "STOPPED"
	if isOutboundActive() {
		obState = "ACTIVE (127.0.0.1:10808)"
	}
	return fmt.Sprintf(
		"<b>MControl v%s — %s</b>\n"+
			"────────────────────\n"+
			"<b>Master:</b> <code>%s</code> (<code>%s</code>)\n"+
			"▪ CPU: <b>%.1f%%</b> | RAM: <b>%.1f%%</b> (%d/%d MB)\n"+
			"▪ Disk: <b>%.1f%%</b> | Uptime: %s\n\n"+
			"▪ <b>Servers:</b> <b>%d/%d</b> online\n"+
			"◆ <b>Tunnels:</b> <b>%d/%d</b> active\n"+
			"◈ <b>Monitors:</b> <b>%d/%d</b> up\n"+
			"◎ <b>Outbound:</b> <code>%s</code>",
		version.Current, tgT(cfg, "وضعیت زنده", "Live Status"),
		tgEsc(st.Hostname), tgEsc(st.IPv4),
		st.CPUPercent, st.RAMPercent, st.RAMUsedMB, st.RAMTotalMB,
		st.DiskPercent, tgEsc(st.Uptime),
		onS, len(srvs), actT, len(tuns), upM, len(mons), obState,
	)
}

func (h *Handler) handleTGUpdate(token string, upd map[string]any, admins map[int64]bool) {
	cfg := h.loadTelegramCfg()

	if cb, ok := upd["callback_query"].(map[string]any); ok {
		cbID, _ := cb["id"].(string)
		data, _ := cb["data"].(string)
		msg, _ := cb["message"].(map[string]any)
		chat, _ := msg["chat"].(map[string]any)
		chatID := int64(0)
		msgID := int64(0)
		if f, ok := chat["id"].(float64); ok {
			chatID = int64(f)
		}
		if f, ok := msg["message_id"].(float64); ok {
			msgID = int64(f)
		}
		if !admins[chatID] {
			h.tgAnswerCallback(token, cbID, "Unauthorized")
			return
		}
		h.tgAnswerCallback(token, cbID, "")
		h.handleTGCallback(token, chatID, msgID, data)
		return
	}

	msg, ok := upd["message"].(map[string]any)
	if !ok {
		return
	}
	chat, _ := msg["chat"].(map[string]any)
	chatID := int64(0)
	userMsgID := int64(0)
	if f, ok := chat["id"].(float64); ok {
		chatID = int64(f)
	}
	if f, ok := msg["message_id"].(float64); ok {
		userMsgID = int64(f)
	}
	if !admins[chatID] {
		return
	}

	if doc, ok := msg["document"].(map[string]any); ok {
		fname, _ := doc["file_name"].(string)
		fileID, _ := doc["file_id"].(string)
		lowFn := strings.ToLower(fname)
		if (strings.HasSuffix(lowFn, ".zip") || strings.HasSuffix(lowFn, ".mcbak")) && fileID != "" {
			if !cfg.canBackup() {
				_ = h.tgSendMessage(token, chatID, tgT(cfg, "✕ بخش بکاپ و ریستور در تنظیمات ربات غیرفعال است.", "✕ Backup & Restore is disabled in bot settings."), h.mainMenuKB(cfg))
				return
			}
			h.handleTGBackupUpload(token, chatID, fileID, fname)
			return
		}
	}

	text, _ := msg["text"].(string)
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}

	if strings.HasPrefix(text, "/") {
		h.tgSetWizard(chatID, nil)
		cmd := strings.ToLower(strings.Fields(text)[0])
		if idx := strings.Index(cmd, "@"); idx > 0 {
			cmd = cmd[:idx]
		}
		switch cmd {
		case "/start", "/menu":
			_, _ = h.tgSendMessageID(token, chatID, h.buildMenuHeader(cfg), h.mainMenuKBForChat(cfg, chatID))
		case "/app", "/miniapp":
			if miniURL := h.resolveMiniAppURL(cfg, chatID); miniURL != "" {
				kb := [][]map[string]string{
					{tgWebAppBtn(tgT(cfg, "◈ ورود به مینی‌اپ MControl", "◈ Launch MControl Mini App"), miniURL)},
					{tgBtn(tgT(cfg, "‹ منوی اصلی", "‹ Main Menu"), "mc:menu")},
				}
				_, _ = h.tgSendMessageID(token, chatID, tgT(cfg,
					"<b>مینی‌اپ مدیریت MControl</b>\nبرای کنترل کامل سرورها، تانل‌ها، مانیتورینگ و ابزارها با یک لمس وارد شوید:",
					"<b>MControl Management Mini App</b>\nTap below to open the full visual control panel directly inside Telegram:"), kb)
			} else {
				_, _ = h.tgSendMessageID(token, chatID, tgT(cfg,
					"! آدرس HTTPS مینی‌اپ تنظیم نشده است.\nاز پنل وب (بخش ربات تلگرام) فیلد <b>آدرس HTTPS مینی‌اپ</b> را وارد کنید یا روی پنل دامنه SSL تنظیم نمایید.",
					"! HTTPS Mini App URL is not configured.\nSet the <b>Mini App HTTPS URL</b> in Telegram Bot settings or configure an HTTPS domain on the panel."), h.mainMenuKBForChat(cfg, chatID))
			}
		case "/status":
			_, _ = h.tgSendMessageID(token, chatID, h.buildStatusText(), h.mainMenuKBForChat(cfg, chatID))
		case "/servers":
			if cfg.canServers() {
				h.tgShowServersList(token, chatID, 0, "all", 0)
			} else {
				_ = h.tgSendMessage(token, chatID, tgT(cfg, "✕ دسترسی به بخش سرورها غیرفعال است.", "✕ Servers module is disabled."), h.mainMenuKBForChat(cfg, chatID))
			}
		case "/tunnels":
			if cfg.canTunnels() {
				h.tgShowTunnelsList(token, chatID, 0, 0)
			} else {
				_ = h.tgSendMessage(token, chatID, tgT(cfg, "✕ دسترسی به بخش تانل‌ها غیرفعال است.", "✕ Tunnels module is disabled."), h.mainMenuKBForChat(cfg, chatID))
			}
		case "/backup":
			if !cfg.canBackup() {
				_ = h.tgSendMessage(token, chatID, tgT(cfg, "✕ دسترسی به بخش بکاپ غیرفعال است.", "✕ Backup module is disabled."), h.mainMenuKBForChat(cfg, chatID))
				return
			}
			_ = h.tgSendMessage(token, chatID, tgT(cfg, "▸ در حال ساخت فایل بکاپ رمزنگاری‌شده...", "▸ Creating encrypted backup archive..."), nil)
			if err := h.sendTelegramBackup(chatID, "Manual"); err != nil {
				_ = h.tgSendMessage(token, chatID, "✕ Backup failed: <code>"+tgEsc(err.Error())+"</code>", h.mainMenuKBForChat(cfg, chatID))
			}
		default:
			_, _ = h.tgSendMessageID(token, chatID, h.buildMenuHeader(cfg), h.mainMenuKBForChat(cfg, chatID))
		}
		return
	}

	if wiz := h.tgGetWizard(chatID); wiz != nil {
		h.handleTGWizardText(token, chatID, userMsgID, wiz, text)
		return
	}

	_, _ = h.tgSendMessageID(token, chatID, h.buildMenuHeader(cfg), h.mainMenuKBForChat(cfg, chatID))
}

func (h *Handler) handleTGWizardText(token string, chatID, userMsgID int64, wiz *tgWizard, text string) {
	cfg := h.loadTelegramCfg()
	menuID := wiz.MenuMsgID
	if menuID == 0 {
		menuID = h.tgLastMenuID(chatID)
	}
	switch wiz.Kind {
	case "add_srv":
		h.handleTGAddServerText(token, chatID, userMsgID, menuID, wiz, text)
	case "srv_exec":
		h.handleTGServerExecText(token, chatID, userMsgID, menuID, wiz, text)
	case "new_tun":
		h.handleTGTunnelWizardText(token, chatID, userMsgID, menuID, wiz, text)
	case "smart_tun":
		h.handleTGSmartWizardText(token, chatID, userMsgID, menuID, wiz, text)
	case "edit_tun_ports":
		h.handleTGEditTunnelPortsText(token, chatID, userMsgID, menuID, wiz, text)
	case "add_mon":
		h.handleTGAddMonitorText(token, chatID, userMsgID, menuID, wiz, text)
	case "add_dns":
		h.handleTGAddDNSText(token, chatID, userMsgID, menuID, wiz, text)
	default:
		h.tgSetWizard(chatID, nil)
		h.tgRender(token, chatID, menuID, h.buildMenuHeader(cfg), h.mainMenuKB(cfg))
	}
}

func (h *Handler) handleTGCallback(token string, chatID, msgID int64, data string) {
	cfg := h.loadTelegramCfg()

	switch {
	case data == "mc:noop":
		return

	case data == "mc:menu", data == "mc:cancel":
		h.tgSetWizard(chatID, nil)
		h.tg().mu.Lock()
		if p := h.tg().pendingRestore[chatID]; p != "" {
			_ = os.Remove(p)
			delete(h.tg().pendingRestore, chatID)
		}
		h.tg().mu.Unlock()
		h.tgRender(token, chatID, msgID, h.buildMenuHeader(cfg), h.mainMenuKBForChat(cfg, chatID))

	case data == "mc:status":
		kb := [][]map[string]string{{
			tgBtn(tgT(cfg, "↻ بروزرسانی", "↻ Refresh"), "mc:status"),
			tgBtn(tgT(cfg, "‹ منوی اصلی", "‹ Main Menu"), "mc:menu"),
		}}
		h.tgRender(token, chatID, msgID, h.buildStatusText(), kb)

	case data == "mc:servers":
		if !cfg.canServers() {
			h.tgRender(token, chatID, msgID, tgT(cfg, "✕ ماژول سرورها غیرفعال است.", "✕ Servers module is disabled."), h.mainMenuKB(cfg))
			return
		}
		h.tgShowServersList(token, chatID, msgID, "all", 0)

	case data == "mc:tunnels":
		if !cfg.canTunnels() {
			h.tgRender(token, chatID, msgID, tgT(cfg, "✕ ماژول تانل‌ها غیرفعال است.", "✕ Tunnels module is disabled."), h.mainMenuKB(cfg))
			return
		}
		h.tgShowTunnelsList(token, chatID, msgID, 0)

	case data == "mc:wiz:start":
		if !cfg.canTunnels() {
			h.tgRender(token, chatID, msgID, tgT(cfg, "✕ ماژول تانل‌ها غیرفعال است.", "✕ Tunnels module is disabled."), h.mainMenuKB(cfg))
			return
		}
		h.tgStartManualTunnelWiz(token, chatID, msgID)

	case strings.HasPrefix(data, "mc:srv:"):
		if !cfg.canServers() {
			h.tgRender(token, chatID, msgID, tgT(cfg, "✕ ماژول سرورها غیرفعال است.", "✕ Servers module is disabled."), h.mainMenuKB(cfg))
			return
		}
		h.handleTGServerCallback(token, chatID, msgID, data)

	case strings.HasPrefix(data, "mc:tun:"), strings.HasPrefix(data, "mc:tw:"), strings.HasPrefix(data, "mc:sw:"):
		if !cfg.canTunnels() {
			h.tgRender(token, chatID, msgID, tgT(cfg, "✕ ماژول تانل‌ها غیرفعال است.", "✕ Tunnels module is disabled."), h.mainMenuKB(cfg))
			return
		}
		h.handleTGTunnelCallback(token, chatID, msgID, data)

	case strings.HasPrefix(data, "mc:mon:"):
		if !cfg.canMonitors() {
			h.tgRender(token, chatID, msgID, tgT(cfg, "✕ ماژول مانیتورینگ غیرفعال است.", "✕ Monitors module is disabled."), h.mainMenuKB(cfg))
			return
		}
		h.handleTGMonitorCallback(token, chatID, msgID, data)

	case strings.HasPrefix(data, "mc:dom:"):
		if !cfg.canDomains() {
			h.tgRender(token, chatID, msgID, tgT(cfg, "✕ ماژول دامنه‌ها و SSL غیرفعال است.", "✕ Domains & SSL module is disabled."), h.mainMenuKB(cfg))
			return
		}
		h.handleTGDomainCallback(token, chatID, msgID, data)

	case data == "mc:tools" || data == "mc:backup" || strings.HasPrefix(data, "mc:sb:") || strings.HasPrefix(data, "mc:ob:") || data == "mc:restore:confirm":
		if !cfg.canBackup() && (data == "mc:backup" || strings.HasPrefix(data, "mc:sb:") || data == "mc:restore:confirm") {
			h.tgRender(token, chatID, msgID, tgT(cfg, "✕ ماژول بکاپ غیرفعال است.", "✕ Backup module is disabled."), h.mainMenuKB(cfg))
			return
		}
		h.handleTGToolsCallback(token, chatID, msgID, data)

	case data == "mc:bundle:sync":
		if !cfg.canBackup() && !cfg.canSystem() {
			h.tgRender(token, chatID, msgID, tgT(cfg, "✕ دسترسی به همگام‌سازی باندل غیرفعال است.", "✕ Bundle sync permission is disabled."), h.mainMenuKB(cfg))
			return
		}
		h.handleTGSystemCallback(token, chatID, msgID, data)

	case data == "mc:sys" || data == "mc:updates" || data == "mc:emergency" || strings.HasPrefix(data, "mc:upd:") || strings.HasPrefix(data, "mc:em:") || strings.HasPrefix(data, "mc:lang:"):
		if !cfg.canSystem() && !strings.HasPrefix(data, "mc:lang:") {
			h.tgRender(token, chatID, msgID, tgT(cfg, "✕ ماژول سیستم و آپدیت غیرفعال است.", "✕ System module is disabled."), h.mainMenuKB(cfg))
			return
		}
		h.handleTGSystemCallback(token, chatID, msgID, data)
	}
}

func tgFmtSrc(s updater.SourceStatus) string {
	if s.Error != "" {
		return "error"
	}
	if s.Version == "" {
		return "n/a"
	}
	if s.Available {
		return "v" + s.Version + " (new)"
	}
	return "v" + s.Version + " (latest)"
}

func tgFmtBeta(b updater.BetaStatus) string {
	if b.Error != "" {
		return "error"
	}
	if b.Build == 0 {
		return "n/a"
	}
	if b.Available {
		return fmt.Sprintf("v%s · Beta #%d (new)", b.Version, b.Build)
	}
	return fmt.Sprintf("v%s · Beta #%d (latest)", b.Version, b.Build)
}

func (h *Handler) handleTGBackupUpload(token string, chatID int64, fileID, fname string) {
	cfg := h.loadTelegramCfg()
	info, _, err := h.tgAPIJSON(token, "getFile", map[string]any{"file_id": fileID}, 15*time.Second)
	if err != nil {
		_ = h.tgSendMessage(token, chatID, "✕ Could not fetch file info: "+tgEsc(err.Error()), nil)
		return
	}
	resMap, _ := info["result"].(map[string]any)
	filePath, _ := resMap["file_path"].(string)
	if filePath == "" {
		return
	}
	dlURL := fmt.Sprintf("https://api.telegram.org/file/bot%s/%s", token, filePath)
	raw, _, err := h.tgHTTPDo(func() (*http.Request, error) {
		return http.NewRequest("GET", dlURL, nil)
	}, 45*time.Second)
	if err != nil {
		_ = h.tgSendMessage(token, chatID, "✕ Download failed: "+tgEsc(err.Error()), nil)
		return
	}
	wasEncrypted := false
	if bytes.HasPrefix(raw, []byte(backupMagic)) {
		wasEncrypted = true
		plain, derr := openBackup(raw, h.backupPassphrase())
		if derr != nil {
			_ = h.tgSendMessage(token, chatID, tgT(cfg,
				"✕ این فایل بکاپ رمزنگاری شده (.mcbak) است و رمز آن با رمز بکاپ فعلی پنل مطابقت ندارد. ابتدا رمز بکاپ را در تنظیمات پنل ست کنید یا از طریق پنل وب ریستور کنید.",
				"✕ This backup is encrypted (.mcbak) and does not match the panel's stored backup passphrase. Set the matching passphrase in Panel Settings or restore via the Web UI."), nil)
			return
		}
		raw = plain
	}
	if !bytes.HasPrefix(raw, []byte("PK")) {
		_ = h.tgSendMessage(token, chatID, "✕ Invalid ZIP / .mcbak backup file.", nil)
		return
	}
	// Quick validate archive contents & checksums
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		_ = h.tgSendMessage(token, chatID, "✕ Corrupt ZIP archive.", nil)
		return
	}
	var meta backupMeta
	hasMeta := false
	var dbData, keyData []byte
	for _, f := range zr.File {
		switch f.Name {
		case "backup-meta.json":
			if mb, merr := readZipEntry(f, 128<<10); merr == nil && json.Unmarshal(mb, &meta) == nil {
				hasMeta = true
			}
		case "mcontrol.db":
			dbData, _ = readZipEntry(f, 128<<20)
		case ".secret.key":
			keyData, _ = readZipEntry(f, 4096)
		}
	}
	if len(dbData) < 16 || !bytes.HasPrefix(dbData, []byte("SQLite format 3\x00")) || len(keyData) < 32 {
		_ = h.tgSendMessage(token, chatID, "✕ This backup does not contain both valid <code>mcontrol.db</code> and <code>.secret.key</code>.", nil)
		return
	}
	if hasMeta && !meta.Full {
		_ = h.tgSendMessage(token, chatID, tgT(cfg,
			"✕ این فایل یک بکاپ انتخابی (Partial) است و برای جلوگیری از پاک شدن اطلاعات، از طریق ربات ریستور نمی‌شود. لطفاً از بخش ریستور پنل وب استفاده کنید.",
			"✕ This is a partial backup archive. To prevent data loss, restore partial backups via the Web Panel."), nil)
		return
	}
	if meta.SHA256DB != "" && sha256HexBytes(dbData) != meta.SHA256DB {
		_ = h.tgSendMessage(token, chatID, "✕ Backup database checksum mismatch (corrupted file).", nil)
		return
	}
	if meta.SHA256Key != "" && sha256HexBytes(keyData) != meta.SHA256Key {
		_ = h.tgSendMessage(token, chatID, "✕ Backup key checksum mismatch (corrupted file).", nil)
		return
	}
	tmp, err := os.CreateTemp("", "mc-tg-restore-*.zip")
	if err != nil {
		return
	}
	_ = os.Chmod(tmp.Name(), 0600)
	_, _ = tmp.Write(raw)
	_ = tmp.Close()

	h.tg().mu.Lock()
	if old := h.tg().pendingRestore[chatID]; old != "" {
		_ = os.Remove(old)
	}
	h.tg().pendingRestore[chatID] = tmp.Name()
	h.tg().mu.Unlock()

	encBadge := ""
	if wasEncrypted {
		encBadge = " · 🔐 Decrypted"
	}
	_ = h.tgSendMessage(token, chatID, fmt.Sprintf("<b>Valid MControl Backup Detected</b> (<code>%s</code>, %.1f KB%s)\n\nConfirm to restore this database & encryption key and restart the panel:", tgEsc(fname), float64(len(raw))/1024.0, encBadge), [][]map[string]string{
		{
			{"text": "! Confirm Restore & Restart", "callback_data": "mc:restore:confirm"},
			{"text": "× Cancel", "callback_data": "mc:menu"},
		},
	})
}

func (h *Handler) applyRestoreZipFromPath(zipPath string) error {
	data, err := os.ReadFile(zipPath)
	if err != nil {
		return err
	}
	if bytes.HasPrefix(data, []byte(backupMagic)) {
		plain, derr := openBackup(data, h.backupPassphrase())
		if derr != nil {
			return derr
		}
		data = plain
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return err
	}
	var meta backupMeta
	hasMeta := false
	var dbData, keyData, certData, tlsKeyData []byte
	var sbBlobs, saasBlobs []backupZipBlob
	var totalUnpacked int64
	const maxRestoreUnpacked = 256 << 20
	for _, f := range zr.File {
		switch {
		case f.Name == "backup-meta.json":
			if mb, merr := readZipEntry(f, 128<<10); merr == nil && json.Unmarshal(mb, &meta) == nil {
				hasMeta = true
			}
		case f.Name == "mcontrol.db":
			dbData, err = readZipEntry(f, 128<<20)
			totalUnpacked += int64(len(dbData))
		case f.Name == ".secret.key":
			keyData, err = readZipEntry(f, 4096)
			totalUnpacked += int64(len(keyData))
		case f.Name == "tls.crt":
			certData, err = readZipEntry(f, 256<<10)
			totalUnpacked += int64(len(certData))
		case f.Name == "tls.key":
			tlsKeyData, err = readZipEntry(f, 256<<10)
			totalUnpacked += int64(len(tlsKeyData))
		case strings.HasPrefix(f.Name, "storage-box/") && !strings.HasSuffix(f.Name, "/"):
			var b []byte
			b, err = readZipEntry(f, 50<<20)
			if err == nil {
				totalUnpacked += int64(len(b))
				sbBlobs = append(sbBlobs, backupZipBlob{name: f.Name, data: b})
			}
		case strings.HasPrefix(f.Name, "saas/") && !strings.HasSuffix(f.Name, "/"):
			var b []byte
			b, err = readZipEntry(f, 64<<20)
			if err == nil {
				totalUnpacked += int64(len(b))
				saasBlobs = append(saasBlobs, backupZipBlob{name: f.Name, data: b})
			}
		}
		if err != nil {
			return err
		}
		if totalUnpacked > maxRestoreUnpacked {
			return fmt.Errorf("backup archive exceeds 256 MB unpacked limit")
		}
	}
	if hasMeta && !meta.Full {
		return fmt.Errorf("cannot full-restore a partial backup archive")
	}
	if len(dbData) < 16 || !bytes.HasPrefix(dbData, []byte("SQLite format 3\x00")) {
		return fmt.Errorf("invalid SQLite DB in backup")
	}
	if len(keyData) < 32 {
		return fmt.Errorf("invalid .secret.key in backup")
	}
	if meta.SHA256DB != "" && sha256HexBytes(dbData) != meta.SHA256DB {
		return fmt.Errorf("backup mcontrol.db checksum mismatch")
	}
	if meta.SHA256Key != "" && sha256HexBytes(keyData) != meta.SHA256Key {
		return fmt.Errorf("backup .secret.key checksum mismatch")
	}
	dbPath := h.store.DBPath()
	tmpDB := dbPath + ".restore.tmp"
	if err := os.WriteFile(tmpDB, dbData, 0600); err != nil {
		return err
	}
	sum, qerr := db.InspectSQLiteBackup(tmpDB)
	if qerr != nil {
		_ = os.Remove(tmpDB)
		return fmt.Errorf("backup DB integrity check failed: %w", qerr)
	}
	if sum.Users == 0 {
		_ = os.Remove(tmpDB)
		return fmt.Errorf("backup DB contains 0 admin users; refusing restore")
	}
	h.Stop()
	if len(certData) > 0 && len(tlsKeyData) > 0 {
		if _, kerr := tls.X509KeyPair(certData, tlsKeyData); kerr == nil {
			_ = os.WriteFile(filepath.Join(h.store.DataDir(), "tls.crt"), certData, 0600)
			_ = os.WriteFile(filepath.Join(h.store.DataDir(), "tls.key"), tlsKeyData, 0600)
		} else {
			log.Printf("telegram restore skipped invalid TLS keypair: %v", kerr)
		}
	}
	if len(sbBlobs) > 0 {
		_ = h.restoreStorageBoxZipEntries(sbBlobs, true)
	}
	if len(saasBlobs) > 0 {
		_ = h.restoreSaaSTenantZipEntries(saasBlobs, true)
	}
	if sum.PanelPort != "" {
		reconcileRestoredMasterHost(sum.PanelPort)
	}
	if err := h.store.ReplaceFiles(tmpDB, keyData); err != nil {
		_ = os.Remove(tmpDB)
		return err
	}
	return nil
}

func (h *Handler) canSendAlert(key string) bool {
	return h.canSendAlertWithTTL(key, 15*time.Minute)
}

func (h *Handler) canSendAlertWithTTL(key string, ttl time.Duration) bool {
	h.tg().mu.Lock()
	defer h.tg().mu.Unlock()
	if last, ok := h.tg().alertCooldown[key]; ok && time.Since(last) < ttl {
		return false
	}
	h.tg().alertCooldown[key] = time.Now()
	return true
}

func (h *Handler) StartTelegramBot() {
	if raw := h.store.GetSetting("telegram_last_backup_at"); raw != "" {
		if ts, err := strconv.ParseInt(raw, 10, 64); err == nil {
			h.tg().lastBackupAt = ts
		}
	}

	// 1. Long-polling worker
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[telegram-poll] panic recovered: %v", r)
			}
		}()
		var offset int64
		for {
			if h.isStopped() {
				return
			}
			cfg := h.loadTelegramCfg()
			if !cfg.Enabled || strings.TrimSpace(cfg.BotToken) == "" {
				h.tg().mu.Lock()
				h.tg().connected = false
				h.tg().botUsername = ""
				h.tg().mu.Unlock()
				select {
				case <-h.stopCh:
					return
				case <-h.tg().reloadCh:
				case <-time.After(5 * time.Second):
				}
				continue
			}

			h.tg().mu.Lock()
			isConn := h.tg().connected
			h.tg().mu.Unlock()
			if !isConn {
				res, viaOB, err := h.tgAPIJSON(cfg.BotToken, "getMe", nil, 10*time.Second)
				h.tg().mu.Lock()
				if err != nil {
					h.tg().connected = false
					h.tg().lastError = err.Error()
					h.tg().viaOutbound = viaOB
				} else {
					h.tg().connected = true
					h.tg().lastError = ""
					h.tg().viaOutbound = viaOB
					if r, ok := res["result"].(map[string]any); ok {
						h.tg().botUsername, _ = r["username"].(string)
					}
				}
				h.tg().mu.Unlock()
				if err != nil {
					select {
					case <-h.stopCh:
						return
					case <-h.tg().reloadCh:
					case <-time.After(10 * time.Second):
					}
					continue
				}
				_ = h.tgSyncCommands(cfg.BotToken, cfg)
			}

			res, viaOB, err := h.tgAPIJSON(cfg.BotToken, "getUpdates", map[string]any{
				"offset":  offset,
				"timeout": 25,
			}, 35*time.Second)
			if err != nil {
				h.tg().mu.Lock()
				h.tg().connected = false
				h.tg().lastError = err.Error()
				h.tg().viaOutbound = viaOB
				h.tg().mu.Unlock()
				select {
				case <-h.stopCh:
					return
				case <-h.tg().reloadCh:
				case <-time.After(6 * time.Second):
				}
				continue
			}
			h.tg().mu.Lock()
			h.tg().connected = true
			h.tg().lastError = ""
			h.tg().viaOutbound = viaOB
			h.tg().mu.Unlock()

			admins := parseAdminIDs(cfg.AdminIDs)
			if list, ok := res["result"].([]any); ok {
				for _, item := range list {
					if upd, ok := item.(map[string]any); ok {
						if uid, ok := upd["update_id"].(float64); ok {
							if int64(uid) >= offset {
								offset = int64(uid) + 1
							}
						}
						go func(tok string, u map[string]any, adm map[int64]bool) {
							defer func() {
								if r := recover(); r != nil {
									log.Printf("[telegram-update] panic recovered: %v", r)
								}
							}()
							h.handleTGUpdate(tok, u, adm)
						}(cfg.BotToken, upd, admins)
					}
				}
			}
		}
	}()

	// 2. Scheduler: Auto-Backuper + Smart Alerts + Domain Expiry + Daily Digest
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[telegram-sched] panic recovered: %v", r)
			}
		}()
		iranTZ := time.FixedZone("IRST", 3*3600+30*60)
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-h.stopCh:
				return
			case <-ticker.C:
			}
			if h.isStopped() {
				return
			}
			cfg := h.loadTelegramCfg()
			if !cfg.Enabled || strings.TrimSpace(cfg.BotToken) == "" {
				continue
			}
			adminChats := tgAdminChatIDs(cfg)
			if len(adminChats) == 0 {
				continue
			}

			if cfg.AutoBackupHours > 0 {
				h.tg().mu.Lock()
				lastB := h.tg().lastBackupAt
				lastTry := h.tg().lastBackupAttemptAt
				h.tg().mu.Unlock()
				if time.Since(time.Unix(lastB, 0)) >= time.Duration(cfg.AutoBackupHours)*time.Hour && time.Since(time.Unix(lastTry, 0)) >= 15*time.Minute {
					h.tg().mu.Lock()
					h.tg().lastBackupAttemptAt = time.Now().Unix()
					h.tg().mu.Unlock()
					if err := h.sendTelegramBackup(0, fmt.Sprintf("Auto %dh", cfg.AutoBackupHours)); err != nil {
						log.Printf("[telegram] auto-backup failed (will retry in 15m): %v", err)
					}
				}
			}

			if cfg.AlertServers {
				srvs, _ := h.store.ListServers()
				for _, s := range srvs {
					h.tg().mu.Lock()
					if h.tg().srvAlertedDown == nil {
						h.tg().srvAlertedDown = map[int64]bool{}
					}
					prev := h.tg().srvPrevStatus[s.ID]
					h.tg().srvPrevStatus[s.ID] = s.Status
					wasAlerted := h.tg().srvAlertedDown[s.ID]
					h.tg().mu.Unlock()

					if prev == "online" && s.Status == "offline" && h.canSendAlertWithTTL(fmt.Sprintf("srv-down-%d", s.ID), 30*time.Minute) {
						h.tg().mu.Lock()
						h.tg().srvAlertedDown[s.ID] = true
						h.tg().mu.Unlock()
						kb := [][]map[string]string{{
							tgBtn(tgT(cfg, "↻ تست اتصال", "↻ Probe"), fmt.Sprintf("mc:srv:probe:%d", s.ID)),
							tgBtn(tgT(cfg, "▪ مشاهده سرور", "▪ View Server"), fmt.Sprintf("mc:srv:view:%d", s.ID)),
						}}
						h.tgBroadcastAdmins(cfg,
							fmt.Sprintf("○ <b>%s:</b> %s (<code>%s</code>)\nError: <code>%s</code>",
								tgT(cfg, "سرور آفلاین شد", "Server OFFLINE"), tgEsc(s.Name), tgEsc(s.Host), tgEsc(s.LastError)),
							kb)
					} else if prev == "offline" && s.Status == "online" && wasAlerted {
						h.tg().mu.Lock()
						delete(h.tg().srvAlertedDown, s.ID)
						h.tg().mu.Unlock()
						h.tgBroadcastAdmins(cfg,
							fmt.Sprintf("● <b>%s:</b> %s (<code>%s</code>)",
								tgT(cfg, "سرور آنلاین شد", "Server RECOVERED"), tgEsc(s.Name), tgEsc(s.Host)),
							nil)
					}
				}
			}

			if cfg.AlertTunnels {
				tuns, _ := h.store.ListTunnels()
				for _, t := range tuns {
					if t.Status == "error" && h.canSendAlertWithTTL(fmt.Sprintf("tun-err-%d", t.ID), 60*time.Minute) {
						kb := [][]map[string]string{{
							tgBtn(tgT(cfg, "↻ ریستارت تانل", "↻ Restart Tunnel"), fmt.Sprintf("mc:tun:act:%d:restart", t.ID)),
							tgBtn(tgT(cfg, "≡ لاگ‌ها", "≡ Logs"), fmt.Sprintf("mc:tun:act:%d:logs", t.ID)),
						}}
						h.tgBroadcastAdmins(cfg,
							fmt.Sprintf("! <b>%s:</b> %s (#%d)\n▪ Route: %s ⇄ %s\n▪ Engine: <code>%s</code>",
								tgT(cfg, "اختلال تانل", "Tunnel Down"),
								tgEsc(t.Name), t.ID, tgEsc(t.IranName), tgEsc(t.ForeignName), strings.ToUpper(t.Engine)),
							kb)
					}
				}
			}

			if cfg.AlertDomainExpiry && h.canSendAlertWithTTL("dom-exp-sweep", 6*time.Hour) {
				go func(bCfg telegramConfig) {
					cache := h.loadCFCache()
					for _, z := range cache.Zones {
						ex := h.lookupOneDomainExpiry(z.Name, false)
						if ex.ExpiresAt != "" && ex.DaysLeft <= 30 && h.canSendAlertWithTTL("dom-exp-send-"+z.Name, 24*time.Hour) {
							h.tgBroadcastAdmins(bCfg,
								fmt.Sprintf("! <b>%s:</b> <code>%s</code>\n▪ Expires: <code>%s</code> (%d days left)",
									tgT(bCfg, "هشدار انقضای دامنه", "Domain Expiry Alert"),
									tgEsc(z.Name), tgEsc(ex.ExpiresAt), ex.DaysLeft),
								nil)
						}
					}
				}(cfg)
			}

			if cfg.DailyDigest {
				nowIR := time.Now().In(iranTZ)
				today := nowIR.Format("2006-01-02")
				h.tg().mu.Lock()
				already := h.tg().lastDigestDate == today
				h.tg().mu.Unlock()
				if !already && nowIR.Hour() == cfg.DigestHour {
					h.tg().mu.Lock()
					h.tg().lastDigestDate = today
					h.tg().mu.Unlock()
					h.tgBroadcastAdmins(cfg, "<b>"+tgT(cfg, "گزارش روزانه سیستم (IRST)", "Daily Summary Digest (IRST)")+"</b>\n\n"+h.buildStatusText(), h.mainMenuKB(cfg))
				}
			}
		}
	}()
}

// ---------------------------------------------------------------------------
// HTTP API Endpoints for the Telegram Panel Section
// ---------------------------------------------------------------------------

func (h *Handler) handleTelegramStatus(w http.ResponseWriter, r *http.Request) {
	cfg := h.loadTelegramCfg()
	masked := cfg
	hasTok := strings.TrimSpace(cfg.BotToken) != ""
	if len(masked.BotToken) > 12 {
		masked.BotToken = masked.BotToken[:6] + "••••••" + masked.BotToken[len(masked.BotToken)-4:]
	}
	h.tg().mu.Lock()
	activeWiz := len(h.tg().wizards)
	resp := map[string]any{
		"ok":                   true,
		"config":               masked,
		"has_token":            hasTok,
		"connected":            h.tg().connected,
		"bot_username":         h.tg().botUsername,
		"via_outbound":         h.tg().viaOutbound,
		"last_error":           h.tg().lastError,
		"last_backup_at":       h.tg().lastBackupAt,
		"active_wizards":       activeWiz,
		"admin_count":          len(parseAdminIDs(cfg.AdminIDs)),
		"resolved_miniapp_url": h.resolveMiniAppBaseURL(cfg),
	}
	h.tg().mu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

type telegramSaveReq struct {
	Enabled            *bool  `json:"enabled"`
	BotToken           string `json:"bot_token"`
	AdminIDs           string `json:"admin_ids"`
	BackupChatID       string `json:"backup_chat_id"`
	AutoBackupHours    *int   `json:"auto_backup_hours"`
	BackupBeforeUpdate *bool  `json:"backup_before_update"`
	AlertServers       *bool  `json:"alert_servers"`
	AlertTunnels       *bool  `json:"alert_tunnels"`
	AlertDomainExpiry  *bool  `json:"alert_domain_expiry"`
	DailyDigest        *bool   `json:"daily_digest"`
	DigestHour         *int    `json:"digest_hour"`
	MiniAppURL         *string `json:"miniapp_url"`
	Language           string  `json:"language"`
	PageSize           *int   `json:"page_size"`
	SingleMessageMode  *bool  `json:"single_message_mode"`
	AutoDeleteSecrets  *bool  `json:"auto_delete_secrets"`
	ConfirmDestructive *bool  `json:"confirm_destructive"`
	AllowServers       *bool  `json:"allow_servers"`
	AllowTunnels       *bool  `json:"allow_tunnels"`
	AllowMonitors      *bool  `json:"allow_monitors"`
	AllowDomains       *bool  `json:"allow_domains"`
	AllowBackup        *bool  `json:"allow_backup"`
	AllowSystem        *bool  `json:"allow_system"`
}

func (h *Handler) handleTelegramSave(w http.ResponseWriter, r *http.Request) {
	req := h.loadTelegramCfg()
	var in telegramSaveReq
	if !readJSON(w, r, &in) {
		return
	}
	if in.Enabled != nil {
		req.Enabled = *in.Enabled
	}
	inTok := strings.TrimSpace(in.BotToken)
	if inTok != "" && !strings.Contains(inTok, "••••") {
		req.BotToken = inTok
	} else if inTok == "" && !req.Enabled {
		req.BotToken = ""
	}
	req.AdminIDs = strings.TrimSpace(in.AdminIDs)
	req.BackupChatID = strings.TrimSpace(in.BackupChatID)
	if in.AutoBackupHours != nil {
		req.AutoBackupHours = *in.AutoBackupHours
	}
	if in.BackupBeforeUpdate != nil {
		req.BackupBeforeUpdate = *in.BackupBeforeUpdate
	}
	if in.AlertServers != nil {
		req.AlertServers = *in.AlertServers
	}
	if in.AlertTunnels != nil {
		req.AlertTunnels = *in.AlertTunnels
	}
	if in.AlertDomainExpiry != nil {
		req.AlertDomainExpiry = *in.AlertDomainExpiry
	}
	if in.DailyDigest != nil {
		req.DailyDigest = *in.DailyDigest
	}
	if in.DigestHour != nil {
		req.DigestHour = *in.DigestHour
	}
	if req.DigestHour < 0 || req.DigestHour > 23 {
		req.DigestHour = 0
	}
	if in.MiniAppURL != nil {
		req.MiniAppURL = strings.TrimSpace(*in.MiniAppURL)
	}
	if in.Language == "en" || in.Language == "fa" {
		req.Language = in.Language
	}
	if in.PageSize != nil && *in.PageSize > 0 {
		req.PageSize = *in.PageSize
	}
	req.PageSize = req.pageSize()
	if in.SingleMessageMode != nil {
		req.SingleMessageMode = in.SingleMessageMode
	}
	if in.AutoDeleteSecrets != nil {
		req.AutoDeleteSecrets = in.AutoDeleteSecrets
	}
	if in.ConfirmDestructive != nil {
		req.ConfirmDestructive = in.ConfirmDestructive
	}
	if in.AllowServers != nil {
		req.AllowServers = in.AllowServers
	}
	if in.AllowTunnels != nil {
		req.AllowTunnels = in.AllowTunnels
	}
	if in.AllowMonitors != nil {
		req.AllowMonitors = in.AllowMonitors
	}
	if in.AllowDomains != nil {
		req.AllowDomains = in.AllowDomains
	}
	if in.AllowBackup != nil {
		req.AllowBackup = in.AllowBackup
	}
	if in.AllowSystem != nil {
		req.AllowSystem = in.AllowSystem
	}
	h.saveTelegramCfg(req)

	h.tg().mu.Lock()
	h.tg().connected = false
	h.tg().lastError = ""
	h.tg().mu.Unlock()
	select {
	case h.tg().reloadCh <- struct{}{}:
	default:
	}

	botUser := ""
	viaOB := false
	if req.Enabled && req.BotToken != "" {
		res, ob, err := h.tgAPIJSON(req.BotToken, "getMe", nil, 10*time.Second)
		viaOB = ob
		if err != nil {
			h.tg().mu.Lock()
			h.tg().lastError = err.Error()
			h.tg().mu.Unlock()
			fail(w, http.StatusBadGateway, "Saved, but Telegram connection failed: "+err.Error())
			return
		}
		if rm, ok := res["result"].(map[string]any); ok {
			botUser, _ = rm["username"].(string)
		}
		h.tg().mu.Lock()
		h.tg().connected = true
		h.tg().botUsername = botUser
		h.tg().viaOutbound = viaOB
		h.tg().mu.Unlock()
		_ = h.tgSyncCommands(req.BotToken, req)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"connected":    req.Enabled && botUser != "",
		"bot_username": botUser,
		"via_outbound": viaOB,
		"message":      "Telegram Bot settings saved & menu synced.",
	})
}

func (h *Handler) handleTelegramTest(w http.ResponseWriter, r *http.Request) {
	cfg := h.loadTelegramCfg()
	if strings.TrimSpace(cfg.BotToken) == "" {
		fail(w, http.StatusBadRequest, "Bot Token is empty. Save settings first.")
		return
	}
	chatID := firstTargetChat(cfg, false)
	if chatID == 0 {
		fail(w, http.StatusBadRequest, "Admin Chat ID is empty.")
		return
	}
	msg := tgT(cfg,
		"✓ <b>اتصال ربات تلگرام MControl برقرار است</b>\nاز دکمه‌های زیر یا دستور <code>/menu</code> برای مدیریت کامل پنل استفاده کنید.",
		"✓ <b>MControl Telegram Bot Connected</b>\nUse the buttons below or send <code>/menu</code> to manage your fleet.",
	)
	if err := h.tgSendMessage(cfg.BotToken, chatID, msg, h.mainMenuKBForChat(cfg, chatID)); err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Test message sent to Telegram!"})
}

func (h *Handler) handleTelegramBackupNow(w http.ResponseWriter, r *http.Request) {
	if err := h.sendTelegramBackup(0, "Panel Manual"); err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Encrypted backup ZIP sent to Telegram!"})
}

func (h *Handler) handleTelegramSyncCommands(w http.ResponseWriter, r *http.Request) {
	cfg := h.loadTelegramCfg()
	if strings.TrimSpace(cfg.BotToken) == "" {
		fail(w, http.StatusBadRequest, "Bot Token is empty. Save settings first.")
		return
	}
	if err := h.tgSyncCommands(cfg.BotToken, cfg); err != nil {
		fail(w, http.StatusBadGateway, "Failed to sync Telegram commands: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Telegram slash commands synced (/menu, /status, /servers, /tunnels, /backup)."})
}
