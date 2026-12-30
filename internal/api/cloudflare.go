package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"bufio"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/htzserv/MControl/internal/updater"
)

type cfConfig struct {
	// Cloudflare independent config
	Enabled         bool   `json:"enabled"`
	AuthMode        string `json:"auth_mode"` // "token" or "global"
	APIToken        string `json:"api_token"`
	Email           string `json:"email"`
	APIKey          string `json:"api_key"`
	AutoSync        bool   `json:"auto_sync"`
	SyncIntervalMin int    `json:"sync_interval_min"` // 1..1440 minutes

	// ArvanCloud independent config
	ArvanEnabled         bool   `json:"arvan_enabled"`
	ArvanAPIKey          string `json:"arvan_api_key"`
	ArvanAutoSync        bool   `json:"arvan_auto_sync"`
	ArvanSyncIntervalMin int    `json:"arvan_sync_interval_min"` // 1..1440 minutes
}

type cfZone struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	Provider string `json:"provider"` // "cloudflare" | "arvan"
}

type cfDNSRecord struct {
	ID         string `json:"id"`
	ZoneID     string `json:"zone_id"`
	ZoneName   string `json:"zone_name"`
	Provider   string `json:"provider"` // "cloudflare" | "arvan"
	Type       string `json:"type"`
	Name       string `json:"name"`
	Content    string `json:"content"`
	TTL        int    `json:"ttl"`
	Proxied    bool   `json:"proxied"`
	ServerID   int64  `json:"server_id,omitempty"`
	ServerName string `json:"server_name,omitempty"`
	ServerRole string `json:"server_role,omitempty"`
}

type cfCache struct {
	SyncedAt      int64         `json:"synced_at"`
	CFSyncedAt    int64         `json:"cf_synced_at"`
	ArvanSyncedAt int64         `json:"arvan_synced_at"`
	Zones         []cfZone      `json:"zones"`
	Records       []cfDNSRecord `json:"records"`
}

var dnsSyncMu sync.Mutex

func clampSyncMin(v int) int {
	if v < 1 {
		return 60
	}
	if v > 1440 {
		return 1440
	}
	return v
}

func (h *Handler) loadCFConfig() cfConfig {
	cfg := cfConfig{
		AuthMode:             "token",
		SyncIntervalMin:      60,
		ArvanSyncIntervalMin: 60,
	}
	loaded := false
	if enc := h.store.GetSetting("cloudflare_cfg_enc"); enc != "" {
		if plain, err := h.store.Decrypt(enc); err == nil && plain != "" {
			_ = json.Unmarshal([]byte(plain), &cfg)
			loaded = true
		}
	}
	if !loaded {
		if raw := h.store.GetSetting("cloudflare_cfg_json"); raw != "" {
			_ = json.Unmarshal([]byte(raw), &cfg)
			// Auto-migrate legacy plaintext credentials to encrypted storage
			h.saveCFConfig(cfg)
		}
	}
	if cfg.AuthMode == "" {
		cfg.AuthMode = "token"
	}
	cfg.SyncIntervalMin = clampSyncMin(cfg.SyncIntervalMin)
	cfg.ArvanSyncIntervalMin = clampSyncMin(cfg.ArvanSyncIntervalMin)
	return cfg
}

func (h *Handler) saveCFConfig(cfg cfConfig) {
	defer h.invalidateCFStatusCache()
	if b, err := json.Marshal(cfg); err == nil {
		if enc, e2 := h.store.Encrypt(string(b)); e2 == nil {
			_ = h.store.SetSetting("cloudflare_cfg_enc", enc)
			_ = h.store.SetSetting("cloudflare_cfg_json", "")
		}
	}
}

func arvanSubName(recName, domain string) string {
	n := strings.TrimSpace(recName)
	d := strings.TrimSpace(domain)
	ln, ld := strings.ToLower(n), strings.ToLower(d)
	if ln == "" || ln == "@" || ln == ld {
		return "@"
	}
	suf := "." + ld
	if strings.HasSuffix(ln, suf) {
		sub := strings.TrimRight(n[:len(n)-len(suf)], ".")
		if sub == "" {
			return "@"
		}
		return sub
	}
	return strings.TrimRight(n, ".")
}

func (h *Handler) loadCFCache() cfCache {
	raw := h.store.GetSetting("cloudflare_cache_json")
	c := cfCache{Zones: []cfZone{}, Records: []cfDNSRecord{}}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &c)
	}
	if c.Zones == nil {
		c.Zones = []cfZone{}
	}
	if c.Records == nil {
		c.Records = []cfDNSRecord{}
	}
	for i := range c.Zones {
		if c.Zones[i].Provider == "" {
			c.Zones[i].Provider = "cloudflare"
		}
	}
	for i := range c.Records {
		if c.Records[i].Provider == "" {
			c.Records[i].Provider = "cloudflare"
		}
	}
	return c
}

func (h *Handler) invalidateCFStatusCache() {
	h.cfCacheMu.Lock()
	h.cfCacheJSON = nil
	h.cfCacheAt = time.Time{}
	h.cfCacheMu.Unlock()
}

func (h *Handler) buildCFStatusJSON() ([]byte, error) {
	cfg := h.loadCFConfig()
	masked := cfg
	masked.APIToken = maskSecret(cfg.APIToken)
	masked.APIKey = maskSecret(cfg.APIKey)
	masked.ArvanAPIKey = maskSecret(cfg.ArvanAPIKey)
	cache := h.loadCFCache()
	matched, srvDomains := h.matchRecordsWithServers(cache.Records)
	payload, err := json.Marshal(map[string]any{
		"ok":              true,
		"config":          masked,
		"synced_at":       cache.SyncedAt,
		"cf_synced_at":    cache.CFSyncedAt,
		"arvan_synced_at": cache.ArvanSyncedAt,
		"zones":           cache.Zones,
		"records":         matched,
		"server_domains":  srvDomains,
	})
	if err != nil {
		return nil, err
	}
	h.cfCacheMu.Lock()
	h.cfCacheJSON = payload
	h.cfCacheAt = time.Now()
	h.cfCacheMu.Unlock()
	return payload, nil
}

func (h *Handler) saveCFCache(c cfCache) {
	if b, err := json.Marshal(c); err == nil {
		_ = h.store.SetSetting("cloudflare_cache_json", string(b))
	}
	h.invalidateCFStatusCache()
}

func (h *Handler) cfHTTPDo(method, urlStr string, cfg cfConfig, payload any) ([]byte, error) {
	raw, _, err := h.cfHTTPDoCode(method, urlStr, cfg, payload)
	return raw, err
}

// cfHTTPDoCode performs a Cloudflare API call and also returns the HTTP status code.
func (h *Handler) cfHTTPDoCode(method, urlStr string, cfg cfConfig, payload any) ([]byte, int, error) {
	var bodyBytes []byte
	if payload != nil {
		bodyBytes, _ = json.Marshal(payload)
	}
	buildReq := func() (*http.Request, error) {
		var rdr io.Reader
		if bodyBytes != nil {
			rdr = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequest(method, urlStr, rdr)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		if cfg.AuthMode == "global" && cfg.Email != "" && cfg.APIKey != "" {
			req.Header.Set("X-Auth-Email", cfg.Email)
			req.Header.Set("X-Auth-Key", cfg.APIKey)
		} else {
			req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
		}
		return req, nil
	}
	if proxy := h.cloudflareSocksProxy(); proxy != "" {
		if req, err := buildReq(); err == nil {
			client := updater.MakeHTTPClient(15*time.Second, proxy)
			if resp, err := client.Do(req); err == nil {
				raw, rerr := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
				resp.Body.Close()
				if rerr == nil {
					return raw, resp.StatusCode, nil
				}
			}
		}
	}
	req, err := buildReq()
	if err != nil {
		return nil, 0, err
	}
	client := updater.MakeHTTPClient(15*time.Second, "")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	return raw, resp.StatusCode, err
}

func (h *Handler) arvanHTTPDo(method, urlStr, apiKey string, payload any) ([]byte, int, error) {
	var rdr io.Reader
	if payload != nil {
		b, _ := json.Marshal(payload)
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, urlStr, rdr)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	key := strings.TrimSpace(apiKey)
	if !strings.HasPrefix(strings.ToLower(key), "apikey ") {
		key = "Apikey " + key
	}
	req.Header.Set("Authorization", key)
	client := updater.MakeHTTPClient(15*time.Second, "")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	return raw, resp.StatusCode, err
}

func parseCFError(raw []byte) (bool, string) {
	var env struct {
		Success bool `json:"success"`
		Errors  []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return false, "invalid Cloudflare API response"
	}
	if env.Success {
		return true, ""
	}
	if len(env.Errors) > 0 {
		return false, env.Errors[0].Message
	}
	return false, "Cloudflare API request failed"
}

func extractArvanValue(recType string, val any) string {
	switch v := val.(type) {
	case string:
		return v
	case map[string]any:
		for _, k := range []string{"host", "ip", "text", "value"} {
			if s, ok := v[k].(string); ok && s != "" {
				return s
			}
		}
	case []any:
		var parts []string
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				for _, k := range []string{"ip", "host", "text", "value"} {
					if s, ok := m[k].(string); ok && s != "" {
						parts = append(parts, s)
						break
					}
				}
			} else if s, ok := item.(string); ok && s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ", ")
	}
	return ""
}

func buildArvanPayload(recType, name, content string, ttl int, proxied bool) map[string]any {
	rt := strings.ToLower(strings.TrimSpace(recType))
	if ttl < 120 {
		ttl = 120
	}
	var val any
	switch rt {
	case "a", "aaaa":
		var items []map[string]any
		for _, part := range strings.Split(content, ",") {
			ip := strings.TrimSpace(part)
			if ip != "" {
				items = append(items, map[string]any{"ip": ip})
			}
		}
		if len(items) == 0 {
			items = []map[string]any{{"ip": strings.TrimSpace(content)}}
		}
		val = items
	case "cname":
		val = map[string]any{"host": content, "host_header": "source"}
	case "txt":
		val = map[string]any{"text": content}
	default:
		val = map[string]any{"value": content}
	}
	return map[string]any{
		"type":  rt,
		"name":  name,
		"value": val,
		"ttl":   ttl,
		"cloud": proxied,
	}
}

func (h *Handler) fetchCloudflareData(cfg cfConfig) ([]cfZone, []cfDNSRecord, error) {
	if (cfg.AuthMode == "global" && (cfg.Email == "" || cfg.APIKey == "")) || (cfg.AuthMode != "global" && cfg.APIToken == "") {
		return nil, nil, fmt.Errorf("Cloudflare credentials are incomplete")
	}
	var allZones []cfZone
	for page := 1; page <= 20; page++ {
		u := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones?per_page=50&page=%d", page)
		rawZ, err := h.cfHTTPDo("GET", u, cfg, nil)
		if err != nil {
			if page == 1 {
				return nil, nil, err
			}
			break
		}
		if ok, msg := parseCFError(rawZ); !ok {
			if page == 1 {
				return nil, nil, fmt.Errorf("Cloudflare: %s", msg)
			}
			break
		}
		var zResp struct {
			Result     []cfZone `json:"result"`
			ResultInfo struct {
				TotalPages int `json:"total_pages"`
			} `json:"result_info"`
		}
		_ = json.Unmarshal(rawZ, &zResp)
		allZones = append(allZones, zResp.Result...)
		if len(zResp.Result) == 0 || zResp.ResultInfo.TotalPages <= page {
			break
		}
	}

	var zones []cfZone
	var recs []cfDNSRecord
	for _, z := range allZones {
		z.Provider = "cloudflare"
		zones = append(zones, z)
		for rPage := 1; rPage <= 10; rPage++ {
			u := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records?per_page=500&page=%d", url.PathEscape(z.ID), rPage)
			rawR, err := h.cfHTTPDo("GET", u, cfg, nil)
			if err != nil {
				break
			}
			if ok, _ := parseCFError(rawR); !ok {
				break
			}
			var rResp struct {
				Result []struct {
					ID      string `json:"id"`
					Type    string `json:"type"`
					Name    string `json:"name"`
					Content string `json:"content"`
					TTL     int    `json:"ttl"`
					Proxied bool   `json:"proxied"`
				} `json:"result"`
				ResultInfo struct {
					TotalPages int `json:"total_pages"`
				} `json:"result_info"`
			}
			_ = json.Unmarshal(rawR, &rResp)
			for _, rec := range rResp.Result {
				recs = append(recs, cfDNSRecord{
					ID:       rec.ID,
					ZoneID:   z.ID,
					ZoneName: z.Name,
					Provider: "cloudflare",
					Type:     rec.Type,
					Name:     rec.Name,
					Content:  rec.Content,
					TTL:      rec.TTL,
					Proxied:  rec.Proxied,
				})
			}
			if len(rResp.Result) == 0 || rResp.ResultInfo.TotalPages <= rPage {
				break
			}
		}
	}
	return zones, recs, nil
}

func (h *Handler) fetchArvanData(cfg cfConfig) ([]cfZone, []cfDNSRecord, error) {
	if strings.TrimSpace(cfg.ArvanAPIKey) == "" {
		return nil, nil, fmt.Errorf("ArvanCloud API Key is empty")
	}
	rawD, code, err := h.arvanHTTPDo("GET", "https://napi.arvancloud.ir/cdn/4.0/domains?per_page=100", cfg.ArvanAPIKey, nil)
	if err != nil {
		return nil, nil, err
	}
	if code < 200 || code >= 300 {
		snippet := strings.TrimSpace(string(rawD))
		if len(snippet) > 160 {
			snippet = snippet[:160]
		}
		return nil, nil, fmt.Errorf("ArvanCloud HTTP %d: %s", code, snippet)
	}
	var dResp struct {
		Data []struct {
			ID     string `json:"id"`
			Domain string `json:"domain"`
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rawD, &dResp)

	var zones []cfZone
	var recs []cfDNSRecord
	for _, d := range dResp.Data {
		if d.Domain == "" {
			d.Domain = d.Name
		}
		if d.Domain == "" {
			continue
		}
		zID := "arvan:" + d.Domain
		zones = append(zones, cfZone{
			ID:       zID,
			Name:     d.Domain,
			Status:   d.Status,
			Provider: "arvan",
		})
		u := fmt.Sprintf("https://napi.arvancloud.ir/cdn/4.0/domains/%s/dns-records?per_page=500", url.PathEscape(d.Domain))
		rawR, rCode, rErr := h.arvanHTTPDo("GET", u, cfg.ArvanAPIKey, nil)
		if rErr != nil || rCode < 200 || rCode >= 300 {
			continue
		}
		var rResp struct {
			Data []struct {
				ID    string `json:"id"`
				Type  string `json:"type"`
				Name  string `json:"name"`
				Value any    `json:"value"`
				TTL   int    `json:"ttl"`
				Cloud bool   `json:"cloud"`
			} `json:"data"`
		}
		_ = json.Unmarshal(rawR, &rResp)
		for _, rec := range rResp.Data {
			fullName := rec.Name
			if fullName == "@" || fullName == "" {
				fullName = d.Domain
			} else if !strings.HasSuffix(strings.ToLower(fullName), "."+strings.ToLower(d.Domain)) && !strings.EqualFold(fullName, d.Domain) {
				fullName = fullName + "." + d.Domain
			}
			recs = append(recs, cfDNSRecord{
				ID:       rec.ID,
				ZoneID:   zID,
				ZoneName: d.Domain,
				Provider: "arvan",
				Type:     strings.ToUpper(rec.Type),
				Name:     fullName,
				Content:  extractArvanValue(rec.Type, rec.Value),
				TTL:      rec.TTL,
				Proxied:  rec.Cloud,
			})
		}
	}
	return zones, recs, nil
}

// syncDNSProvider syncs "cloudflare", "arvan", or "all" (""), preserving the other provider's cached data.
func (h *Handler) syncDNSProvider(cfg cfConfig, provider string) (cfCache, error) {
	dnsSyncMu.Lock()
	defer dnsSyncMu.Unlock()

	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider == "" {
		provider = "all"
	}

	cur := h.loadCFCache()
	now := time.Now().Unix()

	keepZones := func(excludeProv string) []cfZone {
		var out []cfZone
		for _, z := range cur.Zones {
			if z.Provider != excludeProv {
				out = append(out, z)
			}
		}
		return out
	}
	keepRecs := func(excludeProv string) []cfDNSRecord {
		var out []cfDNSRecord
		for _, r := range cur.Records {
			if r.Provider != excludeProv {
				out = append(out, r)
			}
		}
		return out
	}

	switch provider {
	case "cloudflare":
		if !cfg.Enabled {
			cur.Zones = keepZones("cloudflare")
			cur.Records = keepRecs("cloudflare")
			h.saveCFCache(cur)
			return cur, nil
		}
		z, r, err := h.fetchCloudflareData(cfg)
		if err != nil {
			return cur, err
		}
		cur.Zones = append(keepZones("cloudflare"), z...)
		cur.Records = append(keepRecs("cloudflare"), r...)
		cur.CFSyncedAt = now
		cur.SyncedAt = now
		h.saveCFCache(cur)
		return cur, nil

	case "arvan":
		if !cfg.ArvanEnabled {
			cur.Zones = keepZones("arvan")
			cur.Records = keepRecs("arvan")
			h.saveCFCache(cur)
			return cur, nil
		}
		z, r, err := h.fetchArvanData(cfg)
		if err != nil {
			return cur, err
		}
		cur.Zones = append(keepZones("arvan"), z...)
		cur.Records = append(keepRecs("arvan"), r...)
		cur.ArvanSyncedAt = now
		cur.SyncedAt = now
		h.saveCFCache(cur)
		return cur, nil

	default:
		var errs []string
		didAny := false
		if cfg.Enabled {
			didAny = true
			if z, r, err := h.fetchCloudflareData(cfg); err == nil {
				cur.Zones = append(keepZones("cloudflare"), z...)
				cur.Records = append(keepRecs("cloudflare"), r...)
				cur.CFSyncedAt = now
				cur.SyncedAt = now
			} else {
				errs = append(errs, err.Error())
			}
		} else {
			cur.Zones = keepZones("cloudflare")
			cur.Records = keepRecs("cloudflare")
		}
		if cfg.ArvanEnabled {
			didAny = true
			if z, r, err := h.fetchArvanData(cfg); err == nil {
				cur.Zones = append(keepZones("arvan"), z...)
				cur.Records = append(keepRecs("arvan"), r...)
				cur.ArvanSyncedAt = now
				cur.SyncedAt = now
			} else {
				errs = append(errs, err.Error())
			}
		} else {
			cur.Zones = keepZones("arvan")
			cur.Records = keepRecs("arvan")
		}
		if !didAny {
			return cur, fmt.Errorf("enable Cloudflare or ArvanCloud API first")
		}
		h.saveCFCache(cur)
		if len(cur.Zones) == 0 && len(errs) > 0 {
			return cur, fmt.Errorf("%s", strings.Join(errs, " | "))
		}
		return cur, nil
	}
}

func (h *Handler) matchRecordsWithServers(records []cfDNSRecord) ([]cfDNSRecord, map[int64][]string) {
	srvs, _ := h.store.ListServers()
	type srvInfo struct {
		id   int64
		name string
		role string
	}
	ipMap := map[string]srvInfo{}
	for _, s := range srvs {
		info := srvInfo{id: s.ID, name: s.Name, role: s.Role}
		for _, cand := range []string{s.Host, s.IPv4, s.IPv6} {
			c := strings.ToLower(strings.TrimSpace(cand))
			if c != "" && c != "n/a" {
				ipMap[c] = info
			}
		}
	}

	srvDomains := map[int64][]string{}
	seen := map[string]bool{}
	out := make([]cfDNSRecord, len(records))
	for i, r := range records {
		out[i] = r
		if r.Type == "A" || r.Type == "AAAA" {
			for _, part := range strings.Split(r.Content, ",") {
				ip := strings.ToLower(strings.TrimSpace(part))
				if info, ok := ipMap[ip]; ok {
					out[i].ServerID = info.id
					out[i].ServerName = info.name
					out[i].ServerRole = info.role
					k := fmt.Sprintf("%d|%s", info.id, r.Name)
					if !seen[k] {
						seen[k] = true
						srvDomains[info.id] = append(srvDomains[info.id], r.Name)
					}
					break
				}
			}
		}
	}
	return out, srvDomains
}

func (h *Handler) handleCFStatus(w http.ResponseWriter, r *http.Request) {
	force := r.URL.Query().Get("force") == "1"
	if !force {
		h.cfCacheMu.RLock()
		cached := h.cfCacheJSON
		age := time.Since(h.cfCacheAt)
		h.cfCacheMu.RUnlock()
		if len(cached) > 0 && age < 15*time.Second {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(cached)
			return
		}
	}
	payload, err := h.buildCFStatusJSON()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

func (h *Handler) handleCFSave(w http.ResponseWriter, r *http.Request) {
	if err := h.checkLicenseFeature("domains"); err != nil {
		fail(w, http.StatusPaymentRequired, err.Error())
		return
	}
	var req struct {
		Provider             string `json:"provider"` // "cloudflare" | "arvan" | "all"
		Enabled              bool   `json:"enabled"`
		AuthMode             string `json:"auth_mode"`
		APIToken             string `json:"api_token"`
		Email                string `json:"email"`
		APIKey               string `json:"api_key"`
		AutoSync             bool   `json:"auto_sync"`
		SyncIntervalMin      int    `json:"sync_interval_min"`
		ArvanEnabled         bool   `json:"arvan_enabled"`
		ArvanAPIKey          string `json:"arvan_api_key"`
		ArvanAutoSync        bool   `json:"arvan_auto_sync"`
		ArvanSyncIntervalMin int    `json:"arvan_sync_interval_min"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	prov := strings.ToLower(strings.TrimSpace(req.Provider))
	if prov == "" {
		prov = "all"
	}

	cfg := h.loadCFConfig()
	if prov == "cloudflare" || prov == "all" {
		cfg.Enabled = req.Enabled
		cfg.AuthMode = req.AuthMode
		if cfg.AuthMode != "global" {
			cfg.AuthMode = "token"
		}
		cfg.APIToken = keepOrUpdateSecret(req.APIToken, cfg.APIToken)
		cfg.Email = strings.TrimSpace(req.Email)
		cfg.APIKey = keepOrUpdateSecret(req.APIKey, cfg.APIKey)
		cfg.AutoSync = req.AutoSync
		cfg.SyncIntervalMin = clampSyncMin(req.SyncIntervalMin)
	}
	if prov == "arvan" || prov == "all" {
		cfg.ArvanEnabled = req.ArvanEnabled
		cfg.ArvanAPIKey = keepOrUpdateSecret(req.ArvanAPIKey, cfg.ArvanAPIKey)
		cfg.ArvanAutoSync = req.ArvanAutoSync
		cfg.ArvanSyncIntervalMin = clampSyncMin(req.ArvanSyncIntervalMin)
	}
	h.saveCFConfig(cfg)

	cache, err := h.syncDNSProvider(cfg, prov)
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	matched, srvDomains := h.matchRecordsWithServers(cache.Records)
	msg := fmt.Sprintf("Saved & synced! (%d domains, %d records)", len(cache.Zones), len(matched))
	if prov == "cloudflare" {
		msg = "Cloudflare settings saved & synced!"
		if !cfg.Enabled {
			msg = "Cloudflare disabled."
		}
	} else if prov == "arvan" {
		msg = "ArvanCloud settings saved & synced!"
		if !cfg.ArvanEnabled {
			msg = "ArvanCloud disabled."
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"synced_at":       cache.SyncedAt,
		"cf_synced_at":    cache.CFSyncedAt,
		"arvan_synced_at": cache.ArvanSyncedAt,
		"zones":           cache.Zones,
		"records":         matched,
		"server_domains":  srvDomains,
		"message":         msg,
	})
}

func (h *Handler) handleCFSync(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider string `json:"provider"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
	prov := strings.ToLower(strings.TrimSpace(req.Provider))
	if prov == "" {
		prov = "all"
	}
	cfg := h.loadCFConfig()
	if prov == "arvan" && (!cfg.ArvanEnabled || strings.TrimSpace(cfg.ArvanAPIKey) == "") {
		fail(w, http.StatusBadRequest, "Enable ArvanCloud and save your ArvanCloud API Key first.")
		return
	}
	if prov == "cloudflare" && !cfg.Enabled {
		fail(w, http.StatusBadRequest, "Enable Cloudflare and save your API Token first.")
		return
	}
	cache, err := h.syncDNSProvider(cfg, prov)
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	matched, srvDomains := h.matchRecordsWithServers(cache.Records)
	zCnt, rCnt := len(cache.Zones), len(matched)
	lbl := "All DNS providers"
	if prov == "cloudflare" || prov == "arvan" {
		zCnt, rCnt = 0, 0
		for _, z := range cache.Zones {
			if z.Provider == prov {
				zCnt++
			}
		}
		for _, rec := range matched {
			if rec.Provider == prov {
				rCnt++
			}
		}
		if prov == "cloudflare" {
			lbl = "Cloudflare"
		} else {
			lbl = "ArvanCloud"
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"synced_at":       cache.SyncedAt,
		"cf_synced_at":    cache.CFSyncedAt,
		"arvan_synced_at": cache.ArvanSyncedAt,
		"zones":           cache.Zones,
		"records":         matched,
		"server_domains":  srvDomains,
		"message":         fmt.Sprintf("%s synced! (%d domains, %d records)", lbl, zCnt, rCnt),
	})
}


func (h *Handler) removeCachedRecords(ids map[string]bool) {
	dnsSyncMu.Lock()
	defer dnsSyncMu.Unlock()
	cur := h.loadCFCache()
	var kept []cfDNSRecord
	for _, r := range cur.Records {
		if !ids[r.ID] {
			kept = append(kept, r)
		}
	}
	if kept == nil {
		kept = []cfDNSRecord{}
	}
	cur.Records = kept
	h.saveCFCache(cur)
}

func (h *Handler) updateCachedRecordsProxy(ids map[string]bool, proxied bool) {
	dnsSyncMu.Lock()
	defer dnsSyncMu.Unlock()
	cur := h.loadCFCache()
	for i := range cur.Records {
		if ids[cur.Records[i].ID] {
			cur.Records[i].Proxied = proxied
		}
	}
	h.saveCFCache(cur)
}

func (h *Handler) handleCFCreateRecord(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ZoneID  string `json:"zone_id"`
		Type    string `json:"type"`
		Name    string `json:"name"`
		Content string `json:"content"`
		TTL     int    `json:"ttl"`
		Proxied bool   `json:"proxied"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	req.ZoneID = strings.TrimSpace(req.ZoneID)
	req.Type = strings.ToUpper(strings.TrimSpace(req.Type))
	req.Name = strings.TrimSpace(req.Name)
	req.Content = strings.TrimSpace(req.Content)
	if req.ZoneID == "" || req.Type == "" || req.Name == "" || req.Content == "" {
		fail(w, http.StatusBadRequest, "domain, type, name, and content are required")
		return
	}
	cfg := h.loadCFConfig()
	prov := "cloudflare"

	if strings.HasPrefix(req.ZoneID, "arvan:") {
		prov = "arvan"
		domain := strings.TrimPrefix(req.ZoneID, "arvan:")
		sub := arvanSubName(req.Name, domain)
		u := fmt.Sprintf("https://napi.arvancloud.ir/cdn/4.0/domains/%s/dns-records", url.PathEscape(domain))
		raw, code, err := h.arvanHTTPDo("POST", u, cfg.ArvanAPIKey, buildArvanPayload(req.Type, sub, req.Content, req.TTL, req.Proxied))
		if err != nil {
			fail(w, http.StatusBadGateway, err.Error())
			return
		}
		if code < 200 || code >= 300 {
			fail(w, http.StatusBadRequest, fmt.Sprintf("ArvanCloud HTTP %d: %s", code, string(raw)))
			return
		}
	} else {
		if req.TTL <= 0 {
			req.TTL = 1
		}
		u := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records", url.PathEscape(req.ZoneID))
		raw, err := h.cfHTTPDo("POST", u, cfg, map[string]any{
			"type":    req.Type,
			"name":    req.Name,
			"content": req.Content,
			"ttl":     req.TTL,
			"proxied": req.Proxied,
		})
		if err != nil {
			fail(w, http.StatusBadGateway, err.Error())
			return
		}
		if ok, msg := parseCFError(raw); !ok {
			fail(w, http.StatusBadRequest, msg)
			return
		}
	}

	cache, _ := h.syncDNSProvider(cfg, prov)
	matched, srvDomains := h.matchRecordsWithServers(cache.Records)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"zones":          cache.Zones,
		"records":        matched,
		"server_domains": srvDomains,
		"message":        "DNS record created!",
	})
}

func (h *Handler) handleCFUpdateRecord(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ZoneID   string `json:"zone_id"`
		RecordID string `json:"record_id"`
		Type     string `json:"type"`
		Name     string `json:"name"`
		Content  string `json:"content"`
		TTL      int    `json:"ttl"`
		Proxied  bool   `json:"proxied"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.ZoneID == "" || req.RecordID == "" {
		fail(w, http.StatusBadRequest, "zone_id and record_id are required")
		return
	}
	cfg := h.loadCFConfig()
	prov := "cloudflare"

	if strings.HasPrefix(req.ZoneID, "arvan:") {
		prov = "arvan"
		domain := strings.TrimPrefix(req.ZoneID, "arvan:")
		sub := arvanSubName(req.Name, domain)
		u := fmt.Sprintf("https://napi.arvancloud.ir/cdn/4.0/domains/%s/dns-records/%s", url.PathEscape(domain), url.PathEscape(req.RecordID))
		raw, code, err := h.arvanHTTPDo("PUT", u, cfg.ArvanAPIKey, buildArvanPayload(req.Type, sub, strings.TrimSpace(req.Content), req.TTL, req.Proxied))
		if err != nil {
			fail(w, http.StatusBadGateway, err.Error())
			return
		}
		if code < 200 || code >= 300 {
			fail(w, http.StatusBadRequest, fmt.Sprintf("ArvanCloud HTTP %d: %s", code, string(raw)))
			return
		}
	} else {
		if req.TTL <= 0 {
			req.TTL = 1
		}
		u := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records/%s", url.PathEscape(req.ZoneID), url.PathEscape(req.RecordID))
		raw, err := h.cfHTTPDo("PUT", u, cfg, map[string]any{
			"type":    strings.ToUpper(strings.TrimSpace(req.Type)),
			"name":    strings.TrimSpace(req.Name),
			"content": strings.TrimSpace(req.Content),
			"ttl":     req.TTL,
			"proxied": req.Proxied,
		})
		if err != nil {
			fail(w, http.StatusBadGateway, err.Error())
			return
		}
		if ok, msg := parseCFError(raw); !ok {
			fail(w, http.StatusBadRequest, msg)
			return
		}
	}

	cache, _ := h.syncDNSProvider(cfg, prov)
	matched, srvDomains := h.matchRecordsWithServers(cache.Records)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"zones":          cache.Zones,
		"records":        matched,
		"server_domains": srvDomains,
		"message":        "DNS record updated!",
	})
}

func (h *Handler) handleCFDeleteRecord(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ZoneID   string `json:"zone_id"`
		RecordID string `json:"record_id"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.ZoneID == "" || req.RecordID == "" {
		fail(w, http.StatusBadRequest, "zone_id and record_id are required")
		return
	}
	cfg := h.loadCFConfig()
	prov := "cloudflare"

	if strings.HasPrefix(req.ZoneID, "arvan:") {
		prov = "arvan"
		domain := strings.TrimPrefix(req.ZoneID, "arvan:")
		u := fmt.Sprintf("https://napi.arvancloud.ir/cdn/4.0/domains/%s/dns-records/%s", url.PathEscape(domain), url.PathEscape(req.RecordID))
		raw, code, err := h.arvanHTTPDo("DELETE", u, cfg.ArvanAPIKey, nil)
		if err != nil {
			fail(w, http.StatusBadGateway, err.Error())
			return
		}
		if code < 200 || code >= 300 {
			fail(w, http.StatusBadRequest, fmt.Sprintf("ArvanCloud HTTP %d: %s", code, string(raw)))
			return
		}
	} else {
		u := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records/%s", url.PathEscape(req.ZoneID), url.PathEscape(req.RecordID))
		raw, err := h.cfHTTPDo("DELETE", u, cfg, nil)
		if err != nil {
			fail(w, http.StatusBadGateway, err.Error())
			return
		}
		if ok, msg := parseCFError(raw); !ok {
			fail(w, http.StatusBadRequest, msg)
			return
		}
	}

	_ = prov
	h.removeCachedRecords(map[string]bool{req.RecordID: true})
	cache := h.loadCFCache()
	matched, srvDomains := h.matchRecordsWithServers(cache.Records)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"zones":          cache.Zones,
		"records":        matched,
		"server_domains": srvDomains,
		"message":        "DNS record deleted.",
	})
}

func (h *Handler) handleCFBulkDelete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Items []struct {
			ZoneID   string `json:"zone_id"`
			RecordID string `json:"record_id"`
		} `json:"items"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if len(req.Items) == 0 {
		fail(w, http.StatusBadRequest, "no records selected")
		return
	}
	cfg := h.loadCFConfig()
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	deletedIDs := map[string]bool{}
	okCnt, failCnt := 0, 0
	var lastErr string

	for _, it := range req.Items {
		if it.ZoneID == "" || it.RecordID == "" {
			continue
		}
		wg.Add(1)
		go func(zID, rID string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			var err error
			if strings.HasPrefix(zID, "arvan:") {
				domain := strings.TrimPrefix(zID, "arvan:")
				u := fmt.Sprintf("https://napi.arvancloud.ir/cdn/4.0/domains/%s/dns-records/%s", url.PathEscape(domain), url.PathEscape(rID))
				raw, code, rErr := h.arvanHTTPDo("DELETE", u, cfg.ArvanAPIKey, nil)
				if rErr != nil {
					err = rErr
				} else if code < 200 || code >= 300 {
					err = fmt.Errorf("ArvanCloud HTTP %d: %s", code, string(raw))
				}
			} else {
				u := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records/%s", url.PathEscape(zID), url.PathEscape(rID))
				raw, rErr := h.cfHTTPDo("DELETE", u, cfg, nil)
				if rErr != nil {
					err = rErr
				} else if ok, msg := parseCFError(raw); !ok {
					err = fmt.Errorf("%s", msg)
				}
			}

			mu.Lock()
			if err == nil {
				okCnt++
				deletedIDs[rID] = true
			} else {
				failCnt++
				lastErr = err.Error()
			}
			mu.Unlock()
		}(it.ZoneID, it.RecordID)
	}
	wg.Wait()

	if len(deletedIDs) > 0 {
		h.removeCachedRecords(deletedIDs)
	}
	cache := h.loadCFCache()
	matched, srvDomains := h.matchRecordsWithServers(cache.Records)
	if okCnt == 0 && lastErr != "" {
		fail(w, http.StatusBadGateway, lastErr)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"deleted":        okCnt,
		"failed":         failCnt,
		"zones":          cache.Zones,
		"records":        matched,
		"server_domains": srvDomains,
		"message":        fmt.Sprintf("Deleted %d DNS records%s.", okCnt, func() string { if failCnt > 0 { return fmt.Sprintf(" (%d failed)", failCnt) }; return "" }()),
	})
}

func (h *Handler) handleCFBulkProxy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Proxied bool `json:"proxied"`
		Items   []struct {
			ZoneID   string `json:"zone_id"`
			RecordID string `json:"record_id"`
			Type     string `json:"type"`
			Name     string `json:"name"`
			Content  string `json:"content"`
			TTL      int    `json:"ttl"`
		} `json:"items"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if len(req.Items) == 0 {
		fail(w, http.StatusBadRequest, "no records selected")
		return
	}
	cfg := h.loadCFConfig()
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	updatedIDs := map[string]bool{}
	okCnt, failCnt := 0, 0
	var lastErr string

	for _, it := range req.Items {
		if it.ZoneID == "" || it.RecordID == "" {
			continue
		}
		wg.Add(1)
		go func(zoneID, recID, rType, rName, rContent string, rTTL int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			var err error
			if strings.HasPrefix(zoneID, "arvan:") {
				domain := strings.TrimPrefix(zoneID, "arvan:")
				sub := arvanSubName(rName, domain)
				u := fmt.Sprintf("https://napi.arvancloud.ir/cdn/4.0/domains/%s/dns-records/%s", url.PathEscape(domain), url.PathEscape(recID))
				raw, code, rErr := h.arvanHTTPDo("PUT", u, cfg.ArvanAPIKey, buildArvanPayload(rType, sub, strings.TrimSpace(rContent), rTTL, req.Proxied))
				if rErr != nil {
					err = rErr
				} else if code < 200 || code >= 300 {
					err = fmt.Errorf("ArvanCloud HTTP %d: %s", code, string(raw))
				}
			} else {
				ttl := rTTL
				if ttl <= 0 {
					ttl = 1
				}
				u := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records/%s", url.PathEscape(zoneID), url.PathEscape(recID))
				raw, rErr := h.cfHTTPDo("PUT", u, cfg, map[string]any{
					"type":    strings.ToUpper(strings.TrimSpace(rType)),
					"name":    strings.TrimSpace(rName),
					"content": strings.TrimSpace(rContent),
					"ttl":     ttl,
					"proxied": req.Proxied,
				})
				if rErr != nil {
					err = rErr
				} else if ok, msg := parseCFError(raw); !ok {
					err = fmt.Errorf("%s", msg)
				}
			}

			mu.Lock()
			if err == nil {
				okCnt++
				updatedIDs[recID] = true
			} else {
				failCnt++
				lastErr = err.Error()
			}
			mu.Unlock()
		}(it.ZoneID, it.RecordID, it.Type, it.Name, it.Content, it.TTL)
	}
	wg.Wait()

	if len(updatedIDs) > 0 {
		h.updateCachedRecordsProxy(updatedIDs, req.Proxied)
	}
	cache := h.loadCFCache()
	matched, srvDomains := h.matchRecordsWithServers(cache.Records)
	if okCnt == 0 && lastErr != "" {
		fail(w, http.StatusBadGateway, lastErr)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"updated":        okCnt,
		"failed":         failCnt,
		"zones":          cache.Zones,
		"records":        matched,
		"server_domains": srvDomains,
		"message":        fmt.Sprintf("Updated proxy on %d DNS records.", okCnt),
	})
}

func (h *Handler) StartCloudflareAutoSync() {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[cloudflare-warmup] panic recovered: %v", r)
			}
		}()
		select {
		case <-h.stopCh:
			return
		case <-time.After(2 * time.Second):
		}
		if h.isStopped() {
			return
		}
		_, _ = h.buildCFStatusJSON()
		cache := h.loadCFCache()
		for _, z := range cache.Zones {
			if h.isStopped() {
				return
			}
			if nm := strings.ToLower(strings.TrimSpace(z.Name)); nm != "" {
				_ = h.lookupOneDomainExpiry(nm, false)
			}
		}
	}()
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[cloudflare-sync] panic recovered: %v", r)
			}
		}()
		ticker := time.NewTicker(30 * time.Second)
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
			cfg := h.loadCFConfig()
			cache := h.loadCFCache()

			if cfg.Enabled && cfg.AutoSync {
				iv := clampSyncMin(cfg.SyncIntervalMin)
				if cache.CFSyncedAt == 0 || time.Since(time.Unix(cache.CFSyncedAt, 0)) >= time.Duration(iv)*time.Minute {
					if _, err := h.syncDNSProvider(cfg, "cloudflare"); err != nil {
						log.Printf("[cloudflare] auto-sync warning: %v", err)
					}
				}
			}

			if cfg.ArvanEnabled && cfg.ArvanAutoSync {
				iv := clampSyncMin(cfg.ArvanSyncIntervalMin)
				if cache.ArvanSyncedAt == 0 || time.Since(time.Unix(cache.ArvanSyncedAt, 0)) >= time.Duration(iv)*time.Minute {
					if _, err := h.syncDNSProvider(cfg, "arvan"); err != nil {
						log.Printf("[arvancloud] auto-sync warning: %v", err)
					}
				}
			}
		}
	}()
}

// ── Domain Expiration Checker (RDAP + WHOIS port 43 fallback, including .ir) ──

type domainExpiryInfo struct {
	Domain    string `json:"domain"`
	ExpiresAt string `json:"expires_at"` // YYYY-MM-DD or ""
	DaysLeft  int    `json:"days_left"`  // -9999 when unknown
	Status    string `json:"status"`     // ok (>60d) | warn (31..60d) | critical (1..30d) | expired (<=0d) | unknown
	Registrar string `json:"registrar,omitempty"`
	Source    string `json:"source,omitempty"`
	CheckedAt int64  `json:"checked_at"`
	Error     string `json:"error,omitempty"`
}

var (
	domExpCacheMu sync.RWMutex
	domExpCache   = map[string]domainExpiryInfo{}
)

var (
	whoisExpLineRe = regexp.MustCompile(`(?i)^\s*(?:registry expiry date|registrar registration expiration date|expiration date|expiry date|expire-date|paid-till|renewal date|expires on|expires|valid until)\s*:\s*(.+)$`)
	whoisRegLineRe = regexp.MustCompile(`(?i)^\s*(?:registrar|sponsoring registrar|org-name)\s*:\s*(.+)$`)
	whoisRefLineRe = regexp.MustCompile(`(?i)^\s*(?:refer|whois)\s*:\s*([a-z0-9.-]+)`)
	ymdExtractRe   = regexp.MustCompile(`(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})`)
)

func parseFlexibleExpiryDate(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	// Strip parenthetical notes
	if idx := strings.Index(s, " ("); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	layouts := []string{
		time.RFC3339,
		time.RFC3339Nano,
		"2006-01-02T15:04:05Z",
		"2006-01-02T15:04:05-0700",
		"2006-01-02 15:04:05Z",
		"2006-01-02 15:04:05 MST",
		"2006-01-02 15:04:05",
		"2006-01-02",
		"2006.01.02",
		"2006/01/02",
		"02-Jan-2006 15:04:05 MST",
		"02-Jan-2006",
		"2006-01-02T15:04:05.000Z",
	}
	for _, lay := range layouts {
		if t, err := time.Parse(lay, s); err == nil {
			return t.UTC(), true
		}
	}
	if m := ymdExtractRe.FindStringSubmatch(s); m != nil {
		if t, err := time.Parse("2006-1-2", m[1]+"-"+m[2]+"-"+m[3]); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func classifyDomainExpiry(dom string, exp time.Time, reg, src string) domainExpiryInfo {
	now := time.Now().UTC()
	days := int(exp.Sub(now).Hours() / 24)
	status := "ok"
	if days <= 0 {
		status = "expired"
	} else if days <= 30 {
		status = "critical"
	} else if days <= 60 {
		status = "warn"
	}
	return domainExpiryInfo{
		Domain:    dom,
		ExpiresAt: exp.Format("2006-01-02"),
		DaysLeft:  days,
		Status:    status,
		Registrar: strings.TrimSpace(reg),
		Source:    src,
		CheckedAt: now.Unix(),
	}
}

func queryWhoisTCP(server, query string, timeout time.Duration) (string, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(server, "43"), timeout)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	_, err = fmt.Fprintf(conn, "%s\r\n", query)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	sc := bufio.NewScanner(io.LimitReader(conn, 128*1024))
	for sc.Scan() {
		sb.WriteString(sc.Text())
		sb.WriteByte('\n')
	}
	return sb.String(), nil
}

func (h *Handler) lookupDomainExpiryRDAP(dom string) (domainExpiryInfo, bool) {
	client := updater.MakeHTTPClient(9*time.Second, h.githubSocksProxy())
	req, err := http.NewRequest("GET", "https://rdap.org/domain/"+url.PathEscape(dom), nil)
	if err != nil {
		return domainExpiryInfo{}, false
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "MControl-RDAP/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return domainExpiryInfo{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return domainExpiryInfo{}, false
	}
	var payload struct {
		Events []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
		Entities []struct {
			Roles      []string `json:"roles"`
			VCardArray []any    `json:"vcardArray"`
		} `json:"entities"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 512*1024)).Decode(&payload) != nil {
		return domainExpiryInfo{}, false
	}
	reg := ""
	for _, ent := range payload.Entities {
		isReg := false
		for _, role := range ent.Roles {
			if strings.EqualFold(role, "registrar") {
				isReg = true
				break
			}
		}
		if !isReg || len(ent.VCardArray) < 2 {
			continue
		}
		if arr, ok := ent.VCardArray[1].([]any); ok {
			for _, item := range arr {
				if row, ok := item.([]any); ok && len(row) >= 4 {
					if key, _ := row[0].(string); key == "fn" {
						if val, _ := row[3].(string); val != "" {
							reg = val
							break
						}
					}
				}
			}
		}
		if reg != "" {
			break
		}
	}
	for _, ev := range payload.Events {
		act := strings.ToLower(strings.TrimSpace(ev.Action))
		if act == "expiration" || act == "soft expiration" || act == "registrar expiration" {
			if t, ok := parseFlexibleExpiryDate(ev.Date); ok {
				return classifyDomainExpiry(dom, t, reg, "rdap"), true
			}
		}
	}
	return domainExpiryInfo{}, false
}

func lookupDomainExpiryWHOIS(dom string) (domainExpiryInfo, bool) {
	parts := strings.Split(dom, ".")
	tld := ""
	if len(parts) >= 2 {
		tld = strings.ToLower(parts[len(parts)-1])
	}
	whoisSrv := ""
	switch tld {
	case "ir":
		whoisSrv = "whois.nic.ir"
	case "com", "net":
		whoisSrv = "whois.verisign-grs.com"
	case "org":
		whoisSrv = "whois.pir.org"
	case "io":
		whoisSrv = "whois.nic.io"
	case "xyz":
		whoisSrv = "whois.nic.xyz"
	case "online", "site", "store", "tech", "space", "fun":
		whoisSrv = "whois.nic." + tld
	case "de":
		whoisSrv = "whois.denic.de"
	case "uk":
		whoisSrv = "whois.nic.uk"
	case "ru":
		whoisSrv = "whois.tcinet.ru"
	default:
		if ianaOut, err := queryWhoisTCP("whois.iana.org", dom, 5*time.Second); err == nil {
			for _, ln := range strings.Split(ianaOut, "\n") {
				if m := whoisRefLineRe.FindStringSubmatch(ln); m != nil {
					whoisSrv = strings.TrimSpace(m[1])
					break
				}
			}
		}
	}
	if whoisSrv == "" {
		return domainExpiryInfo{}, false
	}
	raw, err := queryWhoisTCP(whoisSrv, dom, 7*time.Second)
	if err != nil || strings.TrimSpace(raw) == "" {
		return domainExpiryInfo{}, false
	}
	reg := ""
	for _, ln := range strings.Split(raw, "\n") {
		if reg == "" {
			if m := whoisRegLineRe.FindStringSubmatch(ln); m != nil {
				reg = strings.TrimSpace(m[1])
			}
		}
		if m := whoisExpLineRe.FindStringSubmatch(ln); m != nil {
			if t, ok := parseFlexibleExpiryDate(m[1]); ok {
				return classifyDomainExpiry(dom, t, reg, "whois"), true
			}
		}
	}
	return domainExpiryInfo{}, false
}

func (h *Handler) lookupOneDomainExpiry(dom string, force bool) domainExpiryInfo {
	d := strings.ToLower(strings.TrimSpace(dom))
	now := time.Now().Unix()
	if !force {
		domExpCacheMu.RLock()
		if cached, ok := domExpCache[d]; ok && (now-cached.CheckedAt) < 12*3600 {
			domExpCacheMu.RUnlock()
			return cached
		}
		domExpCacheMu.RUnlock()
	}

	var res domainExpiryInfo
	var ok bool
	if strings.HasSuffix(d, ".ir") {
		res, ok = lookupDomainExpiryWHOIS(d)
		if !ok {
			res, ok = h.lookupDomainExpiryRDAP(d)
		}
	} else {
		res, ok = h.lookupDomainExpiryRDAP(d)
		if !ok {
			res, ok = lookupDomainExpiryWHOIS(d)
		}
	}
	if !ok {
		res = domainExpiryInfo{
			Domain:    d,
			ExpiresAt: "",
			DaysLeft:  -9999,
			Status:    "unknown",
			CheckedAt: now,
			Error:     "RDAP/WHOIS unavailable",
		}
	}
	domExpCacheMu.Lock()
	if len(domExpCache) >= 1024 {
		for k, v := range domExpCache {
			if (now - v.CheckedAt) >= 12*3600 {
				delete(domExpCache, k)
			}
		}
		if len(domExpCache) >= 1024 {
			for k := range domExpCache {
				delete(domExpCache, k)
				if len(domExpCache) < 768 {
					break
				}
			}
		}
	}
	domExpCache[d] = res
	domExpCacheMu.Unlock()
	return res
}

func (h *Handler) handleCFDomainExpiry(w http.ResponseWriter, r *http.Request) {
	force := r.URL.Query().Get("refresh") == "1"
	cache := h.loadCFCache()
	seen := map[string]bool{}
	var domains []string
	for _, z := range cache.Zones {
		nm := strings.ToLower(strings.TrimSpace(z.Name))
		if nm != "" && !seen[nm] {
			seen[nm] = true
			domains = append(domains, nm)
		}
	}
	if qd := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain"))); qd != "" && !seen[qd] {
		if !validDomainRe.MatchString(qd) {
			fail(w, http.StatusBadRequest, "invalid domain name")
			return
		}
		domains = []string{qd}
	}
	if len(domains) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "expiry": map[string]domainExpiryInfo{}, "list": []domainExpiryInfo{}})
		return
	}

	outMap := map[string]domainExpiryInfo{}
	if !force {
		now := time.Now().Unix()
		var missing []string
		domExpCacheMu.RLock()
		for _, d := range domains {
			if cached, ok := domExpCache[d]; ok && (now-cached.CheckedAt) < 12*3600 {
				outMap[d] = cached
			} else {
				missing = append(missing, d)
			}
		}
		domExpCacheMu.RUnlock()
		if len(missing) > 0 {
			go func(doms []string) {
				semBg := make(chan struct{}, 4)
				for _, dom := range doms {
					semBg <- struct{}{}
					go func(dd string) {
						defer func() { <-semBg }()
						_ = h.lookupOneDomainExpiry(dd, false)
					}(dom)
				}
			}(missing)
		}
	} else {
		var mu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, 6)
		for _, d := range domains {
			dom := d
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				info := h.lookupOneDomainExpiry(dom, true)
				mu.Lock()
				outMap[dom] = info
				mu.Unlock()
			}()
		}
		wg.Wait()
	}

	list := make([]domainExpiryInfo, 0, len(outMap))
	for _, v := range outMap {
		list = append(list, v)
	}
	sort.Slice(list, func(i, j int) bool {
		di, dj := list[i].DaysLeft, list[j].DaysLeft
		if di == -9999 {
			di = 999999
		}
		if dj == -9999 {
			dj = 999999
		}
		if di != dj {
			return di < dj
		}
		return list[i].Domain < list[j].Domain
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"expiry": outMap,
		"list":   list,
	})
}
