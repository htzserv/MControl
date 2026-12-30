package api

import (
	"archive/zip"
	"bytes"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/htzserv/MControl/internal/db"
	"github.com/htzserv/MControl/internal/sysinfo"
	"github.com/htzserv/MControl/internal/updater"
)

// ── 1. Uptime Monitors ──

func (h *Handler) handleTGMonitorCallback(token string, chatID, msgID int64, data string) {
	cfg := h.loadTelegramCfg()
	switch {
	case strings.HasPrefix(data, "mc:mon:list:"):
		page, _ := strconv.Atoi(strings.TrimPrefix(data, "mc:mon:list:"))
		h.tgSetWizard(chatID, nil)
		h.tgShowMonitorsList(token, chatID, msgID, page)

	case strings.HasPrefix(data, "mc:mon:view:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "mc:mon:view:"), 10, 64)
		h.tgShowMonitorDetail(token, chatID, msgID, id)

	case strings.HasPrefix(data, "mc:mon:chk:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "mc:mon:chk:"), 10, 64)
		m, err := h.store.GetMonitor(id)
		if err != nil {
			h.tgShowMonitorsList(token, chatID, msgID, 0)
			return
		}
		h.tgRender(token, chatID, msgID, fmt.Sprintf(tgT(cfg, "▸ در حال بررسی زنده <b>%s</b>...", "▸ Probing <b>%s</b>..."), tgEsc(m.Name)), nil)
		out := h.runMonitorProbe(m)
		now := time.Now().Unix()
		st := "down"
		streak := m.FailStreak + 1
		downSince := m.DownSince
		if out.Up {
			st = "up"
			streak = 0
			downSince = 0
		} else if downSince == 0 {
			downSince = now
		}
		_ = h.store.UpdateMonitorState(m.ID, st, streak, out.LatencyMs, out.SSLDays, out.Msg, now, downSince)
		_ = h.store.AddMonitorBeat(m.ID, st, out.LatencyMs, out.Msg)
		h.invalidateMonitorListCache()
		h.tgShowMonitorDetail(token, chatID, msgID, id)

	case strings.HasPrefix(data, "mc:mon:tog:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "mc:mon:tog:"), 10, 64)
		m, err := h.store.GetMonitor(id)
		if err == nil {
			m.Enabled = !m.Enabled
			_ = h.store.UpdateMonitor(m)
			if !m.Enabled {
				h.monMu.Lock()
				delete(h.monOKStreak, id)
				delete(h.monDownLastAlert, id)
				h.monMu.Unlock()
			}
			h.invalidateMonitorListCache()
		}
		h.tgShowMonitorDetail(token, chatID, msgID, id)

	case strings.HasPrefix(data, "mc:mon:delask:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "mc:mon:delask:"), 10, 64)
		if !cfg.confirmDestr() {
			_ = h.store.DeleteMonitor(id)
			h.monMu.Lock()
			delete(h.monDownLastAlert, id)
			delete(h.monSSLAlerted, id)
			delete(h.monOKStreak, id)
			h.monMu.Unlock()
			h.invalidateMonitorListCache()
			h.tgShowMonitorsList(token, chatID, msgID, 0)
			return
		}
		m, err := h.store.GetMonitor(id)
		if err != nil {
			h.tgShowMonitorsList(token, chatID, msgID, 0)
			return
		}
		txt := fmt.Sprintf("! <b>%s</b>\n────────────────────\n%s <b>%s</b> (<code>%s</code>)?",
			tgT(cfg, "تایید حذف مانیتور", "Confirm Monitor Deletion"),
			tgT(cfg, "آیا از حذف این مانیتور مطمئن هستید:", "Delete this monitor:"),
			tgEsc(m.Name), tgEsc(m.Target))
		kb := [][]map[string]string{{
			tgBtn(tgT(cfg, "✓ بله، حذف شود", "✓ Confirm Delete"), fmt.Sprintf("mc:mon:deldo:%d", id)),
			tgBtn(tgT(cfg, "‹ انصراف", "‹ Cancel"), fmt.Sprintf("mc:mon:view:%d", id)),
		}}
		h.tgRender(token, chatID, msgID, txt, kb)

	case strings.HasPrefix(data, "mc:mon:deldo:") || strings.HasPrefix(data, "mc:mon:del:"):
		raw := strings.TrimPrefix(strings.TrimPrefix(data, "mc:mon:deldo:"), "mc:mon:del:")
		id, _ := strconv.ParseInt(raw, 10, 64)
		_ = h.store.DeleteMonitor(id)
		h.monMu.Lock()
		delete(h.monDownLastAlert, id)
		delete(h.monSSLAlerted, id)
		delete(h.monOKStreak, id)
		h.monMu.Unlock()
		h.invalidateMonitorListCache()
		h.tgShowMonitorsList(token, chatID, msgID, 0)

	case data == "mc:mon:add:start":
		wiz := &tgWizard{Kind: "add_mon", Step: "type", MenuMsgID: msgID}
		h.tgSetWizard(chatID, wiz)
		kb := [][]map[string]string{
			{tgBtn("HTTP / HTTPS", "mc:mon:add:type:http"), tgBtn("TCP Port", "mc:mon:add:type:tcp")},
			{tgBtn("ICMP Ping", "mc:mon:add:type:ping"), tgBtn("DNS", "mc:mon:add:type:dns")},
			{tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:mon:list:0")},
		}
		h.tgRender(token, chatID, msgID, fmt.Sprintf("<b>%s (1/3)</b>\n────────────────────\n%s",
			tgT(cfg, "＋ افزودن مانیتور جدید", "＋ New Monitor"),
			tgT(cfg, "نوع مانیتور را انتخاب کنید:", "Select monitor type:")), kb)

	case strings.HasPrefix(data, "mc:mon:add:type:"):
		wiz := &tgWizard{Kind: "add_mon", Step: "name", MenuMsgID: msgID, MonType: strings.TrimPrefix(data, "mc:mon:add:type:")}
		h.tgSetWizard(chatID, wiz)
		kb := [][]map[string]string{{tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:mon:list:0")}}
		h.tgRender(token, chatID, msgID, fmt.Sprintf("<b>%s (2/3)</b>\n────────────────────\n▪ Type: <code>%s</code>\n\n%s",
			tgT(cfg, "＋ افزودن مانیتور جدید", "＋ New Monitor"), strings.ToUpper(wiz.MonType),
			tgT(cfg, "نام مانیتور را ارسال کنید:", "Send monitor name:")), kb)
	}
}

func (h *Handler) handleTGAddMonitorText(token string, chatID, userMsgID, menuID int64, wiz *tgWizard, text string) {
	cfg := h.loadTelegramCfg()
	if cfg.singleMsg() {
		h.tgDeleteMessage(token, chatID, userMsgID)
	}
	if wiz.Step == "name" {
		wiz.MonName = strings.TrimSpace(text)
		wiz.Step = "target"
		wiz.MenuMsgID = menuID
		h.tgSetWizard(chatID, wiz)
		kb := [][]map[string]string{{tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:mon:list:0")}}
		h.tgRender(token, chatID, menuID, fmt.Sprintf("<b>%s (3/3)</b>\n────────────────────\n▪ Name: <b>%s</b> (<code>%s</code>)\n\n%s",
			tgT(cfg, "＋ افزودن مانیتور جدید", "＋ New Monitor"), tgEsc(wiz.MonName), strings.ToUpper(wiz.MonType),
			tgT(cfg, "آدرس هدف را ارسال کنید (مثلاً <code>https://example.com</code> یا <code>1.2.3.4:443</code>):", "Send target (e.g. <code>https://example.com</code> or <code>1.2.3.4:443</code>):")), kb)
		return
	}
	h.tgSetWizard(chatID, nil)
	if err := h.checkLicenseFeature("monitor"); err != nil {
		h.tgRender(token, chatID, menuID, "✕ "+tgEsc(err.Error()), h.mainMenuKB(cfg))
		return
	}
	if err := h.checkLicenseQuota("monitors"); err != nil {
		h.tgRender(token, chatID, menuID, "✕ "+tgEsc(err.Error()), h.mainMenuKB(cfg))
		return
	}
	target := strings.TrimSpace(text)
	if wiz.MonType == "http" && target != "" && !strings.HasPrefix(strings.ToLower(target), "http://") && !strings.HasPrefix(strings.ToLower(target), "https://") {
		target = "http://" + target
	}
	if err := validateMonitorTarget(wiz.MonType, target); err != nil {
		h.tgRender(token, chatID, menuID, "✕ "+tgEsc(err.Error()), h.mainMenuKB(cfg))
		return
	}
	m := &db.Monitor{
		Name:        wiz.MonName,
		Type:        wiz.MonType,
		Target:      target,
		IntervalSec: 30,
		TimeoutSec:  10,
		Retries:     3,
		ProbeFrom:   "master",
		Enabled:     true,
		Status:      "pending",
	}
	id, err := h.store.AddMonitor(m)
	if err != nil {
		h.tgRender(token, chatID, menuID, "✕ "+tgEsc(err.Error()), h.mainMenuKB(cfg))
		return
	}
	h.invalidateMonitorListCache()
	h.tgShowMonitorDetail(token, chatID, menuID, id)
}

func (h *Handler) tgShowMonitorsList(token string, chatID, msgID int64, page int) {
	cfg := h.loadTelegramCfg()
	mons, _ := h.store.ListMonitors()
	upCnt := 0
	for _, m := range mons {
		if m.Status == "up" {
			upCnt++
		}
	}
	slice, curP, totalP := tgPaginate(mons, page, cfg.pageSize())
	var kb [][]map[string]string
	for _, m := range slice {
		dot := "○"
		if !m.Enabled {
			dot = "▫"
		} else if m.Status == "up" {
			dot = "●"
		}
		lat := "—"
		if m.LastLatencyMs > 0 {
			lat = fmt.Sprintf("%dms", m.LastLatencyMs)
		}
		kb = append(kb, []map[string]string{
			tgBtn(fmt.Sprintf("%s %s · %s · %s", dot, m.Name, strings.ToUpper(m.Type), lat), fmt.Sprintf("mc:mon:view:%d", m.ID)),
		})
	}
	if totalP > 1 {
		var nav []map[string]string
		if curP > 0 {
			nav = append(nav, tgBtn("‹", fmt.Sprintf("mc:mon:list:%d", curP-1)))
		}
		nav = append(nav, tgBtn(fmt.Sprintf("%d / %d", curP+1, totalP), "mc:noop"))
		if curP < totalP-1 {
			nav = append(nav, tgBtn("›", fmt.Sprintf("mc:mon:list:%d", curP+1)))
		}
		kb = append(kb, nav)
	}
	kb = append(kb, []map[string]string{
		tgBtn(tgT(cfg, "＋ مانیتور جدید", "＋ Add Monitor"), "mc:mon:add:start"),
		tgBtn(tgT(cfg, "‹ منوی اصلی", "‹ Main Menu"), "mc:menu"),
	})
	txt := fmt.Sprintf("<b>%s</b> (%d/%d UP)\n────────────────────\n%s",
		tgT(cfg, "◈ مانیتورینگ آپتایم", "◈ Uptime Monitors"), upCnt, len(mons),
		tgT(cfg, "روی هر مانیتور بزنید تا جزئیات و تست فوری را ببینید:", "Select a monitor to inspect or probe:"),
	)
	h.tgRender(token, chatID, msgID, txt, kb)
}

func (h *Handler) tgShowMonitorDetail(token string, chatID, msgID, id int64) {
	cfg := h.loadTelegramCfg()
	m, err := h.store.GetMonitor(id)
	if err != nil {
		h.tgShowMonitorsList(token, chatID, msgID, 0)
		return
	}
	u24, _, _ := h.store.GetMonitorUptimeStats(m.ID)
	st := "○ DOWN"
	if !m.Enabled {
		st = "▫ PAUSED"
	} else if m.Status == "up" {
		st = "● UP"
	}
	txt := fmt.Sprintf(
		"<b>◈ %s</b> (#%d)\n────────────────────\n▪ Status: <b>%s</b> | 24h: <b>%.1f%%</b>\n▪ Type: <code>%s</code> | Interval: <code>%ds</code>\n▪ Target: <code>%s</code>\n▪ Latency: <code>%dms</code>",
		tgEsc(m.Name), m.ID, st, u24, strings.ToUpper(m.Type), m.IntervalSec, tgEsc(m.Target), m.LastLatencyMs,
	)
	togLbl := tgT(cfg, "▪ توقف موقت", "▪ Pause")
	if !m.Enabled {
		togLbl = tgT(cfg, "▸ فعال‌سازی", "▸ Resume")
	}
	kb := [][]map[string]string{
		{
			tgBtn(tgT(cfg, "↻ تست فوری", "↻ Check Now"), fmt.Sprintf("mc:mon:chk:%d", m.ID)),
			tgBtn(togLbl, fmt.Sprintf("mc:mon:tog:%d", m.ID)),
		},
		{
			tgBtn(tgT(cfg, "× حذف", "× Delete"), fmt.Sprintf("mc:mon:delask:%d", m.ID)),
			tgBtn(tgT(cfg, "‹ لیست مانیتورها", "‹ Monitors"), "mc:mon:list:0"),
		},
	}
	h.tgRender(token, chatID, msgID, txt, kb)
}

// ── 2. Domains, Cloud DNS & SSL Issuer ──

func (h *Handler) handleTGDomainCallback(token string, chatID, msgID int64, data string) {
	cfg := h.loadTelegramCfg()
	switch {
	case data == "mc:dom:home":
		h.tgSetWizard(chatID, nil)
		h.tgShowDomainsHome(token, chatID, msgID)

	case data == "mc:dom:sync":
		h.tgRender(token, chatID, msgID, tgT(cfg, "▸ در حال همگام‌سازی دامنه‌های Cloudflare و ArvanCloud...", "▸ Syncing Cloudflare & ArvanCloud zones..."), nil)
		_, _ = h.syncDNSProvider(h.loadCFConfig(), "all")
		h.tgShowDomainsHome(token, chatID, msgID)

	case strings.HasPrefix(data, "mc:dom:prov:"):
		parts := strings.Split(strings.TrimPrefix(data, "mc:dom:prov:"), ":")
		prov := parts[0]
		page := 0
		if len(parts) > 1 {
			page, _ = strconv.Atoi(parts[1])
		}
		h.tgShowDomainZones(token, chatID, msgID, prov, page)

	case strings.HasPrefix(data, "mc:dom:zone:"):
		parts := strings.Split(strings.TrimPrefix(data, "mc:dom:zone:"), ":")
		if len(parts) < 2 {
			return
		}
		page, _ := strconv.Atoi(parts[len(parts)-1])
		zoneKey := strings.Join(parts[:len(parts)-1], ":")
		if resolved := h.tgGetTok(zoneKey); resolved != "" {
			zoneKey = resolved
		}
		h.tgShowDomainRecords(token, chatID, msgID, zoneKey, page)

	case strings.HasPrefix(data, "mc:dom:ssl:"):
		raw := strings.TrimPrefix(data, "mc:dom:ssl:")
		if resolved := h.tgGetTok(raw); resolved != "" {
			raw = resolved
		}
		dom := sanitizeCertDomain(raw)
		if dom == "" {
			h.tgShowDomainsHome(token, chatID, msgID)
			return
		}
		h.tgIssueAndSendSSL(token, chatID, msgID, dom)

	case strings.HasPrefix(data, "mc:dom:add:"):
		zoneID := strings.TrimPrefix(data, "mc:dom:add:")
		if resolved := h.tgGetTok(zoneID); resolved != "" {
			zoneID = resolved
		}
		cache := h.loadCFCache()
		zName, prov := zoneID, "cloudflare"
		for _, z := range cache.Zones {
			if z.ID == zoneID {
				zName = z.Name
				prov = z.Provider
				break
			}
		}
		wiz := &tgWizard{Kind: "add_dns", Step: "type", MenuMsgID: msgID, ZoneID: zoneID, ZoneName: zName, DNSProv: prov}
		h.tgSetWizard(chatID, wiz)
		kb := [][]map[string]string{
			{tgBtn("A (IPv4)", "mc:dom:dt:A"), tgBtn("AAAA (IPv6)", "mc:dom:dt:AAAA")},
			{tgBtn("CNAME", "mc:dom:dt:CNAME"), tgBtn("TXT", "mc:dom:dt:TXT")},
			{tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:dom:home")},
		}
		h.tgRender(token, chatID, msgID, fmt.Sprintf("<b>%s — %s (1/3)</b>\n────────────────────\n%s",
			tgT(cfg, "＋ افزودن رکورد DNS", "＋ Add DNS Record"), tgEsc(zName),
			tgT(cfg, "نوع رکورد را انتخاب کنید:", "Select record type:")), kb)

	case strings.HasPrefix(data, "mc:dom:dt:"):
		wiz := h.tgGetWizard(chatID)
		if wiz == nil || wiz.Kind != "add_dns" {
			h.tgShowDomainsHome(token, chatID, msgID)
			return
		}
		wiz.DNSType = strings.TrimPrefix(data, "mc:dom:dt:")
		wiz.Step = "name"
		wiz.MenuMsgID = msgID
		h.tgSetWizard(chatID, wiz)
		h.tgRender(token, chatID, msgID, fmt.Sprintf("<b>%s — %s (2/3)</b>\n────────────────────\n▪ Type: <code>%s</code>\n\n%s",
			tgT(cfg, "＋ افزودن رکورد DNS", "＋ Add DNS Record"), tgEsc(wiz.ZoneName), wiz.DNSType,
			tgT(cfg, "نام ساب‌دامین را ارسال کنید (مثلاً <code>s1.domain.com</code> یا <code>@</code>):", "Send record name (e.g. <code>s1.domain.com</code> or <code>@</code>):")),
			[][]map[string]string{{tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:dom:home")}})

	case strings.HasPrefix(data, "mc:dom:dippage:"):
		wiz := h.tgGetWizard(chatID)
		if wiz == nil || wiz.Kind != "add_dns" {
			h.tgShowDomainsHome(token, chatID, msgID)
			return
		}
		page, _ := strconv.Atoi(strings.TrimPrefix(data, "mc:dom:dippage:"))
		h.tgRenderDNSContentStep(token, chatID, msgID, wiz, page)

	case strings.HasPrefix(data, "mc:dom:dip:"):
		wiz := h.tgGetWizard(chatID)
		if wiz == nil || wiz.Kind != "add_dns" {
			h.tgShowDomainsHome(token, chatID, msgID)
			return
		}
		sid, _ := strconv.ParseInt(strings.TrimPrefix(data, "mc:dom:dip:"), 10, 64)
		srv, err := h.store.GetServerWithSecret(sid)
		if err != nil {
			return
		}
		val := srv.IPv4
		if wiz.DNSType == "AAAA" && strings.Contains(srv.IPv6, ":") {
			val = srv.IPv6
		}
		if val == "" {
			val = srv.Host
		}
		h.tgSetWizard(chatID, nil)
		h.tgCreateDNSRecordDo(token, chatID, msgID, wiz, val)
	}
}

func (h *Handler) handleTGAddDNSText(token string, chatID, userMsgID, menuID int64, wiz *tgWizard, text string) {
	cfg := h.loadTelegramCfg()
	if cfg.singleMsg() {
		h.tgDeleteMessage(token, chatID, userMsgID)
	}
	if wiz.Step == "name" {
		nm := strings.TrimSpace(text)
		if nm == "@" {
			nm = wiz.ZoneName
		} else if !strings.Contains(nm, ".") {
			nm = nm + "." + wiz.ZoneName
		}
		wiz.DNSName = nm
		wiz.Step = "content"
		wiz.MenuMsgID = menuID
		h.tgSetWizard(chatID, wiz)
		h.tgRenderDNSContentStep(token, chatID, menuID, wiz, 0)
		return
	}
	h.tgSetWizard(chatID, nil)
	h.tgCreateDNSRecordDo(token, chatID, menuID, wiz, strings.TrimSpace(text))
}

func (h *Handler) tgRenderDNSContentStep(token string, chatID, menuID int64, wiz *tgWizard, page int) {
	cfg := h.loadTelegramCfg()
	var kb [][]map[string]string
	if wiz.DNSType == "A" || wiz.DNSType == "AAAA" {
		srvs, _ := h.store.ListServers()
		slice, curP, totalP := tgPaginate(srvs, page, cfg.pageSize())
		for _, s := range slice {
			ip := s.IPv4
			if wiz.DNSType == "AAAA" && strings.Contains(s.IPv6, ":") {
				ip = s.IPv6
			}
			if ip == "" {
				ip = s.Host
			}
			kb = append(kb, []map[string]string{tgBtn(fmt.Sprintf("▪ %s (%s)", s.Name, ip), fmt.Sprintf("mc:dom:dip:%d", s.ID))})
		}
		if totalP > 1 {
			var nav []map[string]string
			if curP > 0 {
				nav = append(nav, tgBtn("‹", fmt.Sprintf("mc:dom:dippage:%d", curP-1)))
			}
			nav = append(nav, tgBtn(fmt.Sprintf("%d / %d", curP+1, totalP), "mc:noop"))
			if curP < totalP-1 {
				nav = append(nav, tgBtn("›", fmt.Sprintf("mc:dom:dippage:%d", curP+1)))
			}
			kb = append(kb, nav)
		}
	}
	kb = append(kb, []map[string]string{tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:dom:home")})
	h.tgRender(token, chatID, menuID, fmt.Sprintf("<b>%s (3/3)</b>\n────────────────────\n▪ Record: <code>%s %s</code>\n\n%s",
		tgT(cfg, "＋ افزودن رکورد DNS", "＋ Add DNS Record"), wiz.DNSType, tgEsc(wiz.DNSName),
		tgT(cfg, "مقدار (IP یا Target) را تایپ کنید یا یکی از سرورهای زیر را بزنید:", "Send target IP/value or pick a managed server below:")), kb)
}

func (h *Handler) tgCreateDNSRecordDo(token string, chatID, msgID int64, wiz *tgWizard, content string) {
	cfg := h.loadTelegramCfg()
	cfCfg := h.loadCFConfig()
	h.tgRender(token, chatID, msgID, tgT(cfg, "▸ در حال ثبت رکورد DNS...", "▸ Creating DNS record..."), nil)
	var errMsg string
	if strings.HasPrefix(wiz.ZoneID, "arvan:") {
		domain := strings.TrimPrefix(wiz.ZoneID, "arvan:")
		sub := arvanSubName(wiz.DNSName, domain)
		u := fmt.Sprintf("https://napi.arvancloud.ir/cdn/4.0/domains/%s/dns-records", url.PathEscape(domain))
		raw, code, err := h.arvanHTTPDo("POST", u, cfCfg.ArvanAPIKey, buildArvanPayload(wiz.DNSType, sub, content, 120, false))
		if err != nil {
			errMsg = err.Error()
		} else if code < 200 || code >= 300 {
			errMsg = fmt.Sprintf("HTTP %d: %s", code, string(raw))
		}
	} else {
		u := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records", url.PathEscape(wiz.ZoneID))
		raw, err := h.cfHTTPDo("POST", u, cfCfg, map[string]any{
			"type": wiz.DNSType, "name": wiz.DNSName, "content": content, "ttl": 1, "proxied": false,
		})
		if err != nil {
			errMsg = err.Error()
		} else if ok, msg := parseCFError(raw); !ok {
			errMsg = msg
		}
	}
	if errMsg != "" {
		h.tgRender(token, chatID, msgID, "✕ <b>DNS Error:</b> <code>"+tgEsc(errMsg)+"</code>", [][]map[string]string{{
			tgBtn(tgT(cfg, "‹ دامنه‌ها", "‹ Domains"), "mc:dom:home"),
		}})
		return
	}
	_, _ = h.syncDNSProvider(cfCfg, wiz.DNSProv)
	h.tgShowDomainRecords(token, chatID, msgID, wiz.ZoneID, 0)
}

func (h *Handler) tgShowDomainsHome(token string, chatID, msgID int64) {
	cfg := h.loadTelegramCfg()
	cache := h.loadCFCache()
	cfCnt, arCnt := 0, 0
	for _, z := range cache.Zones {
		if z.Provider == "arvan" {
			arCnt++
		} else {
			cfCnt++
		}
	}
	var kb [][]map[string]string
	kb = append(kb, []map[string]string{
		tgBtn(fmt.Sprintf("▪ Cloudflare (%d)", cfCnt), "mc:dom:prov:cloudflare:0"),
		tgBtn(fmt.Sprintf("▪ ArvanCloud (%d)", arCnt), "mc:dom:prov:arvan:0"),
	})
	kb = append(kb, []map[string]string{
		tgBtn(tgT(cfg, "↻ همگام‌سازی همه", "↻ Sync All DNS"), "mc:dom:sync"),
		tgBtn(tgT(cfg, "‹ منوی اصلی", "‹ Main Menu"), "mc:menu"),
	})
	txt := fmt.Sprintf("<b>%s</b>\n────────────────────\n▪ Zones: <b>%d</b> (CF: %d · Arvan: %d)\n▪ Records: <b>%d</b>\n\n%s",
		tgT(cfg, "◎ دامنه‌ها و صدور SSL", "◎ Domains & SSL"),
		len(cache.Zones), cfCnt, arCnt, len(cache.Records),
		tgT(cfg, "سرویس‌دهنده DNS را انتخاب کنید:", "Select a DNS provider:"),
	)
	h.tgRender(token, chatID, msgID, txt, kb)
}

func (h *Handler) tgShowDomainZones(token string, chatID, msgID int64, prov string, page int) {
	cfg := h.loadTelegramCfg()
	cache := h.loadCFCache()
	var zones []cfZone
	for _, z := range cache.Zones {
		if prov == "arvan" && z.Provider == "arvan" {
			zones = append(zones, z)
		} else if prov != "arvan" && z.Provider != "arvan" {
			zones = append(zones, z)
		}
	}
	slice, curP, totalP := tgPaginate(zones, page, cfg.pageSize())
	var kb [][]map[string]string
	for _, z := range slice {
		rCnt := 0
		for _, r := range cache.Records {
			if r.ZoneID == z.ID {
				rCnt++
			}
		}
		kb = append(kb, []map[string]string{
			tgBtn(fmt.Sprintf("▪ %s (%d)", z.Name, rCnt), fmt.Sprintf("mc:dom:zone:%s:0", h.tgPutTok(z.ID))),
		})
	}
	if totalP > 1 {
		var nav []map[string]string
		if curP > 0 {
			nav = append(nav, tgBtn("‹", fmt.Sprintf("mc:dom:prov:%s:%d", prov, curP-1)))
		}
		nav = append(nav, tgBtn(fmt.Sprintf("%d / %d", curP+1, totalP), "mc:noop"))
		if curP < totalP-1 {
			nav = append(nav, tgBtn("›", fmt.Sprintf("mc:dom:prov:%s:%d", prov, curP+1)))
		}
		kb = append(kb, nav)
	}
	kb = append(kb, []map[string]string{
		tgBtn(tgT(cfg, "‹ سرویس‌دهنده‌ها", "‹ Providers"), "mc:dom:home"),
		tgBtn(tgT(cfg, "‹ منوی اصلی", "‹ Menu"), "mc:menu"),
	})
	title := "Cloudflare"
	if prov == "arvan" {
		title = "ArvanCloud"
	}
	h.tgRender(token, chatID, msgID, fmt.Sprintf("<b>◎ %s</b> (%d)\n────────────────────\n%s",
		title, len(zones), tgT(cfg, "دامنه مورد نظر را انتخاب کنید:", "Select a domain:")), kb)
}

func (h *Handler) tgShowDomainRecords(token string, chatID, msgID int64, zoneID string, page int) {
	cfg := h.loadTelegramCfg()
	cache := h.loadCFCache()
	zName := zoneID
	prov := "cloudflare"
	for _, z := range cache.Zones {
		if z.ID == zoneID {
			zName = z.Name
			prov = z.Provider
			break
		}
	}
	var recs []cfDNSRecord
	for _, r := range cache.Records {
		if r.ZoneID == zoneID {
			recs = append(recs, r)
		}
	}
	slice, curP, totalP := tgPaginate(recs, page, cfg.pageSize())

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("<b>◎ %s</b> (%d %s)\n────────────────────\n", tgEsc(zName), len(recs), tgT(cfg, "رکورد", "records")))
	var kb [][]map[string]string
	for _, r := range slice {
		px := "DNS"
		if r.Proxied {
			px = "PROXY"
		}
		sb.WriteString(fmt.Sprintf("▪ <code>%s</code> <b>%s</b> → <code>%s</code> [%s]\n", tgEsc(r.Type), tgEsc(r.Name), tgEsc(r.Content), px))
		if r.Type == "A" || r.Type == "AAAA" || r.Type == "CNAME" {
			kb = append(kb, []map[string]string{
				tgBtn(fmt.Sprintf("◆ SSL · %s", r.Name), "mc:dom:ssl:"+h.tgPutTok(r.Name)),
			})
		}
	}
	zTok := h.tgPutTok(zoneID)
	if totalP > 1 {
		var nav []map[string]string
		if curP > 0 {
			nav = append(nav, tgBtn("‹", fmt.Sprintf("mc:dom:zone:%s:%d", zTok, curP-1)))
		}
		nav = append(nav, tgBtn(fmt.Sprintf("%d / %d", curP+1, totalP), "mc:noop"))
		if curP < totalP-1 {
			nav = append(nav, tgBtn("›", fmt.Sprintf("mc:dom:zone:%s:%d", zTok, curP+1)))
		}
		kb = append(kb, nav)
	}
	kb = append(kb, []map[string]string{
		tgBtn(tgT(cfg, "＋ رکورد جدید", "＋ Add Record"), "mc:dom:add:"+zTok),
		tgBtn(tgT(cfg, "◆ صدور SSL دامنه", "◆ Issue Root SSL"), "mc:dom:ssl:"+h.tgPutTok(zName)),
	})
	kb = append(kb, []map[string]string{
		tgBtn(tgT(cfg, "‹ دامنه‌ها", "‹ Zones"), fmt.Sprintf("mc:dom:prov:%s:0", prov)),
		tgBtn(tgT(cfg, "‹ منوی اصلی", "‹ Menu"), "mc:menu"),
	})
	h.tgRender(token, chatID, msgID, sb.String(), kb)
}

func (h *Handler) tgIssueAndSendSSL(token string, chatID, msgID int64, dom string) {
	cfg := h.loadTelegramCfg()
	if h.tenantMode {
		h.tgRender(token, chatID, msgID, tgT(cfg, "✕ صدور گواهی SSL روی مستر برای اکانت‌های Tenant غیرفعال است.", "✕ Master SSL issuance is disabled for tenant accounts."), h.mainMenuKB(cfg))
		return
	}
	if !validDomainRe.MatchString(dom) {
		h.tgRender(token, chatID, msgID, tgT(cfg, "✕ نام دامنه نامعتبر است.", "✕ Invalid domain name."), h.mainMenuKB(cfg))
		return
	}
	h.certJobMu.Lock()
	if h.certJobCur != nil && h.certJobCur.Running {
		h.certJobMu.Unlock()
		h.tgRender(token, chatID, msgID, tgT(cfg, "! یک عملیات صدور SSL در حال اجراست.", "! Another SSL issuance job is running."), h.mainMenuKB(cfg))
		return
	}
	h.certJobCur = &certIssueJob{
		ID: fmt.Sprintf("tg-cert-%d", time.Now().UnixNano()), Domain: dom, Challenge: "auto",
		Running: true, StartedAt: time.Now().Unix(), UpdatedAt: time.Now().Unix(),
	}
	h.certJobMu.Unlock()

	liveID := h.tgRender(token, chatID, msgID, fmt.Sprintf("<b>◆ SSL Issuer</b>\n────────────────────\n▸ %s <code>%s</code>...", tgT(cfg, "در حال صدور گواهی برای", "Issuing certificate for"), tgEsc(dom)), nil)
	go h.runMasterCertIssue(dom, "admin@"+dom, "auto", false)

	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("[tg-ssl] panic recovered: %v", rec)
			}
		}()
		deadline := time.Now().Add(4 * time.Minute)
		for time.Now().Before(deadline) {
			select {
			case <-h.stopCh:
				return
			case <-time.After(3 * time.Second):
			}
			j := h.getCertJobCopy()
			if j == nil || j.Domain != dom {
				return
			}
			if !j.Running {
				kb := [][]map[string]string{{tgBtn(tgT(cfg, "‹ دامنه‌ها", "‹ Domains"), "mc:dom:home")}}
				if !j.OK {
					h.tgRender(token, chatID, liveID, fmt.Sprintf("✕ <b>SSL Failed (%s)</b>\n<code>%s</code>", tgEsc(dom), tgEsc(j.Error)), kb)
					return
				}
				dir := certBundleDir(dom)
				ents, rerr := os.ReadDir(dir)
				if rerr != nil || len(ents) == 0 {
					sbDir := filepath.Join(h.storageBoxDir(), "cert", dom)
					if sbEnts, sbErr := os.ReadDir(sbDir); sbErr == nil && len(sbEnts) > 0 {
						dir = sbDir
						ents = sbEnts
					}
				}
				var buf bytes.Buffer
				zw := zip.NewWriter(&buf)
				added := 0
				for _, e := range ents {
					if e.IsDir() {
						continue
					}
					if b, ferr := os.ReadFile(filepath.Join(dir, e.Name())); ferr == nil && len(b) > 0 {
						if fw, cerr := zw.Create(e.Name()); cerr == nil {
							if _, werr := fw.Write(b); werr == nil {
								added++
							}
						}
					}
				}
				_ = zw.Close()
				if added == 0 {
					h.tgRender(token, chatID, liveID, fmt.Sprintf("✕ <b>SSL Issued, but certificate files were not found in</b> <code>%s</code>", tgEsc(dir)), kb)
					return
				}
				_ = h.tgSendDocument(token, chatID, dom+"-cert.zip", buf.Bytes(), fmt.Sprintf("SSL Certificate: %s (saved to Storage Box cert/%s/)", dom, dom))
				h.tgRender(token, chatID, liveID, fmt.Sprintf("✓ <b>%s</b>\n▪ Domain: <code>%s</code>\n▪ Storage Box: <code>cert/%s/</code>",
					tgT(cfg, "گواهی SSL صادر و ارسال شد", "SSL Issued & Sent"), tgEsc(dom), tgEsc(dom)), kb)
				return
			}
		}
		kb := [][]map[string]string{{tgBtn(tgT(cfg, "‹ دامنه‌ها", "‹ Domains"), "mc:dom:home")}}
		h.tgRender(token, chatID, liveID, fmt.Sprintf("! <b>SSL Timeout (%s)</b>", tgEsc(dom)), kb)
	}()
}

// ── 3. Tools, Backup, Outbound & Storage Box ──

func (h *Handler) handleTGToolsCallback(token string, chatID, msgID int64, data string) {
	cfg := h.loadTelegramCfg()
	switch {
	case data == "mc:tools":
		obSt := tgT(cfg, "خاموش", "OFF")
		if isOutboundActive() {
			obSt = tgT(cfg, "فعال", "ACTIVE")
		}
		kb := [][]map[string]string{
			{
				tgBtn(tgT(cfg, "▸ بکاپ فوری (.zip)", "▸ Backup Now (.zip)"), "mc:backup"),
				tgBtn(tgT(cfg, "▪ استوریج باکس", "▪ Storage Box"), "mc:sb:list:0"),
			},
			{
				tgBtn(fmt.Sprintf("%s (%s)", tgT(cfg, "◈ اوتباند مستر", "◈ Outbound"), obSt), "mc:ob:view"),
				tgBtn(tgT(cfg, "↻ سینک باندل مستر", "↻ Sync Bundles"), "mc:bundle:sync"),
			},
			{
				tgBtn(tgT(cfg, "‹ منوی اصلی", "‹ Main Menu"), "mc:menu"),
			},
		}
		txt := fmt.Sprintf("<b>%s</b>\n────────────────────\n%s",
			tgT(cfg, "▫ ابزارها، بکاپ و استوریج باکس", "▫ Tools, Backup & Storage Box"),
			tgT(cfg, "برای ریستور کافیست فایل <code>.zip</code> یا <code>.mcbak</code> بکاپ را مستقیم در ربات بفرستید.", "Tip: send any MControl backup <code>.zip</code> or encrypted <code>.mcbak</code> directly here to restore."),
		)
		h.tgRender(token, chatID, msgID, txt, kb)

	case data == "mc:backup":
		h.tgRender(token, chatID, msgID, tgT(cfg, "▸ در حال ساخت و ارسال بکاپ رمزنگاری‌شده...", "▸ Creating & sending encrypted backup archive..."), nil)
		if err := h.sendTelegramBackup(chatID, "Manual"); err != nil {
			h.tgRender(token, chatID, msgID, "✕ Backup failed: <code>"+tgEsc(err.Error())+"</code>", h.mainMenuKB(cfg))
			return
		}
		h.tgRender(token, chatID, msgID, tgT(cfg, "✓ فایل بکاپ ارسال شد.", "✓ Backup archive sent."), [][]map[string]string{{
			tgBtn(tgT(cfg, "‹ ابزارها", "‹ Tools"), "mc:tools"),
			tgBtn(tgT(cfg, "‹ منوی اصلی", "‹ Menu"), "mc:menu"),
		}})

	case data == "mc:restore:confirm":
		if h.tenantMode {
			h.tgRender(token, chatID, msgID, tgT(cfg, "✕ این عملیات در حالت Tenant مجاز نیست.", "✕ This operation is disabled in tenant mode."), h.mainMenuKB(cfg))
			return
		}
		h.tg().mu.Lock()
		path := h.tg().pendingRestore[chatID]
		delete(h.tg().pendingRestore, chatID)
		h.tg().mu.Unlock()
		if path == "" {
			h.tgRender(token, chatID, msgID, tgT(cfg, "✕ فایل بکاپی در صف نیست.", "✕ No pending backup file."), h.mainMenuKB(cfg))
			return
		}
		if err := h.applyRestoreZipFromPath(path); err != nil {
			_ = os.Remove(path)
			h.tgRender(token, chatID, msgID, "✕ Restore failed: <code>"+tgEsc(err.Error())+"</code>", h.mainMenuKB(cfg))
			return
		}
		_ = os.Remove(path)
		h.tgRender(token, chatID, msgID, tgT(cfg, "✓ بکاپ بازیابی شد. پنل در حال ریستارت است...", "✓ Backup restored! Restarting panel..."), nil)
		h.triggerRestart(900 * time.Millisecond)

	case data == "mc:ob:view":
		if h.tenantMode {
			h.tgRender(token, chatID, msgID, tgT(cfg, "✕ مدیریت اوتباند مستر در حالت Tenant مجاز نیست.", "✕ Master Outbound is disabled in tenant mode."), h.mainMenuKB(cfg))
			return
		}
		ob := h.loadOutboundCfg()
		st := "○ STOPPED"
		if isOutboundActive() {
			st = "● ACTIVE (127.0.0.1:10808)"
		}
		var kb [][]map[string]string
		if isOutboundActive() {
			kb = append(kb, []map[string]string{tgBtn(tgT(cfg, "▪ توقف اوتباند", "▪ Stop Outbound"), "mc:ob:stop")})
		} else if len(ob.Nodes) > 0 {
			kb = append(kb, []map[string]string{tgBtn(tgT(cfg, "▸ شروع اوتباند", "▸ Start Outbound"), "mc:ob:start")})
		}
		for i, n := range ob.Nodes {
			if i >= 5 {
				break
			}
			mark := "▫"
			if n.ID == ob.ActiveNodeID {
				mark = "●"
			}
			kb = append(kb, []map[string]string{tgBtn(fmt.Sprintf("%s %s (%s)", mark, n.Name, strings.ToUpper(n.Proto)), "mc:ob:node:"+n.ID)})
		}
		kb = append(kb, []map[string]string{tgBtn(tgT(cfg, "‹ ابزارها", "‹ Tools"), "mc:tools")})
		h.tgRender(token, chatID, msgID, fmt.Sprintf("<b>◈ Master Outbound</b>\n────────────────────\n▪ Status: <b>%s</b>\n▪ Nodes: <b>%d</b> | Mode: <code>%s</code>", st, len(ob.Nodes), tgEsc(ob.Mode)), kb)

	case data == "mc:ob:stop":
		if h.tenantMode {
			h.tgRender(token, chatID, msgID, tgT(cfg, "✕ مدیریت اوتباند مستر در حالت Tenant مجاز نیست.", "✕ Master Outbound is disabled in tenant mode."), h.mainMenuKB(cfg))
			return
		}
		ob := h.loadOutboundCfg()
		ob.Enabled = false
		_ = h.saveOutboundCfg(ob)
		_, _ = runBashWithTimeout(12*time.Second, "systemctl disable --now "+outboundUnit+" 2>/dev/null || true")
		h.handleTGToolsCallback(token, chatID, msgID, "mc:ob:view")

	case data == "mc:ob:start" || strings.HasPrefix(data, "mc:ob:node:"):
		if h.tenantMode {
			h.tgRender(token, chatID, msgID, tgT(cfg, "✕ مدیریت اوتباند مستر در حالت Tenant مجاز نیست.", "✕ Master Outbound is disabled in tenant mode."), h.mainMenuKB(cfg))
			return
		}
		ob := h.loadOutboundCfg()
		if strings.HasPrefix(data, "mc:ob:node:") {
			ob.ActiveNodeID = strings.TrimPrefix(data, "mc:ob:node:")
			ob.Mode = "single"
		}
		ob.Enabled = true
		_ = h.saveOutboundCfg(ob)
		_, _, _, _ = h.applyAndStartOutbound(ob)
		h.handleTGToolsCallback(token, chatID, msgID, "mc:ob:view")

	case strings.HasPrefix(data, "mc:sb:list:"):
		page, _ := strconv.Atoi(strings.TrimPrefix(data, "mc:sb:list:"))
		dir := h.storageBoxDir()
		_ = os.MkdirAll(dir, 0750)
		ents, _ := os.ReadDir(dir)
		var names []string
		for _, e := range ents {
			if !strings.HasPrefix(e.Name(), ".") && !strings.HasSuffix(e.Name(), ".tmp") {
				nm := e.Name()
				if e.IsDir() {
					nm += "/"
				}
				names = append(names, nm)
			}
		}
		slice, curP, totalP := tgPaginate(names, page, cfg.pageSize())
		var kb [][]map[string]string
		for _, nm := range slice {
			clean := strings.TrimSuffix(nm, "/")
			kb = append(kb, []map[string]string{tgBtn("▪ "+nm, fmt.Sprintf("mc:sb:pushpick:%s:0", h.tgPutTok(clean)))})
		}
		if totalP > 1 {
			var nav []map[string]string
			if curP > 0 {
				nav = append(nav, tgBtn("‹", fmt.Sprintf("mc:sb:list:%d", curP-1)))
			}
			nav = append(nav, tgBtn(fmt.Sprintf("%d / %d", curP+1, totalP), "mc:noop"))
			if curP < totalP-1 {
				nav = append(nav, tgBtn("›", fmt.Sprintf("mc:sb:list:%d", curP+1)))
			}
			kb = append(kb, nav)
		}
		kb = append(kb, []map[string]string{tgBtn(tgT(cfg, "‹ ابزارها", "‹ Tools"), "mc:tools")})
		h.tgRender(token, chatID, msgID, fmt.Sprintf("<b>▪ Master Storage Box</b> (%d)\n────────────────────\n▪ Path: <code>%s</code>\n\n%s",
			len(names), tgEsc(dir), tgT(cfg, "آیتمی را انتخاب کنید تا به <code>/root</code> سرور مقصد کپی شود:", "Tap an item to push to a server's <code>/root</code>:")), kb)

	case strings.HasPrefix(data, "mc:sb:pushpick:"):
		parts := strings.Split(strings.TrimPrefix(data, "mc:sb:pushpick:"), ":")
		if len(parts) < 1 {
			return
		}
		iTok := parts[0]
		page := 0
		if len(parts) >= 2 {
			page, _ = strconv.Atoi(parts[1])
		}
		item := h.tgGetTok(iTok)
		if item == "" {
			h.handleTGToolsCallback(token, chatID, msgID, "mc:sb:list:0")
			return
		}
		srvs, _ := h.store.ListServers()
		slice, curP, totalP := tgPaginate(srvs, page, cfg.pageSize())
		var kb [][]map[string]string
		for _, s := range slice {
			kb = append(kb, []map[string]string{
				tgBtn(fmt.Sprintf("▸ %s (%s)", s.Name, s.Host), fmt.Sprintf("mc:sb:pushdo:%d:%s", s.ID, iTok)),
			})
		}
		if totalP > 1 {
			var nav []map[string]string
			if curP > 0 {
				nav = append(nav, tgBtn("‹", fmt.Sprintf("mc:sb:pushpick:%s:%d", iTok, curP-1)))
			}
			nav = append(nav, tgBtn(fmt.Sprintf("%d / %d", curP+1, totalP), "mc:noop"))
			if curP < totalP-1 {
				nav = append(nav, tgBtn("›", fmt.Sprintf("mc:sb:pushpick:%s:%d", iTok, curP+1)))
			}
			kb = append(kb, nav)
		}
		kb = append(kb, []map[string]string{tgBtn(tgT(cfg, "‹ استوریج باکس", "‹ Storage Box"), "mc:sb:list:0")})
		h.tgRender(token, chatID, msgID, fmt.Sprintf("<b>▸ Push Storage Box Item</b>\n▪ Item: <code>%s</code> → <code>/root</code>\n\n%s",
			tgEsc(item), tgT(cfg, "سرور مقصد را انتخاب کنید:", "Select target server:")), kb)

	case strings.HasPrefix(data, "mc:sb:pushdo:"):
		rest := strings.TrimPrefix(data, "mc:sb:pushdo:")
		parts := strings.SplitN(rest, ":", 2)
		if len(parts) != 2 {
			return
		}
		sid, _ := strconv.ParseInt(parts[0], 10, 64)
		item := h.tgGetTok(parts[1])
		if item == "" {
			h.handleTGToolsCallback(token, chatID, msgID, "mc:sb:list:0")
			return
		}
		h.tgRender(token, chatID, msgID, fmt.Sprintf("▸ Pushing <code>%s</code>...", tgEsc(item)), nil)
		_, nFiles, destDir, _, err := h.storageBoxPush([]string{item}, []int64{sid}, "/root")
		kb := [][]map[string]string{{tgBtn(tgT(cfg, "‹ استوریج باکس", "‹ Storage Box"), "mc:sb:list:0")}}
		if err != nil {
			h.tgRender(token, chatID, msgID, "✕ Push failed: <code>"+tgEsc(err.Error())+"</code>", kb)
			return
		}
		h.tgRender(token, chatID, msgID, fmt.Sprintf("✓ Copied <b>%d</b> file(s) from <code>%s</code> to <code>%s</code>.", nFiles, tgEsc(item), tgEsc(destDir)), kb)
	}
}

// ── 4. System, Updates, Language & Emergency ──

func (h *Handler) handleTGSystemCallback(token string, chatID, msgID int64, data string) {
	cfg := h.loadTelegramCfg()
	switch {
	case data == "mc:sys":
		langBtn := tgBtn("Language: English (EN)", "mc:lang:en")
		if !cfg.isFA() {
			langBtn = tgBtn("زبان ربات: فارسی (FA)", "mc:lang:fa")
		}
		kb := [][]map[string]string{
			{
				tgBtn(tgT(cfg, "▪ وضعیت کامل", "▪ Full Status"), "mc:status"),
				tgBtn(tgT(cfg, "↻ بررسی آپدیت", "↻ Check Updates"), "mc:updates"),
			},
			{
				langBtn,
				tgBtn(tgT(cfg, "! ابزارهای اضطراری", "! Emergency Tools"), "mc:emergency"),
			},
			{
				tgBtn(tgT(cfg, "‹ منوی اصلی", "‹ Main Menu"), "mc:menu"),
			},
		}
		h.tgRender(token, chatID, msgID, fmt.Sprintf("<b>%s</b>\n────────────────────\n%s",
			tgT(cfg, "≡ سیستم، آپدیت و تنظیمات ربات", "≡ System, Updates & Bot Settings"),
			tgT(cfg, "گزینه مورد نظر را انتخاب کنید:", "Choose an option:")), kb)

	case strings.HasPrefix(data, "mc:lang:"):
		lang := strings.TrimPrefix(data, "mc:lang:")
		if lang != "en" {
			lang = "fa"
		}
		cfg.Language = lang
		h.saveTelegramCfg(cfg)
		_ = h.tgSyncCommands(token, cfg)
		h.tgRender(token, chatID, msgID, h.buildMenuHeader(cfg), h.mainMenuKB(cfg))

	case data == "mc:bundle:sync":
		if h.tenantMode {
			h.tgRender(token, chatID, msgID, tgT(cfg, "✕ همگام‌سازی باندل مستر در حالت Tenant مجاز نیست.", "✕ Master Bundle Sync is disabled in tenant mode."), h.mainMenuKB(cfg))
			return
		}
		h.tgRender(token, chatID, msgID, tgT(cfg, "▸ در حال همگام‌سازی باندل‌های AMD64 و ARM64 روی مستر...", "▸ Syncing AMD64 & ARM64 bundles on Master..."), nil)
		st := h.store.GetSettings()
		irBase := strings.TrimRight(st.IranMirrorURL, "/")
		bIR := ""
		if irBase != "" {
			bIR = irBase + "/" + bundleFileName
		}
		_ = os.Remove(filepath.Join(h.cacheDir(), "bundle", bundleFileName))
		errAmd := h.ensureCachedFile("bundle/"+bundleFileName, defaultBundleGH, bIR)
		armFile := bundleFileForArch("arm64")
		armIR := ""
		if irBase != "" {
			armIR = irBase + "/" + armFile
		}
		_ = os.Remove(filepath.Join(h.cacheDir(), "bundle", armFile))
		errArm := h.ensureCachedFile("bundle/"+armFile, bundleGHForArch("arm64"), armIR)
		kb := [][]map[string]string{{tgBtn(tgT(cfg, "‹ ابزارها", "‹ Tools"), "mc:tools")}}
		h.tgRender(token, chatID, msgID, fmt.Sprintf("<b>↻ Master Bundle Sync</b>\n▪ amd64: <b>%v</b>\n▪ arm64: <b>%v</b>", errAmd == nil, errArm == nil), kb)

	case data == "mc:updates":
		st := h.store.GetSettings()
		chk := updater.CheckAll(st.PanelGitHubURL, st.PanelMirrorURL, h.githubSocksProxy(), st.BetaBuilds, st.InstalledBetaBuild)
		curLbl := "v" + chk.CurrentVersion
		if chk.InstalledBetaBuild > 0 {
			curLbl += fmt.Sprintf(" · Beta #%d", chk.InstalledBetaBuild)
		}
		txt := fmt.Sprintf("<b>↻ Panel Updates</b>\n────────────────────\n▪ Installed: <code>%s</code>\n▪ GitHub: <code>%s</code>\n▪ Mirror: <code>%s</code>",
			curLbl, tgFmtSrc(chk.GitHub), tgFmtSrc(chk.Mirror))
		if chk.Beta.Enabled {
			txt += fmt.Sprintf("\n▪ Beta (GitHub): <code>%s</code>\n▪ Beta (Mirror): <code>%s</code>", tgFmtBeta(chk.Beta), tgFmtBeta(chk.BetaMirror))
		}
		kb := [][]map[string]string{
			{
				tgBtn(tgT(cfg, "▸ آپدیت گیت‌هاب", "▸ Update GitHub"), "mc:upd:github"),
				tgBtn(tgT(cfg, "▸ آپدیت میرور ایران", "▸ Update Mirror"), "mc:upd:mirror"),
			},
		}
		if chk.Beta.Enabled {
			kb = append(kb, []map[string]string{
				tgBtn(tgT(cfg, "▸ بتا (گیت‌هاب)", "▸ Beta (GitHub)"), "mc:upd:beta"),
				tgBtn(tgT(cfg, "▸ بتا (میرور)", "▸ Beta (Mirror)"), "mc:upd:beta_mirror"),
			})
		}
		kb = append(kb, []map[string]string{tgBtn(tgT(cfg, "‹ سیستم", "‹ System"), "mc:sys")})
		h.tgRender(token, chatID, msgID, txt, kb)

	case strings.HasPrefix(data, "mc:upd:"):
		if h.tenantMode {
			h.tgRender(token, chatID, msgID, tgT(cfg, "✕ آپدیت پنل مستر در حالت Tenant مجاز نیست.", "✕ Panel updates are disabled in tenant mode."), h.mainMenuKB(cfg))
			return
		}
		src := strings.TrimPrefix(data, "mc:upd:")
		if src != "github" && src != "mirror" && src != "beta" && src != "beta_mirror" {
			src = "github"
		}
		st := h.store.GetSettings()
		bakDone := make(chan struct{})
		go func(s string) {
			defer close(bakDone)
			h.maybeSendPreUpdateBackup(s)
		}(src)
		err := updater.StartRemoteUpdate(src, st.PanelGitHubURL, st.PanelMirrorURL, h.githubSocksProxy(), st.AllowUnverified, func(build int) {
			_ = h.store.SetInstalledBetaBuild(build)
			if build > 0 {
				_ = h.store.SetSetting("beta_builds", "1")
			} else {
				_ = h.store.SetSetting("beta_builds", "0")
			}
		}, func() {
			select {
			case <-bakDone:
			case <-time.After(8 * time.Second):
			}
			time.Sleep(1000 * time.Millisecond)
			h.requestShutdown()
		})
		if err != nil {
			h.tgRender(token, chatID, msgID, "✕ Update failed: <code>"+tgEsc(err.Error())+"</code>", h.mainMenuKB(cfg))
		} else {
			h.tgRender(token, chatID, msgID, "✓ Update started from <b>"+tgEsc(src)+"</b>. Downloading & restarting panel...", nil)
		}

	case data == "mc:emergency":
		if h.tenantMode {
			h.tgRender(token, chatID, msgID, tgT(cfg, "✕ ابزارهای اضطراری میزبان در حالت Tenant مجاز نیست.", "✕ Host emergency tools are disabled in tenant mode."), h.mainMenuKB(cfg))
			return
		}
		_, wpath, port := h.store.GetPanelConfig(h.currentPort)
		st := sysinfo.Collect()
		urlStr := fmt.Sprintf("http://%s:%s/%s/", st.IPv4, port, wpath)
		txt := fmt.Sprintf("<b>! %s</b>\n────────────────────\n▪ Panel URL: <code>%s</code>\n▪ Port: <code>%s</code> | Path: <code>/%s/</code>",
			tgT(cfg, "ابزارهای اضطراری پنل", "Emergency Panel Tools"), tgEsc(urlStr), tgEsc(port), tgEsc(wpath))
		kb := [][]map[string]string{
			{
				tgBtn(tgT(cfg, "↻ ریستارت پنل", "↻ Restart Panel"), "mc:em:restart_ask"),
				tgBtn(tgT(cfg, "▪ غیرفعال‌سازی 2FA", "▪ Disable 2FA"), "mc:em:reset2fa"),
			},
			{tgBtn(tgT(cfg, "‹ سیستم", "‹ System"), "mc:sys")},
		}
		h.tgRender(token, chatID, msgID, txt, kb)

	case data == "mc:em:restart_ask":
		if h.tenantMode {
			h.tgRender(token, chatID, msgID, tgT(cfg, "✕ ریستارت سرویس مستر در حالت Tenant مجاز نیست.", "✕ Service restart is disabled in tenant mode."), h.mainMenuKB(cfg))
			return
		}
		if !cfg.confirmDestr() {
			h.tgRender(token, chatID, msgID, tgT(cfg, "▸ در حال ریستارت سرویس MControl...", "▸ Restarting MControl..."), nil)
			h.triggerRestart(800 * time.Millisecond)
			return
		}
		kb := [][]map[string]string{{
			tgBtn(tgT(cfg, "✓ بله، ریستارت شود", "✓ Confirm Restart"), "mc:em:restart"),
			tgBtn(tgT(cfg, "‹ انصراف", "‹ Cancel"), "mc:emergency"),
		}}
		h.tgRender(token, chatID, msgID, tgT(cfg, "! آیا مطمئن هستید که سرویس پنل MControl ریستارت شود؟", "! Confirm restarting the MControl panel service?"), kb)

	case data == "mc:em:restart":
		if h.tenantMode {
			h.tgRender(token, chatID, msgID, tgT(cfg, "✕ ریستارت سرویس مستر در حالت Tenant مجاز نیست.", "✕ Service restart is disabled in tenant mode."), h.mainMenuKB(cfg))
			return
		}
		h.tgRender(token, chatID, msgID, tgT(cfg, "▸ در حال ریستارت سرویس MControl...", "▸ Restarting MControl service..."), nil)
		h.triggerRestart(800 * time.Millisecond)

	case data == "mc:em:reset2fa":
		_ = h.store.SetSetting("twofa_enabled", "0")
		h.tgRender(token, chatID, msgID, tgT(cfg, "✓ ورود دو مرحله‌ای (2FA) غیرفعال شد.", "✓ 2FA has been disabled."), [][]map[string]string{{
			tgBtn(tgT(cfg, "‹ سیستم", "‹ System"), "mc:sys"),
		}})
	}
}
