package api

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/htzserv/MControl/internal/db"
	"github.com/htzserv/MControl/internal/sshclient"
)

func (h *Handler) handleTGTunnelCallback(token string, chatID, msgID int64, data string) {
	cfg := h.loadTelegramCfg()
	switch {
	case strings.HasPrefix(data, "mc:tun:list:"):
		page, _ := strconv.Atoi(strings.TrimPrefix(data, "mc:tun:list:"))
		h.tgSetWizard(chatID, nil)
		h.tgShowTunnelsList(token, chatID, msgID, page)

	case strings.HasPrefix(data, "mc:tun:view:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "mc:tun:view:"), 10, 64)
		h.tgSetWizard(chatID, nil)
		h.tgShowTunnelDetail(token, chatID, msgID, id)

	case strings.HasPrefix(data, "mc:tun:act:"):
		parts := strings.Split(strings.TrimPrefix(data, "mc:tun:act:"), ":")
		if len(parts) != 2 {
			return
		}
		id, _ := strconv.ParseInt(parts[0], 10, 64)
		action := parts[1]
		h.tgRender(token, chatID, msgID, fmt.Sprintf("▸ <b>#%d — %s</b>...", id, strings.ToUpper(action)), nil)
		out := h.runTunnelActionInternal(id, action)
		if len(out) > 2800 {
			out = out[len(out)-2800:]
		}
		kb := [][]map[string]string{{
			tgBtn(tgT(cfg, "‹ بازگشت به تانل", "‹ Back to Tunnel"), fmt.Sprintf("mc:tun:view:%d", id)),
			tgBtn(tgT(cfg, "‹ لیست تانل‌ها", "‹ Tunnels"), "mc:tun:list:0"),
		}}
		h.tgRender(token, chatID, msgID, fmt.Sprintf("<b>#%d — %s</b>\n<pre>%s</pre>", id, strings.ToUpper(action), tgEsc(out)), kb)

	case strings.HasPrefix(data, "mc:tun:editp:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "mc:tun:editp:"), 10, 64)
		t, err := h.store.GetTunnel(id)
		if err != nil {
			h.tgShowTunnelsList(token, chatID, msgID, 0)
			return
		}
		h.tgSetWizard(chatID, &tgWizard{Kind: "edit_tun_ports", Step: "ports", MenuMsgID: msgID, TunnelID: id})
		txt := fmt.Sprintf("<b>%s — %s</b>\n────────────────────\n▪ Current Ports: <code>%s</code>\n\n%s",
			tgT(cfg, "ویرایش پورت‌های فوروارد", "Edit Forward Ports"),
			tgEsc(t.Name), tgEsc(t.Ports),
			tgT(cfg, "لیست جدید پورت‌ها را با کاما ارسال کنید (مثلاً <code>443, 8443, 2053</code>):", "Send the new comma-separated ports (e.g. <code>443, 8443, 2053</code>):"),
		)
		kb := [][]map[string]string{{
			tgBtn(tgT(cfg, "‹ بازگشت به تانل", "‹ Back"), fmt.Sprintf("mc:tun:view:%d", id)),
		}}
		h.tgRender(token, chatID, msgID, txt, kb)

	case strings.HasPrefix(data, "mc:tun:fkask:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "mc:tun:fkask:"), 10, 64)
		t, err := h.store.GetTunnel(id)
		if err != nil {
			h.tgShowTunnelsList(token, chatID, msgID, 0)
			return
		}
		if !cfg.confirmDestr() {
			h.tgForceKillTunnelPortsDo(token, chatID, msgID, t.IranServerID, t.Ports, t.TunnelPort, fmt.Sprintf("mc:tun:view:%d", id))
			return
		}
		txt := fmt.Sprintf("! <b>%s</b>\n────────────────────\n▪ Tunnel: <b>%s</b>\n▪ Ports: <code>%s</code> (ctrl: <code>%d</code>)\n\n%s",
			tgT(cfg, "تایید فورس کیل پورت‌ها", "Confirm Force Kill Ports"),
			tgEsc(t.Name), tgEsc(t.Ports), t.TunnelPort,
			tgT(cfg, "تمام پروسه‌های اشغال‌کننده این پورت‌ها روی سرور ایران بسته می‌شوند (SSH، ایجنت و پنل ایمن می‌مانند).", "All processes occupying these ports on Iran server will be killed (SSH, Agent & Panel ports stay protected)."),
		)
		kb := [][]map[string]string{{
			tgBtn(tgT(cfg, "✓ اجرای Force Kill", "✓ Force Kill Now"), fmt.Sprintf("mc:tun:fkdo:%d", id)),
			tgBtn(tgT(cfg, "‹ انصراف", "‹ Cancel"), fmt.Sprintf("mc:tun:view:%d", id)),
		}}
		h.tgRender(token, chatID, msgID, txt, kb)

	case strings.HasPrefix(data, "mc:tun:fkdo:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "mc:tun:fkdo:"), 10, 64)
		t, err := h.store.GetTunnel(id)
		if err != nil {
			h.tgShowTunnelsList(token, chatID, msgID, 0)
			return
		}
		h.tgForceKillTunnelPortsDo(token, chatID, msgID, t.IranServerID, t.Ports, t.TunnelPort, fmt.Sprintf("mc:tun:view:%d", id))

	case strings.HasPrefix(data, "mc:tun:delask:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "mc:tun:delask:"), 10, 64)
		if !cfg.confirmDestr() {
			h.tgDeleteTunnelDo(token, chatID, msgID, id)
			return
		}
		t, err := h.store.GetTunnel(id)
		if err != nil {
			h.tgShowTunnelsList(token, chatID, msgID, 0)
			return
		}
		txt := fmt.Sprintf("! <b>%s</b>\n────────────────────\n%s <b>%s</b> (#%d · %s ⇄ %s)?",
			tgT(cfg, "تایید حذف تانل", "Confirm Tunnel Deletion"),
			tgT(cfg, "تانل از هر دو سرور ایران و خارج پاک‌سازی و حذف شود:", "Clean up & delete tunnel from both servers:"),
			tgEsc(t.Name), t.ID, tgEsc(t.IranName), tgEsc(t.ForeignName),
		)
		kb := [][]map[string]string{{
			tgBtn(tgT(cfg, "✓ بله، حذف کامل", "✓ Delete Tunnel"), fmt.Sprintf("mc:tun:deldo:%d", id)),
			tgBtn(tgT(cfg, "‹ انصراف", "‹ Cancel"), fmt.Sprintf("mc:tun:view:%d", id)),
		}}
		h.tgRender(token, chatID, msgID, txt, kb)

	case strings.HasPrefix(data, "mc:tun:deldo:") || strings.HasPrefix(data, "mc:tun:del:"):
		raw := strings.TrimPrefix(strings.TrimPrefix(data, "mc:tun:deldo:"), "mc:tun:del:")
		id, _ := strconv.ParseInt(raw, 10, 64)
		h.tgDeleteTunnelDo(token, chatID, msgID, id)

	case data == "mc:tw:start":
		h.tgStartManualTunnelWiz(token, chatID, msgID)

	case strings.HasPrefix(data, "mc:tw:irpage:"):
		wiz := h.tgGetWizard(chatID)
		if wiz == nil || wiz.Kind != "new_tun" {
			h.tgStartManualTunnelWiz(token, chatID, msgID)
			return
		}
		p, _ := strconv.Atoi(strings.TrimPrefix(data, "mc:tw:irpage:"))
		wiz.Step = "iran"
		h.tgRenderTunnelWizardPage(token, chatID, msgID, wiz, p)

	case strings.HasPrefix(data, "mc:tw:frpage:"):
		wiz := h.tgGetWizard(chatID)
		if wiz == nil || wiz.Kind != "new_tun" {
			h.tgStartManualTunnelWiz(token, chatID, msgID)
			return
		}
		p, _ := strconv.Atoi(strings.TrimPrefix(data, "mc:tw:frpage:"))
		wiz.Step = "foreign"
		h.tgRenderTunnelWizardPage(token, chatID, msgID, wiz, p)

	case strings.HasPrefix(data, "mc:tw:ir:"):
		wiz := h.tgGetWizard(chatID)
		if wiz == nil || wiz.Kind != "new_tun" {
			wiz = &tgWizard{Kind: "new_tun", MenuMsgID: msgID, IPMode: "v4"}
		}
		wiz.IranID, _ = strconv.ParseInt(strings.TrimPrefix(data, "mc:tw:ir:"), 10, 64)
		wiz.Step = "foreign"
		wiz.MenuMsgID = msgID
		h.tgSetWizard(chatID, wiz)
		h.tgRenderTunnelWizardStep(token, chatID, msgID, wiz)

	case strings.HasPrefix(data, "mc:tw:fr:"):
		wiz := h.tgGetWizard(chatID)
		if wiz == nil || wiz.Kind != "new_tun" {
			h.tgStartManualTunnelWiz(token, chatID, msgID)
			return
		}
		wiz.ForID, _ = strconv.ParseInt(strings.TrimPrefix(data, "mc:tw:fr:"), 10, 64)
		wiz.Step = "engine"
		wiz.MenuMsgID = msgID
		h.tgSetWizard(chatID, wiz)
		h.tgRenderTunnelWizardStep(token, chatID, msgID, wiz)

	case strings.HasPrefix(data, "mc:tw:eng:"):
		wiz := h.tgGetWizard(chatID)
		if wiz == nil || wiz.Kind != "new_tun" {
			h.tgStartManualTunnelWiz(token, chatID, msgID)
			return
		}
		wiz.Engine = strings.TrimPrefix(data, "mc:tw:eng:")
		wiz.Preset = ""
		wiz.Step = "transport"
		wiz.MenuMsgID = msgID
		h.tgSetWizard(chatID, wiz)
		h.tgRenderTunnelWizardStep(token, chatID, msgID, wiz)

	case strings.HasPrefix(data, "mc:tw:tr:"):
		wiz := h.tgGetWizard(chatID)
		if wiz == nil || wiz.Kind != "new_tun" {
			h.tgStartManualTunnelWiz(token, chatID, msgID)
			return
		}
		tr := strings.TrimPrefix(data, "mc:tw:tr:")
		if wiz.Engine == "kernel" {
			wiz.Engine = "mpulse"
			wiz.Transport = tr
			wiz.Preset = ""
		} else {
			engNorm, defPreset := normalizeTunnelEngineAlias(wiz.Engine)
			wiz.Engine = engNorm
			wiz.Transport = tr
			wiz.Preset = defPreset
		}
		wiz.Step = "ipmode"
		wiz.MenuMsgID = msgID
		h.tgSetWizard(chatID, wiz)
		h.tgRenderTunnelWizardStep(token, chatID, msgID, wiz)

	case strings.HasPrefix(data, "mc:tw:ip:"):
		wiz := h.tgGetWizard(chatID)
		if wiz == nil || wiz.Kind != "new_tun" {
			h.tgStartManualTunnelWiz(token, chatID, msgID)
			return
		}
		wiz.IPMode = strings.TrimPrefix(data, "mc:tw:ip:")
		wiz.TunnelPort = h.pickFreeControlPortInternal(wiz.IranID, wiz.ForID)
		wiz.Step = "ports"
		wiz.MenuMsgID = msgID
		h.tgSetWizard(chatID, wiz)
		h.tgRenderTunnelWizardStep(token, chatID, msgID, wiz)

	case strings.HasPrefix(data, "mc:tw:back:"):
		wiz := h.tgGetWizard(chatID)
		if wiz == nil || wiz.Kind != "new_tun" {
			h.tgStartManualTunnelWiz(token, chatID, msgID)
			return
		}
		wiz.Step = strings.TrimPrefix(data, "mc:tw:back:")
		wiz.MenuMsgID = msgID
		h.tgSetWizard(chatID, wiz)
		h.tgRenderTunnelWizardStep(token, chatID, msgID, wiz)

	case data == "mc:tw:fk":
		wiz := h.tgGetWizard(chatID)
		if wiz == nil || wiz.Kind != "new_tun" {
			h.tgShowTunnelsList(token, chatID, msgID, 0)
			return
		}
		h.tgForceKillTunnelPortsDo(token, chatID, msgID, wiz.IranID, wiz.Ports, wiz.TunnelPort, "mc:tw:back:review")

	case data == "mc:tw:deploy":
		wiz := h.tgGetWizard(chatID)
		if wiz == nil || wiz.Kind != "new_tun" {
			h.tgShowTunnelsList(token, chatID, msgID, 0)
			return
		}
		h.tgSetWizard(chatID, nil)
		h.deployTunnelFromTGv2(token, chatID, msgID, wiz)

	case data == "mc:sw:start":
		h.tgStartSmartTunnelWiz(token, chatID, msgID)

	case data == "mc:sw:stop":
		h.smartMu.Lock()
		h.smartStop = true
		h.smartMu.Unlock()
		h.tgRender(token, chatID, msgID, tgT(cfg, "▪ درخواست توقف اسمارت تانل ثبت شد...", "▪ Smart Tunnel stop requested..."), [][]map[string]string{{
			tgBtn(tgT(cfg, "‹ لیست تانل‌ها", "‹ Tunnels"), "mc:tun:list:0"),
		}})

	case strings.HasPrefix(data, "mc:sw:irpage:"):
		wiz := h.tgGetWizard(chatID)
		if wiz == nil || wiz.Kind != "smart_tun" {
			h.tgStartSmartTunnelWiz(token, chatID, msgID)
			return
		}
		p, _ := strconv.Atoi(strings.TrimPrefix(data, "mc:sw:irpage:"))
		wiz.Step = "iran"
		h.tgRenderSmartWizardPage(token, chatID, msgID, wiz, p)

	case strings.HasPrefix(data, "mc:sw:frpage:"):
		wiz := h.tgGetWizard(chatID)
		if wiz == nil || wiz.Kind != "smart_tun" {
			h.tgStartSmartTunnelWiz(token, chatID, msgID)
			return
		}
		p, _ := strconv.Atoi(strings.TrimPrefix(data, "mc:sw:frpage:"))
		wiz.Step = "foreign"
		h.tgRenderSmartWizardPage(token, chatID, msgID, wiz, p)

	case strings.HasPrefix(data, "mc:sw:ir:"):
		wiz := &tgWizard{Kind: "smart_tun", Step: "foreign", MenuMsgID: msgID}
		wiz.IranID, _ = strconv.ParseInt(strings.TrimPrefix(data, "mc:sw:ir:"), 10, 64)
		h.tgSetWizard(chatID, wiz)
		h.tgRenderSmartWizardStep(token, chatID, msgID, wiz)

	case strings.HasPrefix(data, "mc:sw:fr:"):
		wiz := h.tgGetWizard(chatID)
		if wiz == nil || wiz.Kind != "smart_tun" {
			h.tgStartSmartTunnelWiz(token, chatID, msgID)
			return
		}
		wiz.ForID, _ = strconv.ParseInt(strings.TrimPrefix(data, "mc:sw:fr:"), 10, 64)
		wiz.Step = "ports"
		wiz.MenuMsgID = msgID
		h.tgSetWizard(chatID, wiz)
		h.tgRenderSmartWizardStep(token, chatID, msgID, wiz)
	}
}

func (h *Handler) pickFreeControlPortInternal(iranID, foreignID int64) int {
	used := map[int]bool{}
	if all, err := h.store.ListTunnels(); err == nil {
		for _, t := range all {
			if t.IranServerID == iranID || t.ForeignServerID == foreignID {
				used[t.TunnelPort] = true
			}
		}
	}
	base := 22000 + int(time.Now().UnixNano()%18000)
	for i := 0; i < 200; i++ {
		cand := base + i
		if cand > 60000 {
			cand = 22000 + (i % 1000)
		}
		if !used[cand] {
			return cand
		}
	}
	return 24080
}

func (h *Handler) tgShowTunnelsList(token string, chatID, msgID int64, page int) {
	cfg := h.loadTelegramCfg()
	tuns, _ := h.store.ListTunnels()
	actCnt := 0
	for _, t := range tuns {
		if t.Status == "active" {
			actCnt++
		}
	}
	slice, curP, totalP := tgPaginate(tuns, page, cfg.pageSize())

	var kb [][]map[string]string
	kb = append(kb, []map[string]string{
		tgBtn(tgT(cfg, "＋ تانل دستی", "＋ Manual Tunnel"), "mc:tw:start"),
		tgBtn(tgT(cfg, "◆ اسمارت تانل", "◆ Smart Tunnel"), "mc:sw:start"),
	})

	for _, t := range slice {
		dot := "○"
		if t.Status == "active" {
			dot = "●"
		}
		tr := strings.ToUpper(strings.Split(t.Transport, "@")[0])
		if tr == "" || tr == "RAW" {
			tr = strings.ToUpper(t.Engine)
		}
		lbl := fmt.Sprintf("%s %s · %s · %s⇄%s", dot, t.Name, tr, t.IranName, t.ForeignName)
		kb = append(kb, []map[string]string{tgBtn(lbl, fmt.Sprintf("mc:tun:view:%d", t.ID))})
	}

	if totalP > 1 {
		var nav []map[string]string
		if curP > 0 {
			nav = append(nav, tgBtn("‹", fmt.Sprintf("mc:tun:list:%d", curP-1)))
		}
		nav = append(nav, tgBtn(fmt.Sprintf("%d / %d", curP+1, totalP), "mc:noop"))
		if curP < totalP-1 {
			nav = append(nav, tgBtn("›", fmt.Sprintf("mc:tun:list:%d", curP+1)))
		}
		kb = append(kb, nav)
	}

	kb = append(kb, []map[string]string{
		tgBtn(tgT(cfg, "↻ بروزرسانی", "↻ Refresh"), fmt.Sprintf("mc:tun:list:%d", curP)),
		tgBtn(tgT(cfg, "‹ منوی اصلی", "‹ Main Menu"), "mc:menu"),
	})

	txt := fmt.Sprintf("<b>%s</b> (%d/%d %s)\n────────────────────\n%s",
		tgT(cfg, "◆ مدیریت تانل‌ها", "◆ Tunnels"),
		actCnt, len(tuns), tgT(cfg, "فعال", "active"),
		tgT(cfg, "برای مدیریت روی یک تانل بزنید یا تانل جدید بسازید:", "Tap a tunnel to manage or deploy a new one:"),
	)
	if len(tuns) == 0 {
		txt += "\n\n<i>" + tgT(cfg, "هنوز تانلی ثبت نشده است.", "No tunnels configured yet.") + "</i>"
	}
	h.tgRender(token, chatID, msgID, txt, kb)
}

func (h *Handler) tgShowTunnelDetail(token string, chatID, msgID, id int64) {
	cfg := h.loadTelegramCfg()
	t, err := h.store.GetTunnel(id)
	if err != nil {
		h.tgShowTunnelsList(token, chatID, msgID, 0)
		return
	}
	dot := "○ " + strings.ToUpper(t.Status)
	if t.Status == "active" {
		dot = "● ACTIVE"
	}
	txt := fmt.Sprintf(
		"<b>◆ %s</b> (#%d)\n"+
			"────────────────────\n"+
			"▪ Status: <b>%s</b>\n"+
			"▪ Engine: <code>%s</code> (<code>%s</code>)\n"+
			"▪ Route: <b>%s</b> ⇄ <b>%s</b>\n"+
			"▪ Control Port: <code>%d</code>\n"+
			"▪ Forward Ports: <code>%s</code>",
		tgEsc(t.Name), t.ID, dot,
		strings.ToUpper(t.Engine), tgEsc(t.Transport),
		tgEsc(t.IranName), tgEsc(t.ForeignName),
		t.TunnelPort, tgEsc(t.Ports),
	)
	if t.LastError != "" && t.Status != "active" {
		errShort := t.LastError
		if len(errShort) > 220 {
			errShort = errShort[:220] + "..."
		}
		txt += "\n▪ Error: <code>" + tgEsc(errShort) + "</code>"
	}
	toggleBtn := tgBtn(tgT(cfg, "▪ توقف", "▪ Stop"), fmt.Sprintf("mc:tun:act:%d:stop", id))
	if t.Status != "active" {
		toggleBtn = tgBtn(tgT(cfg, "▸ شروع", "▸ Start"), fmt.Sprintf("mc:tun:act:%d:start", id))
	}
	kb := [][]map[string]string{
		{
			tgBtn(tgT(cfg, "↻ ریستارت", "↻ Restart"), fmt.Sprintf("mc:tun:act:%d:restart", id)),
			toggleBtn,
		},
		{
			tgBtn(tgT(cfg, "▸ ویرایش پورت‌ها", "▸ Edit Ports"), fmt.Sprintf("mc:tun:editp:%d", id)),
			tgBtn(tgT(cfg, "≡ لاگ‌ها", "≡ Logs"), fmt.Sprintf("mc:tun:act:%d:logs", id)),
		},
		{
			tgBtn(tgT(cfg, "◆ فورس کیل پورت‌ها", "◆ Force Kill Ports"), fmt.Sprintf("mc:tun:fkask:%d", id)),
			tgBtn(tgT(cfg, "× حذف تانل", "× Delete Tunnel"), fmt.Sprintf("mc:tun:delask:%d", id)),
		},
		{
			tgBtn(tgT(cfg, "‹ لیست تانل‌ها", "‹ Tunnels"), "mc:tun:list:0"),
			tgBtn(tgT(cfg, "‹ منوی اصلی", "‹ Menu"), "mc:menu"),
		},
	}
	h.tgRender(token, chatID, msgID, txt, kb)
}

func (h *Handler) runTunnelActionInternal(id int64, action string) string {
	tun, err := h.store.GetTunnel(id)
	if err != nil {
		return "tunnel not found"
	}
	if action == "start" || action == "restart" {
		if h.isLicenseTunnelsCut() {
			return "tunnels are currently cut by license administrator"
		}
		if action == "start" && tun.Status != "active" {
			if qErr := h.checkLicenseActiveTunnelQuota(); qErr != nil {
				return qErr.Error()
			}
		}
	}
	iranSrv, _ := h.store.GetServerWithSecret(tun.IranServerID)
	forSrv, _ := h.store.GetServerWithSecret(tun.ForeignServerID)
	unit := fmt.Sprintf("mcontrol-tun-%d.service", id)
	var cmd string
	switch action {
	case "start", "stop", "restart":
		cmd = fmt.Sprintf("systemctl %s %s 2>&1; systemctl is-active %s 2>&1", action, unit, unit)
	case "status":
		cmd = fmt.Sprintf("systemctl status %s --no-pager -l 2>&1 | head -n 16", unit)
	case "logs":
		cmd = fmt.Sprintf("journalctl -u %s -n 25 --no-pager 2>&1", unit)
	default:
		return "invalid action"
	}
	foreignFirst := tunnelNeedsForeignFirst(tun)
	var out strings.Builder
	var rIr, rFr sshclient.Result
	runIr := func() {
		if iranSrv != nil {
			rIr = h.runOnServer(iranSrv, cmd, 20*time.Second)
			out.WriteString("[IRAN] " + strings.TrimSpace(rIr.Output) + "\n")
		}
	}
	runFr := func() {
		if forSrv != nil {
			rFr = h.runOnServer(forSrv, cmd, 20*time.Second)
			out.WriteString("[FOREIGN] " + strings.TrimSpace(rFr.Output) + "\n")
		}
	}
	if foreignFirst && (action == "start" || action == "restart") {
		runFr()
		runIr()
	} else {
		runIr()
		runFr()
	}
	if action == "stop" {
		_ = h.store.UpdateTunnelStatus(id, "stopped", "")
	} else if action == "start" || action == "restart" {
		if rIr.Err == nil && rFr.Err == nil {
			_ = h.store.UpdateTunnelStatus(id, "active", "")
		} else {
			_ = h.store.UpdateTunnelStatus(id, "error", fmt.Sprintf("action %s failed", action))
		}
	}
	return strings.TrimSpace(out.String())
}

func (h *Handler) tgDeleteTunnelDo(token string, chatID, msgID, id int64) {
	cfg := h.loadTelegramCfg()
	h.tgRender(token, chatID, msgID, fmt.Sprintf(tgT(cfg, "▸ در حال پاک‌سازی کامل تانل #%d از هر دو سرور...", "▸ Cleaning up tunnel #%d on both servers..."), id), nil)
	msg := h.deleteTunnelInternal(id)
	h.tgRender(token, chatID, msgID, "✓ "+tgEsc(msg), [][]map[string]string{{
		tgBtn(tgT(cfg, "‹ لیست تانل‌ها", "‹ Tunnels"), "mc:tun:list:0"),
	}})
}

func (h *Handler) deleteTunnelInternal(id int64) string {
	tun, err := h.store.GetTunnel(id)
	if err != nil {
		return "Tunnel not found."
	}
	h.markTunnelDeleting(id, true)
	defer h.markTunnelDeleting(id, false)

	iranSrv, _ := h.store.GetServerWithSecret(tun.IranServerID)
	forSrv, _ := h.store.GetServerWithSecret(tun.ForeignServerID)

	otherUsedIran := map[int]bool{}
	if allTuns, err := h.store.ListTunnels(); err == nil {
		for _, ot := range allTuns {
			if ot.ID == id || ot.IranServerID != tun.IranServerID || ot.Status == "deleted" {
				continue
			}
			if _, op, oerr := normalizePorts(ot.Ports); oerr == nil {
				for _, p := range op {
					otherUsedIran[p] = true
				}
			}
			if ot.TunnelPort > 0 {
				otherUsedIran[ot.TunnelPort] = true
			}
		}
	}
	var sweepIran []int
	if _, pList, perr := normalizePorts(tun.Ports); perr == nil {
		for _, p := range pList {
			if !otherUsedIran[p] {
				sweepIran = append(sweepIran, p)
			}
		}
	}
	if tun.TunnelPort > 0 && !otherUsedIran[tun.TunnelPort] {
		sweepIran = append(sweepIran, tun.TunnelPort)
	}
	baseClean := buildTunnelCleanupScript(id)
	var wg sync.WaitGroup
	if iranSrv != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = h.runOnServer(iranSrv, baseClean+"\n"+buildOrphanTunnelPortSweepScript(sweepIran), 20*time.Second)
		}()
	}
	if forSrv != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = h.runOnServer(forSrv, baseClean, 20*time.Second)
		}()
	}
	wg.Wait()

	h.clearTunnelRuntimeState(id, true)
	_ = h.store.DeleteTunnel(id)
	return fmt.Sprintf("Tunnel %s (#%d) deleted from both servers.", tun.Name, id)
}

func (h *Handler) tgForceKillTunnelPortsDo(token string, chatID, msgID, serverID int64, portsCSV string, ctrlPort int, backCB string) {
	cfg := h.loadTelegramCfg()
	srv, err := h.store.GetServerWithSecret(serverID)
	if err != nil || srv == nil {
		h.tgRender(token, chatID, msgID, tgT(cfg, "✕ سرور پیدا نشد.", "✕ Server not found."), h.mainMenuKB(cfg))
		return
	}
	_, pList, _ := normalizePorts(portsCSV)
	if ctrlPort > 0 {
		pList = append(pList, ctrlPort)
	}
	prot := map[int]bool{22: true, outboundSocksPort: true, 2054: true}
	if srv.Port > 0 {
		prot[srv.Port] = true
	}
	if srv.AgentPort > 0 {
		prot[srv.AgentPort] = true
	}
	if pp, err := strconv.Atoi(strings.TrimSpace(h.currentPort)); err == nil && pp > 0 {
		prot[pp] = true
	}
	var allowed []string
	for _, p := range pList {
		if p >= 1 && p <= 65535 && !prot[p] {
			allowed = append(allowed, strconv.Itoa(p))
		}
	}
	if len(allowed) == 0 {
		h.tgRender(token, chatID, msgID, tgT(cfg, "✕ پورتی برای فورس کیل باقی نماند (پورت‌های مدیریتی محافظت شده‌اند).", "✕ No eligible ports (management ports are protected)."), [][]map[string]string{{
			tgBtn(tgT(cfg, "‹ بازگشت", "‹ Back"), backCB),
		}})
		return
	}
	h.tgRender(token, chatID, msgID, fmt.Sprintf(tgT(cfg, "▸ در حال آزادسازی پورت‌های <code>%s</code> روی <b>%s</b>...", "▸ Force-killing ports <code>%s</code> on <b>%s</b>..."), strings.Join(allowed, ", "), tgEsc(srv.Name)), nil)
	script := fmt.Sprintf(`LST=$(ss -H -tulnp 2>/dev/null || true)
for P in %s; do
  PIDS=$(printf '%%s\n' "$LST" | awk -v p="$P" '{n=split($5,a,":"); if(a[n]==p) print}' | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u)
  HAS_PROT=0
  for PID in $PIDS; do
    [ -z "$PID" ] && continue
    [ "$PID" -le 1 ] 2>/dev/null && HAS_PROT=1 && continue
    [ "$PID" = "$$" ] || [ "$PID" = "$PPID" ] && continue
    COMM=$(cat "/proc/$PID/comm" 2>/dev/null || true)
    case "$COMM" in sshd|systemd|init|mcontrol|mcontrol-agent|dockerd|containerd*) HAS_PROT=1; continue ;; esac
    UNIT=$(grep -oE '[A-Za-z0-9_.@-]+\.service' "/proc/$PID/cgroup" 2>/dev/null | head -n1 || true)
    if [ -n "$UNIT" ]; then
      case "$UNIT" in ssh.service|sshd.service|mcontrol.service|mcontrol-agent*.service|systemd-*.service|docker.service|containerd.service) HAS_PROT=1; continue ;; esac
      systemctl disable --now "$UNIT" 2>/dev/null || true
      systemctl kill -s SIGKILL "$UNIT" 2>/dev/null || true
      case "$UNIT" in mcontrol-tun-*.service) rm -f "/etc/systemd/system/$UNIT" "/etc/mcontrol/tunnels/${UNIT%%.service}"[._-]* 2>/dev/null || true ;; esac
    fi
    kill -9 "$PID" 2>/dev/null || true
  done
  if [ "$HAS_PROT" -eq 0 ] && command -v fuser >/dev/null 2>&1; then
    if ss -H -tuln 2>/dev/null | awk -v p="$P" '{n=split($5,a,":"); if(a[n]==p){found=1;exit}} END{exit !found}'; then
      fuser -k -9 "${P}/tcp" 2>/dev/null || true
      fuser -k -9 "${P}/udp" 2>/dev/null || true
    fi
  fi
done
systemctl daemon-reload 2>/dev/null || true
echo "FK_DONE"`, strings.Join(allowed, " "))
	_ = h.runOnServer(srv, script, 20*time.Second)
	h.tgRender(token, chatID, msgID, fmt.Sprintf("✓ <b>%s</b>\n▪ Server: <b>%s</b>\n▪ Ports: <code>%s</code>",
		tgT(cfg, "پورت‌های درگیر آزاد شدند", "Busy Ports Freed"), tgEsc(srv.Name), strings.Join(allowed, ", ")), [][]map[string]string{{
		tgBtn(tgT(cfg, "▸ ادامه / بازگشت", "▸ Continue / Back"), backCB),
	}})
}

func (h *Handler) handleTGEditTunnelPortsText(token string, chatID, userMsgID, menuID int64, wiz *tgWizard, text string) {
	cfg := h.loadTelegramCfg()
	h.tgSetWizard(chatID, nil)
	if cfg.singleMsg() {
		h.tgDeleteMessage(token, chatID, userMsgID)
	}
	t, err := h.store.GetTunnel(wiz.TunnelID)
	if err != nil {
		h.tgShowTunnelsList(token, chatID, menuID, 0)
		return
	}
	normP, pList, nerr := normalizePorts(text)
	if nerr != nil || len(pList) == 0 {
		h.tgRender(token, chatID, menuID, tgT(cfg, "✕ فرمت پورت نامعتبر است.", "✕ Invalid ports format."), [][]map[string]string{{
			tgBtn(tgT(cfg, "‹ بازگشت به تانل", "‹ Back"), fmt.Sprintf("mc:tun:view:%d", t.ID)),
		}})
		return
	}
	iranSrv, errIr := h.store.GetServerWithSecret(t.IranServerID)
	forSrv, errFr := h.store.GetServerWithSecret(t.ForeignServerID)
	if errIr != nil || iranSrv == nil || errFr != nil || forSrv == nil {
		h.tgRender(token, chatID, menuID, tgT(cfg, "✕ سرور ایران یا خارج این تانل یافت نشد.", "✕ Iran or Foreign server for this tunnel not found."), [][]map[string]string{{
			tgBtn(tgT(cfg, "‹ بازگشت به تانل", "‹ Back"), fmt.Sprintf("mc:tun:view:%d", t.ID)),
		}})
		return
	}
	if rMsg := checkReservedManagementPorts(iranSrv, forSrv, t.TunnelPort, pList); rMsg != "" {
		h.tgRender(token, chatID, menuID, "✕ "+tgEsc(rMsg), [][]map[string]string{{
			tgBtn(tgT(cfg, "‹ بازگشت به تانل", "‹ Back"), fmt.Sprintf("mc:tun:view:%d", t.ID)),
		}})
		return
	}
	h.tgRender(token, chatID, menuID, fmt.Sprintf(tgT(cfg, "▸ در حال اعمال پورت‌های جدید (<code>%s</code>) روی تانل <b>%s</b>...", "▸ Applying new ports (<code>%s</code>) on <b>%s</b>..."), tgEsc(normP), tgEsc(t.Name)), nil)
	t.Ports = normP
	_ = h.store.UpdateTunnelFull(t)
	iranCmd, forCmd := buildTunnelDeployScripts(t, iranSrv, forSrv, pList, h.panelInstanceID())
	var rI, rF sshclient.Result
	if tunnelNeedsForeignFirst(t) {
		rF = h.runOnServer(forSrv, forCmd, 35*time.Second)
		rI = h.runOnServer(iranSrv, iranCmd, 35*time.Second)
	} else {
		rI = h.runOnServer(iranSrv, iranCmd, 35*time.Second)
		rF = h.runOnServer(forSrv, forCmd, 35*time.Second)
	}
	if rI.Err == nil && rF.Err == nil {
		_ = h.store.UpdateTunnelStatus(t.ID, "active", "")
		h.tgShowTunnelDetail(token, chatID, menuID, t.ID)
	} else {
		errTxt := strings.TrimSpace(rI.Output + "\n" + rF.Output)
		if errTxt == "" {
			if rI.Err != nil {
				errTxt = "Iran: " + rI.Err.Error()
			}
			if rF.Err != nil {
				if errTxt != "" {
					errTxt += "\n"
				}
				errTxt += "Foreign: " + rF.Err.Error()
			}
		}
		_ = h.store.UpdateTunnelStatus(t.ID, "error", errTxt)
		h.tgShowTunnelDetail(token, chatID, menuID, t.ID)
	}
}

// ── 7-Step Manual Tunnel Wizard ──

func (h *Handler) tgStartManualTunnelWiz(token string, chatID, msgID int64) {
	cfg := h.loadTelegramCfg()
	srvs, _ := h.store.ListServers()
	if len(srvs) < 2 {
		h.tgRender(token, chatID, msgID, tgT(cfg, "✕ برای ساخت تانل حداقل به ۲ سرور نیاز است.", "✕ At least 2 servers are required to create a tunnel."), h.mainMenuKB(cfg))
		return
	}
	wiz := &tgWizard{Kind: "new_tun", Step: "iran", MenuMsgID: msgID, IPMode: "v4"}
	h.tgSetWizard(chatID, wiz)
	h.tgRenderTunnelWizardStep(token, chatID, msgID, wiz)
}

func (h *Handler) tgRenderTunnelWizardStep(token string, chatID, msgID int64, wiz *tgWizard) {
	h.tgRenderTunnelWizardPage(token, chatID, msgID, wiz, 0)
}

func (h *Handler) tgRenderTunnelWizardPage(token string, chatID, msgID int64, wiz *tgWizard, page int) {
	cfg := h.loadTelegramCfg()
	srvs, _ := h.store.ListServers()
	srvName := func(id int64) string {
		for _, s := range srvs {
			if s.ID == id {
				return s.Name
			}
		}
		return fmt.Sprintf("#%d", id)
	}

	switch wiz.Step {
	case "iran":
		var ordered []db.Server
		for _, pass := range []bool{true, false} {
			for _, s := range srvs {
				if (s.Role == "iran") == pass {
					ordered = append(ordered, s)
				}
			}
		}
		slice, curP, totalP := tgPaginate(ordered, page, cfg.pageSize())
		var kb [][]map[string]string
		for _, s := range slice {
			tag := "EX"
			if s.Role == "iran" {
				tag = "IR"
			}
			dot := "○"
			if s.Status == "online" {
				dot = "●"
			}
			kb = append(kb, []map[string]string{
				tgBtn(fmt.Sprintf("%s [%s] %s (%s)", dot, tag, s.Name, s.Host), fmt.Sprintf("mc:tw:ir:%d", s.ID)),
			})
		}
		if totalP > 1 {
			var nav []map[string]string
			if curP > 0 {
				nav = append(nav, tgBtn("‹", fmt.Sprintf("mc:tw:irpage:%d", curP-1)))
			}
			nav = append(nav, tgBtn(fmt.Sprintf("%d / %d", curP+1, totalP), "mc:noop"))
			if curP < totalP-1 {
				nav = append(nav, tgBtn("›", fmt.Sprintf("mc:tw:irpage:%d", curP+1)))
			}
			kb = append(kb, nav)
		}
		kb = append(kb, []map[string]string{tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:tun:list:0")})
		txt := fmt.Sprintf("<b>%s (1/7)</b>\n────────────────────\n%s",
			tgT(cfg, "＋ ویزارد ساخت تانل", "＋ New Tunnel Wizard"),
			tgT(cfg, "سرور ورودی (ایران) را انتخاب کنید:", "Select the Entry (Iran) server:"),
		)
		h.tgRender(token, chatID, msgID, txt, kb)

	case "foreign":
		var ordered []db.Server
		for _, pass := range []bool{true, false} {
			for _, s := range srvs {
				if s.ID != wiz.IranID && (s.Role != "iran") == pass {
					ordered = append(ordered, s)
				}
			}
		}
		slice, curP, totalP := tgPaginate(ordered, page, cfg.pageSize())
		var kb [][]map[string]string
		for _, s := range slice {
			tag := "EX"
			if s.Role == "iran" {
				tag = "IR"
			}
			dot := "○"
			if s.Status == "online" {
				dot = "●"
			}
			kb = append(kb, []map[string]string{
				tgBtn(fmt.Sprintf("%s [%s] %s (%s)", dot, tag, s.Name, s.Host), fmt.Sprintf("mc:tw:fr:%d", s.ID)),
			})
		}
		if totalP > 1 {
			var nav []map[string]string
			if curP > 0 {
				nav = append(nav, tgBtn("‹", fmt.Sprintf("mc:tw:frpage:%d", curP-1)))
			}
			nav = append(nav, tgBtn(fmt.Sprintf("%d / %d", curP+1, totalP), "mc:noop"))
			if curP < totalP-1 {
				nav = append(nav, tgBtn("›", fmt.Sprintf("mc:tw:frpage:%d", curP+1)))
			}
			kb = append(kb, nav)
		}
		kb = append(kb, []map[string]string{
			tgBtn(tgT(cfg, "‹ مرحله قبل", "‹ Back"), "mc:tw:back:iran"),
			tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:tun:list:0"),
		})
		txt := fmt.Sprintf("<b>%s (2/7)</b>\n────────────────────\n▪ Entry: <b>%s</b>\n\n%s",
			tgT(cfg, "＋ ویزارد ساخت تانل", "＋ New Tunnel Wizard"),
			tgEsc(srvName(wiz.IranID)),
			tgT(cfg, "سرور خروجی (خارج) را انتخاب کنید:", "Select the Exit (Foreign) server:"),
		)
		h.tgRender(token, chatID, msgID, txt, kb)

	case "engine":
		kb := [][]map[string]string{
			{
				tgBtn(tgT(cfg, "پالس مستقیم", "MPulse Direct"), "mc:tw:eng:mpulse_direct"),
				tgBtn(tgT(cfg, "پالس ریورس", "MPulse Reverse"), "mc:tw:eng:mpulse_rev"),
			},
			{
				tgBtn(tgT(cfg, "بک‌پک مستقیم", "BackPack Direct"), "mc:tw:eng:backpack_direct"),
				tgBtn(tgT(cfg, "بک‌پک ریورس", "BackPack Reverse"), "mc:tw:eng:backpack_rev"),
			},
			{
				tgBtn(tgT(cfg, "ای‌زی‌تانل مستقیم", "EZTunnel Direct"), "mc:tw:eng:eztunnel_direct"),
				tgBtn(tgT(cfg, "ای‌زی‌تانل ریورس", "EZTunnel Reverse"), "mc:tw:eng:eztunnel_rev"),
			},
			{
				tgBtn(tgT(cfg, "وات‌تانل مستقیم", "WatTunnel Direct"), "mc:tw:eng:wattun_direct"),
				tgBtn(tgT(cfg, "وات‌تانل ریورس", "WatTunnel Reverse"), "mc:tw:eng:wattun_rev"),
			},
			{
				tgBtn(tgT(cfg, "بک‌هال ریورس", "Backhaul Reverse"), "mc:tw:eng:backhaul"),
				tgBtn(tgT(cfg, "رت‌هول ریورس", "Rathole Reverse"), "mc:tw:eng:rathole"),
			},
			{
				tgBtn(tgT(cfg, "پاکت مستقیم (KCP)", "Paqet Direct"), "mc:tw:eng:paqet"),
			},
			{
				tgBtn(tgT(cfg, "‹ مرحله قبل", "‹ Back"), "mc:tw:back:foreign"),
				tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:tun:list:0"),
			},
		}
		txt := fmt.Sprintf("<b>%s (3/7)</b>\n────────────────────\n▪ Route: <b>%s</b> ⇄ <b>%s</b>\n\n%s",
			tgT(cfg, "＋ ویزارد ساخت تانل", "＋ New Tunnel Wizard"),
			tgEsc(srvName(wiz.IranID)), tgEsc(srvName(wiz.ForID)),
			tgT(cfg, "موتور تانل را انتخاب کنید (مستقیم / ریورس):", "Select the tunnel engine (Direct / Reverse):"),
		)
		h.tgRender(token, chatID, msgID, txt, kb)

	case "transport":
		var kb [][]map[string]string
		switch wiz.Engine {
		case "backhaul", "backhaul_mux", "backhaul_rev":
			kb = [][]map[string]string{
				{tgBtn("TCP", "mc:tw:tr:tcp"), tgBtn("TCPMUX", "mc:tw:tr:tcpmux")},
				{tgBtn("WS", "mc:tw:tr:ws"), tgBtn("WSMUX", "mc:tw:tr:wsmux")},
				{tgBtn("WSS", "mc:tw:tr:wss"), tgBtn("WSSMUX", "mc:tw:tr:wssmux")},
				{tgBtn("UDP", "mc:tw:tr:udp")},
			}
		case "rathole", "rathole_rev":
			kb = [][]map[string]string{
				{tgBtn("TCP", "mc:tw:tr:tcp"), tgBtn("TLS", "mc:tw:tr:tls")},
				{tgBtn("NOISE", "mc:tw:tr:noise"), tgBtn("WSS", "mc:tw:tr:wss")},
			}
		case "mpulse_direct":
			kb = [][]map[string]string{
				{tgBtn("MIPIP (Kernel)", "mc:tw:tr:pulse-ipip"), tgBtn("MGRE (Kernel)", "mc:tw:tr:pulse-l3")},
				{tgBtn("MXLAN (Kernel)", "mc:tw:tr:pulse-mesh"), tgBtn("MTLS Direct", "mc:tw:tr:pulse-mtls")},
				{tgBtn("MReality Direct", "mc:tw:tr:pulse-reality-dir"), tgBtn("MReality-MUX Dir", "mc:tw:tr:pulse-realitymux-dir")},
				{tgBtn("MXHTTPS Direct", "mc:tw:tr:pulse-xhttps-dir"), tgBtn("MGRPC (uTLS)", "mc:tw:tr:pulse-grpc")},
				{tgBtn("MWS (uTLS)", "mc:tw:tr:pulse-ws"), tgBtn("MStealth", "mc:tw:tr:pulse-stealth")},
				{tgBtn("MKCP Direct", "mc:tw:tr:pulse-kcp-dir"), tgBtn("MHybrid Direct", "mc:tw:tr:hybrid-dir")},
				{tgBtn("MDNS Rescue", "mc:tw:tr:pulse-dns"), tgBtn("MICMP Rescue", "mc:tw:tr:pulse-icmp")},
			}
		case "mpulse_rev", "mpulse":
			kb = [][]map[string]string{
				{tgBtn("MReality", "mc:tw:tr:pulse-reality"), tgBtn("MReality-MUX", "mc:tw:tr:pulse-realitymux")},
				{tgBtn("MXHTTPS", "mc:tw:tr:pulse-xhttps"), tgBtn("MXHTTPS-MUX", "mc:tw:tr:pulse-xhttpsmux")},
				{tgBtn("MTLS-Rev", "mc:tw:tr:pulse-tls"), tgBtn("MTLS-MUX", "mc:tw:tr:pulse-tlsmux")},
				{tgBtn("MGRPC-Rev", "mc:tw:tr:pulse-grpc-rev"), tgBtn("MWS-Rev", "mc:tw:tr:pulse-ws-rev")},
				{tgBtn("MStealth-Rev", "mc:tw:tr:pulse-stealth-rev"), tgBtn("MXHTTP", "mc:tw:tr:pulse-xhttp")},
				{tgBtn("MKCP (FEC)", "mc:tw:tr:pulse-kcp"), tgBtn("MKCP-MUX", "mc:tw:tr:pulse-kcpmux")},
				{tgBtn("MHybrid (Gaming)", "mc:tw:tr:hybrid"), tgBtn("MUDPSMux (FEC)", "mc:tw:tr:udpsmux")},
				{tgBtn("MUDPMux", "mc:tw:tr:udpmux"), tgBtn("MTCP-MUX", "mc:tw:tr:tcp-mux")},
				{tgBtn("MSplice", "mc:tw:tr:pulse-splice"), tgBtn("MUDP-Rev", "mc:tw:tr:pulse-udp")},
			}
		case "backpack_direct":
			kb = [][]map[string]string{
				{tgBtn("L3-PCK (Paqet)", "mc:tw:tr:l3-pck"), tgBtn("L3-SNI (TLS TUN)", "mc:tw:tr:l3-sni")},
				{tgBtn("AmneziaWG (AWG)", "mc:tw:tr:awg"), tgBtn("L3-GRE / IP6GRE", "mc:tw:tr:l3-gre")},
				{tgBtn("FOU-GRE (Kernel)", "mc:tw:tr:kernel-fou-gre"), tgBtn("GUE-IPIP (Kernel)", "mc:tw:tr:kernel-gue-ipip")},
				{tgBtn("xGRE (Kernel)", "mc:tw:tr:kernel-xgre"), tgBtn("IPIP (Kernel)", "mc:tw:tr:kernel-ipip")},
				{tgBtn("L3-xDi (ICMP TUN)", "mc:tw:tr:l3-xdi")},
			}
		case "backpack_rev", "backpack":
			kb = [][]map[string]string{
				{tgBtn("Stealth", "mc:tw:tr:stealth"), tgBtn("TCPMUX Stealth+", "mc:tw:tr:tcpmux-stealth+")},
				{tgBtn("TCPMUX Scrap", "mc:tw:tr:tcpmux-scrap"), tgBtn("TCPMUX Chameleon", "mc:tw:tr:tcpmux-chameleon")},
				{tgBtn("TCPMUX Tide", "mc:tw:tr:tcpmux-tide"), tgBtn("TCPMUX Ledger", "mc:tw:tr:tcpmux-ledger")},
				{tgBtn("TCPMUX Sudoku", "mc:tw:tr:tcpmux-sudoku"), tgBtn("TCPMUX Stripe", "mc:tw:tr:tcpmux-stripe")},
				{tgBtn("PCK (Reverse)", "mc:tw:tr:pck"), tgBtn("KCP + FEC", "mc:tw:tr:kcp")},
				{tgBtn("WSSMUX", "mc:tw:tr:wssmux"), tgBtn("WSS", "mc:tw:tr:wss")},
				{tgBtn("TCPMUX", "mc:tw:tr:tcpmux"), tgBtn("TCP", "mc:tw:tr:tcp")},
				{tgBtn("QUIC", "mc:tw:tr:quic"), tgBtn("xDiRvs (ICMP)", "mc:tw:tr:xdi")},
			}
		case "eztunnel_direct":
			kb = [][]map[string]string{
				{tgBtn("REALITY Direct", "mc:tw:tr:reality-dir"), tgBtn("XHTTPS Direct", "mc:tw:tr:xhttps-dir")},
				{tgBtn("gRPC Direct", "mc:tw:tr:grpc-dir"), tgBtn("HTTP/2 Direct", "mc:tw:tr:http2-dir")},
				{tgBtn("WSSMUX Direct", "mc:tw:tr:wssmux-dir"), tgBtn("WSS Direct", "mc:tw:tr:wss-dir")},
				{tgBtn("TCPMUX Direct", "mc:tw:tr:tcpmux-dir"), tgBtn("TCP Direct", "mc:tw:tr:tcp-dir")},
				{tgBtn("Parallax Direct", "mc:tw:tr:parallax-dir"), tgBtn("FEC-UDP Direct", "mc:tw:tr:fec-udp-dir")},
				{tgBtn("SRTP Direct", "mc:tw:tr:srtp-dir"), tgBtn("KCP Direct", "mc:tw:tr:kcp-dir")},
				{tgBtn("RAW-TLS (IPv4)", "mc:tw:tr:raw-tls"), tgBtn("FEC-RAW (IPv4)", "mc:tw:tr:fec-raw")},
				{tgBtn("FEC-RAW Gaming", "mc:tw:tr:fec-raw-gaming"), tgBtn("RAW-TUN (L3)", "mc:tw:tr:raw-tun")},
				{tgBtn("ICMP Rescue", "mc:tw:tr:icmp")},
			}
		case "eztunnel_rev", "eztunnel":
			kb = [][]map[string]string{
				{tgBtn("REALITY", "mc:tw:tr:reality"), tgBtn("XHTTPS", "mc:tw:tr:xhttps")},
				{tgBtn("gRPC", "mc:tw:tr:grpc"), tgBtn("HTTP/2", "mc:tw:tr:http2")},
				{tgBtn("WSSMUX", "mc:tw:tr:wssmux"), tgBtn("WSS", "mc:tw:tr:wss")},
				{tgBtn("TCPMUX", "mc:tw:tr:tcpmux"), tgBtn("TCP", "mc:tw:tr:tcp")},
				{tgBtn("Parallax", "mc:tw:tr:parallax"), tgBtn("Parallax-Pkt", "mc:tw:tr:parallax-pkt")},
				{tgBtn("GAME (3-Copy)", "mc:tw:tr:game"), tgBtn("FEC-UDP", "mc:tw:tr:fec-udp")},
				{tgBtn("SRTP", "mc:tw:tr:srtp"), tgBtn("DTLS", "mc:tw:tr:dtls")},
				{tgBtn("KCP", "mc:tw:tr:kcp"), tgBtn("TCP-Plain", "mc:tw:tr:tcp-plain")},
			}
		case "wattun_direct", "wattun":
			kb = [][]map[string]string{
				{tgBtn("TLS Stealth", "mc:tw:tr:tls"), tgBtn("TCP Pool", "mc:tw:tr:tcp")},
				{tgBtn("WSS", "mc:tw:tr:wss"), tgBtn("HTTP/2", "mc:tw:tr:h2")},
				{tgBtn("gRPC", "mc:tw:tr:grpc"), tgBtn("UDP-Hop", "mc:tw:tr:udp-hop")},
				{tgBtn("UDP-DNS", "mc:tw:tr:udp-dns"), tgBtn("ICMP", "mc:tw:tr:icmp")},
				{tgBtn("Bond TLS+UDP", "mc:tw:tr:tls+udp"), tgBtn("Bond TCP+UDP", "mc:tw:tr:tcp+udp")},
			}
		case "wattun_rev":
			kb = [][]map[string]string{
				{tgBtn("TLS-Rev", "mc:tw:tr:tls-rev"), tgBtn("TCP-Rev", "mc:tw:tr:tcp-rev")},
				{tgBtn("WSS-Rev", "mc:tw:tr:wss-rev"), tgBtn("H2-Rev", "mc:tw:tr:h2-rev")},
				{tgBtn("gRPC-Rev", "mc:tw:tr:grpc-rev"), tgBtn("WS-Rev", "mc:tw:tr:ws-rev")},
			}
		case "kernel":
			kb = [][]map[string]string{
				{tgBtn("Pulse-L3 (8-vIP GRE)", "mc:tw:tr:pulse-l3"), tgBtn("Pulse-Mesh (8-vIP VXLAN)", "mc:tw:tr:pulse-mesh")},
			}
		default:
			kb = [][]map[string]string{
				{tgBtn("KCP (Default)", "mc:tw:tr:kcp")},
			}
		}
		kb = append(kb, []map[string]string{
			tgBtn(tgT(cfg, "‹ مرحله قبل", "‹ Back"), "mc:tw:back:engine"),
			tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:tun:list:0"),
		})
		txt := fmt.Sprintf("<b>%s (4/7)</b>\n────────────────────\n▪ Engine: <code>%s</code>\n\n%s",
			tgT(cfg, "＋ ویزارد ساخت تانل", "＋ New Tunnel Wizard"),
			strings.ToUpper(wiz.Engine),
			tgT(cfg, "پروتکل انتقال (Transport) را انتخاب کنید:", "Choose the transport protocol:"),
		)
		h.tgRender(token, chatID, msgID, txt, kb)

	case "ipmode":
		kb := [][]map[string]string{
			{
				tgBtn("IPv4 (Default)", "mc:tw:ip:v4"),
				tgBtn("IPv6", "mc:tw:ip:v6"),
			},
			{
				tgBtn("IPv4 → IPv6", "mc:tw:ip:v46"),
				tgBtn("IPv6 → IPv4", "mc:tw:ip:v64"),
			},
			{
				tgBtn(tgT(cfg, "‹ مرحله قبل", "‹ Back"), "mc:tw:back:engine"),
				tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:tun:list:0"),
			},
		}
		txt := fmt.Sprintf("<b>%s (5/7)</b>\n────────────────────\n▪ Engine: <code>%s / %s</code>\n\n%s",
			tgT(cfg, "＋ ویزارد ساخت تانل", "＋ New Tunnel Wizard"),
			strings.ToUpper(wiz.Engine), strings.ToUpper(wiz.Transport),
			tgT(cfg, "نسخه IP مسیر را انتخاب کنید (پورت کنترل خودکار انتخاب می‌شود):", "Select IP version (control port is auto-assigned):"),
		)
		h.tgRender(token, chatID, msgID, txt, kb)

	case "ports":
		txt := fmt.Sprintf("<b>%s (6/7)</b>\n────────────────────\n▪ Route: <b>%s</b> ⇄ <b>%s</b>\n▪ Protocol: <code>%s / %s (%s)</code>\n▪ Control Port: <code>%d</code>\n\n%s",
			tgT(cfg, "＋ ویزارد ساخت تانل", "＋ New Tunnel Wizard"),
			tgEsc(srvName(wiz.IranID)), tgEsc(srvName(wiz.ForID)),
			strings.ToUpper(wiz.Engine), strings.ToUpper(wiz.Transport), strings.ToUpper(wiz.IPMode),
			wiz.TunnelPort,
			tgT(cfg, "پورت‌های فوروارد را با کاما ارسال کنید (مثلاً <code>443, 8443, 2053</code>):", "Reply with forward ports (comma-separated, e.g. <code>443, 8443, 2053</code>):"),
		)
		kb := [][]map[string]string{{
			tgBtn(tgT(cfg, "‹ مرحله قبل", "‹ Back"), "mc:tw:back:ipmode"),
			tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:tun:list:0"),
		}}
		h.tgRender(token, chatID, msgID, txt, kb)

	case "review":
		iranSrv, _ := h.store.GetServerWithSecret(wiz.IranID)
		_, pList, _ := normalizePorts(wiz.Ports)
		checkList := append([]int{}, pList...)
		hasIrCtrlPort := wiz.TunnelPort > 0 && tunnelHasIranControlPort(wiz.Engine, wiz.Transport)
		if hasIrCtrlPort {
			checkList = append(checkList, wiz.TunnelPort)
		}
		busyMap := h.probeBusyListeningPorts(iranSrv, checkList)
		var busyStrs []string
		for p, proc := range busyMap {
			if proc != "" {
				busyStrs = append(busyStrs, fmt.Sprintf(":%d (%s)", p, proc))
			} else {
				busyStrs = append(busyStrs, fmt.Sprintf(":%d", p))
			}
		}
		confLine := tgT(cfg, "✓ همه پورت‌ها روی سرور ایران آزاد هستند", "✓ All ports are free on Iran server")
		if len(busyStrs) > 0 {
			confLine = fmt.Sprintf("! %s: <code>%s</code>", tgT(cfg, "تداخل پورت روی سرور ایران", "Busy ports on Iran server"), tgEsc(strings.Join(busyStrs, ", ")))
		}
		txt := fmt.Sprintf(
			"<b>%s (7/7 — %s)</b>\n"+
				"────────────────────\n"+
				"▪ Route: <b>%s</b> ⇄ <b>%s</b>\n"+
				"▪ Protocol: <code>%s / %s (%s)</code>\n"+
				"▪ Control Port: <code>%d</code>\n"+
				"▪ Forward Ports: <code>%s</code>\n"+
				"▪ Port Check: %s",
			tgT(cfg, "تایید و ساخت تانل", "Review & Deploy"),
			tgT(cfg, "نهایی", "Final"),
			tgEsc(srvName(wiz.IranID)), tgEsc(srvName(wiz.ForID)),
			strings.ToUpper(wiz.Engine), strings.ToUpper(wiz.Transport), strings.ToUpper(wiz.IPMode),
			wiz.TunnelPort, tgEsc(wiz.Ports), confLine,
		)
		var kb [][]map[string]string
		if len(busyStrs) > 0 {
			kb = append(kb, []map[string]string{
				tgBtn(tgT(cfg, "◆ فورس کیل پورت‌های درگیر", "◆ Force Kill Busy Ports"), "mc:tw:fk"),
			})
		}
		kb = append(kb, []map[string]string{
			tgBtn(tgT(cfg, "✓ ساخت و راه‌اندازی تانل", "✓ Deploy Tunnel"), "mc:tw:deploy"),
		})
		kb = append(kb, []map[string]string{
			tgBtn(tgT(cfg, "‹ تغییر پورت‌ها", "‹ Edit Ports"), "mc:tw:back:ports"),
			tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:tun:list:0"),
		})
		h.tgRender(token, chatID, msgID, txt, kb)
	}
}

func (h *Handler) handleTGTunnelWizardText(token string, chatID, userMsgID, menuID int64, wiz *tgWizard, text string) {
	cfg := h.loadTelegramCfg()
	if cfg.singleMsg() {
		h.tgDeleteMessage(token, chatID, userMsgID)
	}
	if wiz.Step != "ports" {
		return
	}
	normP, pList, err := normalizePorts(text)
	if err != nil || len(pList) == 0 {
		h.tgRender(token, chatID, menuID, tgT(cfg, "✕ پورت معتبر وارد کنید (مثلاً <code>443, 8443</code>):", "✕ Enter valid port numbers (e.g. <code>443, 8443</code>):"), [][]map[string]string{{
			tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:tun:list:0"),
		}})
		return
	}
	wiz.Ports = normP
	wiz.Step = "review"
	wiz.MenuMsgID = menuID
	h.tgSetWizard(chatID, wiz)
	h.tgRenderTunnelWizardStep(token, chatID, menuID, wiz)
}

func (h *Handler) deployTunnelFromTGv2(token string, chatID, msgID int64, wiz *tgWizard) {
	cfg := h.loadTelegramCfg()
	if h.isLicenseTunnelsCut() {
		h.tgRender(token, chatID, msgID, tgT(cfg, "✕ ساخت تانل توسط مدیریت لایسنس محدود شده است.", "✕ Tunnels are currently cut by license administrator."), h.mainMenuKB(cfg))
		return
	}
	if qErr := h.checkLicenseQuota("tunnels"); qErr != nil {
		h.tgRender(token, chatID, msgID, "✕ "+tgEsc(qErr.Error()), h.mainMenuKB(cfg))
		return
	}
	normPorts, portList, err := normalizePorts(wiz.Ports)
	if err != nil || len(portList) == 0 {
		h.tgRender(token, chatID, msgID, tgT(cfg, "✕ پورت‌های فوروارد نامعتبر هستند.", "✕ Invalid forward ports."), h.mainMenuKB(cfg))
		return
	}
	iranSrv, err1 := h.store.GetServerWithSecret(wiz.IranID)
	forSrv, err2 := h.store.GetServerWithSecret(wiz.ForID)
	if err1 != nil || err2 != nil {
		h.tgRender(token, chatID, msgID, tgT(cfg, "✕ سرورهای انتخاب‌شده یافت نشدند.", "✕ Selected servers not found."), h.mainMenuKB(cfg))
		return
	}
	if rMsg := checkReservedManagementPorts(iranSrv, forSrv, wiz.TunnelPort, portList); rMsg != "" {
		h.tgRender(token, chatID, msgID, "✕ "+tgEsc(rMsg), h.mainMenuKB(cfg))
		return
	}
	h.tgRender(token, chatID, msgID, fmt.Sprintf(tgT(cfg, "▸ در حال راه‌اندازی تانل <b>%s (%s)</b> بین <b>%s</b> و <b>%s</b>...", "▸ Deploying <b>%s (%s)</b> (%s ⇄ %s)..."),
		strings.ToUpper(wiz.Engine), strings.ToUpper(wiz.Transport), tgEsc(iranSrv.Name), tgEsc(forSrv.Name)), nil)

	trFull := wiz.Transport
	ipm := strings.ToLower(strings.TrimSpace(wiz.IPMode))
	if ipm != "" && ipm != "v4" {
		trFull = trFull + "@" + ipm
	}
	if ipm == "v6" || ipm == "6to6" || ipm == "v64" || ipm == "v46" || strings.EqualFold(wiz.Engine, "ip6gre") {
		var wg6 sync.WaitGroup
		var v6I, v6F string
		wg6.Add(2)
		go func() { defer wg6.Done(); v6I = h.probeServerGlobalIPv6(iranSrv) }()
		go func() { defer wg6.Done(); v6F = h.probeServerGlobalIPv6(forSrv) }()
		wg6.Wait()
		if v6I != "" {
			iranSrv.IPv6 = v6I
		}
		if v6F != "" {
			forSrv.IPv6 = v6F
		}
	}
	tok := randTunnelToken()
	extraJSON := ""
	if strings.TrimSpace(wiz.Preset) != "" {
		if eb, merr := json.Marshal(backhaulExtraOpts{Preset: strings.TrimSpace(wiz.Preset)}); merr == nil {
			extraJSON = string(eb)
		}
	}
	fwdMode := "internal"
	if wiz.Engine == "gre" || wiz.Engine == "ip6gre" || wiz.Engine == "ipip" || wiz.Engine == "vxlan" {
		fwdMode = "iptables"
	}
	tun := &db.Tunnel{
		Name:            fmt.Sprintf("TG-%s-%d", strings.ToUpper(wiz.Engine), time.Now().Unix()%1000),
		Engine:          wiz.Engine,
		Transport:       trFull,
		ExtraJSON:       extraJSON,
		IranServerID:    wiz.IranID,
		ForeignServerID: wiz.ForID,
		TunnelPort:      wiz.TunnelPort,
		Token:           tok,
		Ports:           normPorts,
		Forwarder:       fwdMode,
		LBMode:          "none",
		Status:          "deploying",
	}
	id, err := h.store.AddTunnel(tun)
	if err != nil {
		h.tgRender(token, chatID, msgID, "✕ DB error: <code>"+tgEsc(err.Error())+"</code>", h.mainMenuKB(cfg))
		return
	}
	tun.ID = id
	tun.Subnet = fmt.Sprintf("10.10.%d", (id%240)+10)
	_ = h.store.UpdateTunnelSubnet(id, tun.Subnet)
	iranScript, forScript := buildTunnelDeployScripts(tun, iranSrv, forSrv, portList, h.panelInstanceID())

	var rIran, rFor sshclient.Result
	if tunnelNeedsForeignFirst(tun) {
		rFor = h.runOnServer(forSrv, forScript, 40*time.Second)
		rIran = h.runOnServer(iranSrv, iranScript, 40*time.Second)
	} else {
		rIran = h.runOnServer(iranSrv, iranScript, 40*time.Second)
		rFor = h.runOnServer(forSrv, forScript, 40*time.Second)
	}
	if rIran.Err == nil && rFor.Err == nil {
		_ = h.store.UpdateTunnelStatus(id, "active", "")
		h.tgShowTunnelDetail(token, chatID, msgID, id)
	} else {
		errTxt := strings.TrimSpace(rIran.Output + "\n" + rFor.Output)
		if errTxt == "" {
			if rIran.Err != nil {
				errTxt = "Iran: " + rIran.Err.Error()
			}
			if rFor.Err != nil {
				if errTxt != "" {
					errTxt += "\n"
				}
				errTxt += "Foreign: " + rFor.Err.Error()
			}
		}
		_ = h.store.UpdateTunnelStatus(id, "error", errTxt)
		if len(errTxt) > 2000 {
			errTxt = errTxt[len(errTxt)-2000:]
		}
		kb := [][]map[string]string{{
			tgBtn(tgT(cfg, "▪ مشاهده تانل", "▪ View Tunnel"), fmt.Sprintf("mc:tun:view:%d", id)),
			tgBtn(tgT(cfg, "‹ لیست تانل‌ها", "‹ Tunnels"), "mc:tun:list:0"),
		}}
		h.tgRender(token, chatID, msgID, fmt.Sprintf("! <b>Tunnel #%d deployed with errors:</b>\n<pre>%s</pre>", id, tgEsc(errTxt)), kb)
	}
}

// ── 3-Step Smart Tunnel Wizard ──

func (h *Handler) tgStartSmartTunnelWiz(token string, chatID, msgID int64) {
	cfg := h.loadTelegramCfg()
	srvs, _ := h.store.ListServers()
	if len(srvs) < 2 {
		h.tgRender(token, chatID, msgID, tgT(cfg, "✕ حداقل ۲ سرور نیاز است.", "✕ At least 2 servers are required."), h.mainMenuKB(cfg))
		return
	}
	wiz := &tgWizard{Kind: "smart_tun", Step: "iran", MenuMsgID: msgID}
	h.tgSetWizard(chatID, wiz)
	h.tgRenderSmartWizardStep(token, chatID, msgID, wiz)
}

func (h *Handler) tgRenderSmartWizardStep(token string, chatID, msgID int64, wiz *tgWizard) {
	h.tgRenderSmartWizardPage(token, chatID, msgID, wiz, 0)
}

func (h *Handler) tgRenderSmartWizardPage(token string, chatID, msgID int64, wiz *tgWizard, page int) {
	cfg := h.loadTelegramCfg()
	srvs, _ := h.store.ListServers()
	srvName := func(id int64) string {
		for _, s := range srvs {
			if s.ID == id {
				return s.Name
			}
		}
		return fmt.Sprintf("#%d", id)
	}

	switch wiz.Step {
	case "iran":
		var ordered []db.Server
		for _, pass := range []bool{true, false} {
			for _, s := range srvs {
				if (s.Role == "iran") == pass {
					ordered = append(ordered, s)
				}
			}
		}
		slice, curP, totalP := tgPaginate(ordered, page, cfg.pageSize())
		var kb [][]map[string]string
		for _, s := range slice {
			tag := "EX"
			if s.Role == "iran" {
				tag = "IR"
			}
			kb = append(kb, []map[string]string{tgBtn(fmt.Sprintf("[%s] %s (%s)", tag, s.Name, s.Host), fmt.Sprintf("mc:sw:ir:%d", s.ID))})
		}
		if totalP > 1 {
			var nav []map[string]string
			if curP > 0 {
				nav = append(nav, tgBtn("‹", fmt.Sprintf("mc:sw:irpage:%d", curP-1)))
			}
			nav = append(nav, tgBtn(fmt.Sprintf("%d / %d", curP+1, totalP), "mc:noop"))
			if curP < totalP-1 {
				nav = append(nav, tgBtn("›", fmt.Sprintf("mc:sw:irpage:%d", curP+1)))
			}
			kb = append(kb, nav)
		}
		kb = append(kb, []map[string]string{tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:tun:list:0")})
		h.tgRender(token, chatID, msgID, fmt.Sprintf("<b>%s (1/3)</b>\n────────────────────\n%s",
			tgT(cfg, "◆ اسمارت تانل خودکار", "◆ Smart Tunnel Auto-Deploy"),
			tgT(cfg, "سرور ورودی (ایران) را انتخاب کنید:", "Select the Entry (Iran) server:")), kb)

	case "foreign":
		var ordered []db.Server
		for _, pass := range []bool{true, false} {
			for _, s := range srvs {
				if s.ID != wiz.IranID && (s.Role != "iran") == pass {
					ordered = append(ordered, s)
				}
			}
		}
		slice, curP, totalP := tgPaginate(ordered, page, cfg.pageSize())
		var kb [][]map[string]string
		for _, s := range slice {
			tag := "EX"
			if s.Role == "iran" {
				tag = "IR"
			}
			kb = append(kb, []map[string]string{tgBtn(fmt.Sprintf("[%s] %s (%s)", tag, s.Name, s.Host), fmt.Sprintf("mc:sw:fr:%d", s.ID))})
		}
		if totalP > 1 {
			var nav []map[string]string
			if curP > 0 {
				nav = append(nav, tgBtn("‹", fmt.Sprintf("mc:sw:frpage:%d", curP-1)))
			}
			nav = append(nav, tgBtn(fmt.Sprintf("%d / %d", curP+1, totalP), "mc:noop"))
			if curP < totalP-1 {
				nav = append(nav, tgBtn("›", fmt.Sprintf("mc:sw:frpage:%d", curP+1)))
			}
			kb = append(kb, nav)
		}
		kb = append(kb, []map[string]string{
			tgBtn(tgT(cfg, "‹ مرحله قبل", "‹ Back"), "mc:sw:start"),
			tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:tun:list:0"),
		})
		h.tgRender(token, chatID, msgID, fmt.Sprintf("<b>%s (2/3)</b>\n────────────────────\n▪ Entry: <b>%s</b>\n\n%s",
			tgT(cfg, "◆ اسمارت تانل خودکار", "◆ Smart Tunnel Auto-Deploy"),
			tgEsc(srvName(wiz.IranID)),
			tgT(cfg, "سرور خروجی (خارج) را انتخاب کنید:", "Select the Exit (Foreign) server:")), kb)

	case "ports":
		kb := [][]map[string]string{{
			tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:tun:list:0"),
		}}
		h.tgRender(token, chatID, msgID, fmt.Sprintf("<b>%s (3/3)</b>\n────────────────────\n▪ Route: <b>%s</b> ⇄ <b>%s</b>\n\n%s",
			tgT(cfg, "◆ اسمارت تانل خودکار", "◆ Smart Tunnel Auto-Deploy"),
			tgEsc(srvName(wiz.IranID)), tgEsc(srvName(wiz.ForID)),
			tgT(cfg, "پورت‌های فوروارد را ارسال کنید تا بهترین پروتکل تست و ساخته شود (مثلاً <code>443, 8443</code>):", "Send forward ports to auto-benchmark & deploy the fastest protocol (e.g. <code>443, 8443</code>):")), kb)
	}
}

func (h *Handler) handleTGSmartWizardText(token string, chatID, userMsgID, menuID int64, wiz *tgWizard, text string) {
	cfg := h.loadTelegramCfg()
	h.tgSetWizard(chatID, nil)
	if cfg.singleMsg() {
		h.tgDeleteMessage(token, chatID, userMsgID)
	}
	if h.isLicenseTunnelsCut() {
		h.tgRender(token, chatID, menuID, tgT(cfg, "✕ ساخت تانل توسط مدیریت لایسنس محدود شده است.", "✕ Tunnels are currently cut by license administrator."), h.mainMenuKB(cfg))
		return
	}
	if fErr := h.checkLicenseFeature("msmart"); fErr != nil {
		h.tgRender(token, chatID, menuID, "✕ "+tgEsc(fErr.Error()), h.mainMenuKB(cfg))
		return
	}
	if qErr := h.checkLicenseQuota("tunnels"); qErr != nil {
		h.tgRender(token, chatID, menuID, "✕ "+tgEsc(qErr.Error()), h.mainMenuKB(cfg))
		return
	}
	normPorts, portList, err := normalizePorts(text)
	if err != nil || len(portList) == 0 {
		h.tgRender(token, chatID, menuID, tgT(cfg, "✕ پورت‌های وارد شده نامعتبر هستند.", "✕ Invalid forward ports."), h.mainMenuKB(cfg))
		return
	}
	iranSrv, err1 := h.store.GetServerWithSecret(wiz.IranID)
	forSrv, err2 := h.store.GetServerWithSecret(wiz.ForID)
	if err1 != nil || err2 != nil {
		h.tgRender(token, chatID, menuID, tgT(cfg, "✕ سرورها پیدا نشدند.", "✕ Servers not found."), h.mainMenuKB(cfg))
		return
	}
	h.smartMu.Lock()
	if h.smartJob.Running {
		h.smartMu.Unlock()
		h.tgRender(token, chatID, menuID, tgT(cfg, "! یک عملیات اسمارت تانل هم‌اکنون در حال اجراست.", "! A Smart Tunnel job is already running."), h.mainMenuKB(cfg))
		return
	}
	h.smartStop = false
	h.smartJob = SmartTunnelJob{
		Running:       true,
		Done:          false,
		Phase:         "ping",
		Percent:       4,
		Message:       "Starting Smart Tunnel benchmark...",
		StartedAt:     time.Now().Unix(),
		EstTotalSec:   56,
		IranID:        iranSrv.ID,
		IranName:      iranSrv.Name,
		ForeignID:     forSrv.ID,
		ForeignName:   forSrv.Name,
		Ports:         normPorts,
		SelectedStack: "v4",
		TotalCount:    5,
		Candidates:    []string{},
		Results:       []BenchResult{},
	}
	h.smartMu.Unlock()

	stopKB := [][]map[string]string{{tgBtn(tgT(cfg, "× توقف اسمارت تانل", "× Stop Smart Tunnel"), "mc:sw:stop")}}
	liveID := h.tgRender(token, chatID, menuID, fmt.Sprintf("<b>◆ Smart Tunnel</b> (%s ⇄ %s)\n────────────────────\n▸ 4%% — Initializing benchmark...", tgEsc(iranSrv.Name), tgEsc(forSrv.Name)), stopKB)
	go h.runSmartTunnelJob(iranSrv, forSrv, "", normPorts, portList, true, 5, nil)

	go func() {
		deadline := time.Now().Add(15 * time.Minute)
		ticker := time.NewTicker(4 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			if time.Now().After(deadline) || h.isStopped() {
				return
			}
			h.smartMu.Lock()
			j := h.smartJob
			h.smartMu.Unlock()
			if !j.Running {
				if j.AppliedTunnelID > 0 {
					h.tgShowTunnelDetail(token, chatID, liveID, j.AppliedTunnelID)
				} else {
					errMsg := j.Error
					if errMsg == "" {
						errMsg = j.Message
					}
					h.tgRender(token, chatID, liveID, fmt.Sprintf("✕ <b>Smart Tunnel Failed</b>\n<code>%s</code>", tgEsc(errMsg)), [][]map[string]string{{
						tgBtn(tgT(cfg, "‹ لیست تانل‌ها", "‹ Tunnels"), "mc:tun:list:0"),
					}})
				}
				return
			}
			_ = h.tgEditMessage(token, chatID, liveID, fmt.Sprintf(
				"<b>◆ Smart Tunnel</b> (%s ⇄ %s)\n────────────────────\n▪ Progress: <b>%d%%</b> (%d/%d)\n▸ %s",
				tgEsc(j.IranName), tgEsc(j.ForeignName), j.Percent, j.DoneCount, j.TotalCount, tgEsc(j.Message),
			), stopKB)
		}
	}()
}
