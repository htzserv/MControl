package api

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/htzserv/MControl/internal/db"
	"github.com/htzserv/MControl/internal/geo"
	"github.com/htzserv/MControl/internal/sshclient"
)

func (h *Handler) handleTGServerCallback(token string, chatID, msgID int64, data string) {
	cfg := h.loadTelegramCfg()
	switch {
	case strings.HasPrefix(data, "mc:srv:list:"):
		parts := strings.Split(strings.TrimPrefix(data, "mc:srv:list:"), ":")
		filter := "all"
		page := 0
		if len(parts) >= 1 && parts[0] != "" {
			filter = parts[0]
		}
		if len(parts) >= 2 {
			page, _ = strconv.Atoi(parts[1])
		}
		h.tgSetWizard(chatID, nil)
		h.tgShowServersList(token, chatID, msgID, filter, page)

	case data == "mc:srv:pingall":
		h.tgRender(token, chatID, msgID, tgT(cfg, "▸ در حال بررسی پینگ و وضعیت همه سرورها...", "▸ Probing all servers..."), nil)
		srvs, _ := h.store.ListServers()
		var wg sync.WaitGroup
		sem := make(chan struct{}, 6)
		for _, s := range srvs {
			sid := s.ID
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				_, _ = h.probeServer(sid)
			}()
		}
		wg.Wait()
		h.tgShowServersList(token, chatID, msgID, "all", 0)

	case strings.HasPrefix(data, "mc:srv:view:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "mc:srv:view:"), 10, 64)
		h.tgSetWizard(chatID, nil)
		h.tgShowServerDetail(token, chatID, msgID, id)

	case strings.HasPrefix(data, "mc:srv:probe:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "mc:srv:probe:"), 10, 64)
		h.tgRender(token, chatID, msgID, fmt.Sprintf(tgT(cfg, "▸ در حال تست SSH و دریافت وضعیت سرور #%d...", "▸ Probing server #%d..."), id), nil)
		_, _ = h.probeServer(id)
		h.tgShowServerDetail(token, chatID, msgID, id)

	case strings.HasPrefix(data, "mc:srv:setup:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "mc:srv:setup:"), 10, 64)
		h.tgRunServerBundleSetup(token, chatID, msgID, id)

	case strings.HasPrefix(data, "mc:srv:exec:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "mc:srv:exec:"), 10, 64)
		srv, err := h.store.GetServerWithSecret(id)
		if err != nil {
			h.tgShowServersList(token, chatID, msgID, "all", 0)
			return
		}
		h.tgSetWizard(chatID, &tgWizard{
			Kind:      "srv_exec",
			Step:      "cmd",
			MenuMsgID: msgID,
			ServerID:  id,
		})
		txt := fmt.Sprintf("<b>%s — %s</b>\n────────────────────\n%s",
			tgT(cfg, "اجرای دستور روی سرور", "Run Command"),
			tgEsc(srv.Name),
			tgT(cfg, "دستور مورد نظر را ارسال کنید (مثلاً <code>uptime</code> یا <code>ss -tulnp</code>):", "Send the shell command to execute (e.g. <code>uptime</code> or <code>ss -tulnp</code>):"),
		)
		kb := [][]map[string]string{{
			tgBtn(tgT(cfg, "‹ بازگشت به سرور", "‹ Back to Server"), fmt.Sprintf("mc:srv:view:%d", id)),
			tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:menu"),
		}}
		h.tgRender(token, chatID, msgID, txt, kb)

	case strings.HasPrefix(data, "mc:srv:delask:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "mc:srv:delask:"), 10, 64)
		if !cfg.confirmDestr() {
			h.tgDeleteServerDo(token, chatID, msgID, id)
			return
		}
		srv, err := h.store.GetServerWithSecret(id)
		if err != nil {
			h.tgShowServersList(token, chatID, msgID, "all", 0)
			return
		}
		txt := fmt.Sprintf("! <b>%s</b>\n────────────────────\n%s <b>%s</b> (<code>%s</code>)?",
			tgT(cfg, "تایید حذف سرور", "Confirm Server Deletion"),
			tgT(cfg, "آیا از حذف کامل این سرور از پنل مطمئن هستید:", "Delete this server from MControl:"),
			tgEsc(srv.Name), tgEsc(srv.Host),
		)
		kb := [][]map[string]string{{
			tgBtn(tgT(cfg, "✓ بله، حذف شود", "✓ Confirm Delete"), fmt.Sprintf("mc:srv:deldo:%d", id)),
			tgBtn(tgT(cfg, "‹ انصراف", "‹ Cancel"), fmt.Sprintf("mc:srv:view:%d", id)),
		}}
		h.tgRender(token, chatID, msgID, txt, kb)

	case strings.HasPrefix(data, "mc:srv:deldo:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "mc:srv:deldo:"), 10, 64)
		h.tgDeleteServerDo(token, chatID, msgID, id)

	case data == "mc:srv:add:start":
		h.tgStartAddServerWiz(token, chatID, msgID)

	case strings.HasPrefix(data, "mc:srv:add:role:"):
		role := strings.TrimPrefix(data, "mc:srv:add:role:")
		if role != "iran" && role != "foreign" {
			role = "foreign"
		}
		wiz := &tgWizard{Kind: "add_srv", Step: "name", MenuMsgID: msgID, Role: role, SSHPort: 22, Username: "root"}
		h.tgSetWizard(chatID, wiz)
		h.tgRenderAddServerStep(token, chatID, msgID, wiz)

	case strings.HasPrefix(data, "mc:srv:add:port:"):
		wiz := h.tgGetWizard(chatID)
		if wiz == nil || wiz.Kind != "add_srv" {
			h.tgStartAddServerWiz(token, chatID, msgID)
			return
		}
		p, _ := strconv.Atoi(strings.TrimPrefix(data, "mc:srv:add:port:"))
		if p < 1 || p > 65535 {
			p = 22
		}
		wiz.SSHPort = p
		wiz.Step = "auth"
		wiz.MenuMsgID = msgID
		h.tgSetWizard(chatID, wiz)
		h.tgRenderAddServerStep(token, chatID, msgID, wiz)

	case data == "mc:srv:add:auth:pass":
		wiz := h.tgGetWizard(chatID)
		if wiz == nil || wiz.Kind != "add_srv" {
			h.tgStartAddServerWiz(token, chatID, msgID)
			return
		}
		wiz.AuthType = "password"
		wiz.ProfID = 0
		wiz.Step = "secret"
		wiz.MenuMsgID = msgID
		h.tgSetWizard(chatID, wiz)
		h.tgRenderAddServerStep(token, chatID, msgID, wiz)

	case strings.HasPrefix(data, "mc:srv:add:prof:"):
		wiz := h.tgGetWizard(chatID)
		if wiz == nil || wiz.Kind != "add_srv" {
			h.tgStartAddServerWiz(token, chatID, msgID)
			return
		}
		pid, _ := strconv.ParseInt(strings.TrimPrefix(data, "mc:srv:add:prof:"), 10, 64)
		prof, err := h.store.GetSSHProfileWithSecret(pid)
		if err != nil {
			h.tgRenderAddServerStep(token, chatID, msgID, wiz)
			return
		}
		wiz.ProfID = pid
		wiz.AuthType = "password"
		wiz.Username = prof.Username
		if prof.Port > 0 {
			wiz.SSHPort = prof.Port
		}
		wiz.Secret = prof.Password
		wiz.Step = "review"
		wiz.MenuMsgID = msgID
		h.tgSetWizard(chatID, wiz)
		h.tgRenderAddServerStep(token, chatID, msgID, wiz)

	case strings.HasPrefix(data, "mc:srv:add:back:"):
		wiz := h.tgGetWizard(chatID)
		if wiz == nil || wiz.Kind != "add_srv" {
			h.tgStartAddServerWiz(token, chatID, msgID)
			return
		}
		wiz.Step = strings.TrimPrefix(data, "mc:srv:add:back:")
		wiz.MenuMsgID = msgID
		h.tgSetWizard(chatID, wiz)
		h.tgRenderAddServerStep(token, chatID, msgID, wiz)

	case data == "mc:srv:add:save" || data == "mc:srv:add:save_setup":
		wiz := h.tgGetWizard(chatID)
		if wiz == nil || wiz.Kind != "add_srv" {
			h.tgShowServersList(token, chatID, msgID, "all", 0)
			return
		}
		h.tgSetWizard(chatID, nil)
		h.tgFinishAddServer(token, chatID, msgID, wiz, data == "mc:srv:add:save_setup")
	}
}

func (h *Handler) tgShowServersList(token string, chatID, msgID int64, filter string, page int) {
	cfg := h.loadTelegramCfg()
	all, _ := h.store.ListServers()
	var filtered []db.Server
	irCnt, exCnt, onCnt := 0, 0, 0
	for _, s := range all {
		if s.Role == "iran" {
			irCnt++
		} else {
			exCnt++
		}
		if s.Status == "online" {
			onCnt++
		}
		if filter == "ir" && s.Role != "iran" {
			continue
		}
		if filter == "ex" && s.Role == "iran" {
			continue
		}
		filtered = append(filtered, s)
	}

	slice, curP, totalP := tgPaginate(filtered, page, cfg.pageSize())

	fAll := tgT(cfg, fmt.Sprintf("همه (%d)", len(all)), fmt.Sprintf("All (%d)", len(all)))
	fIr := fmt.Sprintf("IR (%d)", irCnt)
	fEx := fmt.Sprintf("EX (%d)", exCnt)
	if filter == "all" {
		fAll = "▸ " + fAll
	} else if filter == "ir" {
		fIr = "▸ " + fIr
	} else {
		fEx = "▸ " + fEx
	}

	var kb [][]map[string]string
	kb = append(kb, []map[string]string{
		tgBtn(fAll, "mc:srv:list:all:0"),
		tgBtn(fIr, "mc:srv:list:ir:0"),
		tgBtn(fEx, "mc:srv:list:ex:0"),
	})

	for _, s := range slice {
		dot := "○"
		if s.Status == "online" {
			dot = "●"
		}
		roleTag := "EX"
		if s.Role == "iran" {
			roleTag = "IR"
		}
		ping := strings.TrimSpace(s.PingMs)
		if ping == "" || ping == "N/A" {
			ping = "—"
		}
		lbl := fmt.Sprintf("%s [%s] %s · %s", dot, roleTag, s.Name, ping)
		kb = append(kb, []map[string]string{tgBtn(lbl, fmt.Sprintf("mc:srv:view:%d", s.ID))})
	}

	if totalP > 1 {
		var nav []map[string]string
		if curP > 0 {
			nav = append(nav, tgBtn("‹", fmt.Sprintf("mc:srv:list:%s:%d", filter, curP-1)))
		}
		nav = append(nav, tgBtn(fmt.Sprintf("%d / %d", curP+1, totalP), "mc:noop"))
		if curP < totalP-1 {
			nav = append(nav, tgBtn("›", fmt.Sprintf("mc:srv:list:%s:%d", filter, curP+1)))
		}
		kb = append(kb, nav)
	}

	kb = append(kb, []map[string]string{
		tgBtn(tgT(cfg, "＋ افزودن سرور", "＋ Add Server"), "mc:srv:add:start"),
		tgBtn(tgT(cfg, "↻ پینگ همه", "↻ Probe All"), "mc:srv:pingall"),
	})
	kb = append(kb, []map[string]string{
		tgBtn(tgT(cfg, "‹ منوی اصلی", "‹ Main Menu"), "mc:menu"),
	})

	txt := fmt.Sprintf(
		"<b>%s</b> (%d/%d %s)\n────────────────────\n%s",
		tgT(cfg, "▪ مدیریت سرورها", "▪ Managed Servers"),
		onCnt, len(all), tgT(cfg, "آنلاین", "online"),
		tgT(cfg, "برای مدیریت، تست یا نصب باندل روی یک سرور بزنید:", "Select a server to inspect, probe, or configure:"),
	)
	if len(filtered) == 0 {
		txt += "\n\n<i>" + tgT(cfg, "سروری در این دسته ثبت نشده است.", "No servers found in this filter.") + "</i>"
	}
	h.tgRender(token, chatID, msgID, txt, kb)
}

func (h *Handler) tgShowServerDetail(token string, chatID, msgID, id int64) {
	cfg := h.loadTelegramCfg()
	s, err := h.store.GetServerWithSecret(id)
	if err != nil {
		h.tgShowServersList(token, chatID, msgID, "all", 0)
		return
	}
	dot := "○ OFFLINE"
	if s.Status == "online" {
		dot = "● ONLINE"
	}
	role := "FOREIGN"
	if s.Role == "iran" {
		role = "IRAN"
	}
	tuns, _ := h.store.ListTunnels()
	tCnt := 0
	for _, t := range tuns {
		if t.IranServerID == s.ID || t.ForeignServerID == s.ID {
			tCnt++
		}
	}
	txt := fmt.Sprintf(
		"<b>▪ %s</b> (#%d)\n"+
			"────────────────────\n"+
			"▪ Status: <b>%s</b>  |  Role: <code>%s</code>\n"+
			"▪ Address: <code>%s:%d</code> (%s)\n"+
			"▪ CPU: <code>%s</code>  |  RAM: <code>%s</code>\n"+
			"▪ Ping: <code>%s</code>  |  Tunnels: <b>%d</b>\n"+
			"▪ Core: <code>%s</code>",
		tgEsc(s.Name), s.ID, dot, role,
		tgEsc(s.Host), s.Port, tgEsc(s.Username),
		tgEsc(s.CPU), tgEsc(s.RAM),
		tgEsc(s.PingMs), tCnt, tgEsc(s.CoreVersion),
	)
	if s.LastError != "" && s.Status != "online" {
		txt += "\n▪ Error: <code>" + tgEsc(s.LastError) + "</code>"
	}
	kb := [][]map[string]string{
		{
			tgBtn(tgT(cfg, "↻ تست اتصال و پینگ", "↻ Probe / Ping"), fmt.Sprintf("mc:srv:probe:%d", s.ID)),
			tgBtn(tgT(cfg, "▸ نصب/آپدیت باندل", "▸ Setup Bundle"), fmt.Sprintf("mc:srv:setup:%d", s.ID)),
		},
		{
			tgBtn(tgT(cfg, "▸ اجرای دستور", "▸ Exec Command"), fmt.Sprintf("mc:srv:exec:%d", s.ID)),
			tgBtn(tgT(cfg, "× حذف سرور", "× Delete Server"), fmt.Sprintf("mc:srv:delask:%d", s.ID)),
		},
		{
			tgBtn(tgT(cfg, "‹ لیست سرورها", "‹ Servers"), "mc:srv:list:all:0"),
			tgBtn(tgT(cfg, "‹ منوی اصلی", "‹ Menu"), "mc:menu"),
		},
	}
	h.tgRender(token, chatID, msgID, txt, kb)
}

func (h *Handler) tgRunServerBundleSetup(token string, chatID, msgID, id int64) {
	cfg := h.loadTelegramCfg()
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		h.tgShowServersList(token, chatID, msgID, "all", 0)
		return
	}
	h.tgRender(token, chatID, msgID, fmt.Sprintf(tgT(cfg, "▸ در حال تشخیص معماری CPU و نصب باندل روی <b>%s</b>...", "▸ Detecting CPU arch & installing bundle on <b>%s</b>..."), tgEsc(srv.Name)), nil)

	srvArch := h.detectServerArch(srv)
	archBundle := bundleFileForArch(srvArch)
	st := h.store.GetSettings()
	irBase := strings.TrimRight(st.IranMirrorURL, "/")
	ghURL := bundleGHForArch(srvArch)
	irURL := ""
	if irBase != "" {
		irURL = irBase + "/" + archBundle
	}
	priURL, secURL := ghURL, irURL
	if (srv.Role == "iran" || strings.EqualFold(srv.CountryCode, "IR")) && irURL != "" {
		priURL, secURL = irURL, ghURL
	}
	installBody := `
OK=0
for f in "$TMPD/bin/"*; do
  [ -f "$f" ] || continue
  bn=$(basename "$f")
  case "$bn" in
    jq|iperf3|speedtest|curl|unzip|socat)
      ex=$(command -v "$bn" 2>/dev/null || true)
      if [ -n "$ex" ] && mc_elf_arch_ok "$ex"; then continue; fi
      ;;
  esac
  mc_elf_arch_ok "$f" || continue
  rm -f "/usr/local/bin/$bn" 2>/dev/null || true
  install -m 755 "$f" "/usr/local/bin/$bn" 2>/dev/null && OK=$((OK+1)) || true
done
[ -x /usr/local/bin/bh ] && ln -sf /usr/local/bin/bh /usr/local/bin/backhaul 2>/dev/null || true
echo "INSTALLED=$OK"
`
	secFetch := ""
	if secURL != "" {
		secFetch = fmt.Sprintf(`if [ "$DL_OK" != "1" ]; then rm -f "$TMPD/b.tar.gz"; mc_fetch_file %s "$TMPD/b.tar.gz" 8 60 0 && tar -tzf "$TMPD/b.tar.gz" >/dev/null 2>&1 && DL_OK=1; fi`, sshclient.ShQuote(secURL))
	}
	cmd := mcArchSelfHealSh + mcFetchFileSh + fmt.Sprintf(`set -e
TMPD=$(mktemp -d)
trap 'rm -rf "$TMPD"' EXIT
DL_OK=0
if mc_fetch_file %s "$TMPD/b.tar.gz" 8 60 0 && tar -tzf "$TMPD/b.tar.gz" >/dev/null 2>&1; then
  DL_OK=1
fi
%s
if [ "$DL_OK" != "1" ]; then
  echo "Bundle download failed: ${MC_LAST_DL_ERR:-download error}" >&2
  exit 42
fi
tar -xzf "$TMPD/b.tar.gz" -C "$TMPD"`+installBody, sshclient.ShQuote(priURL), secFetch)

	res := h.runOnServer(srv, cmd, 130*time.Second)
	if res.Err != nil {
		// Fallback to Master Cache HTTP pull -> Direct SSH/Peer push
		if cerr := h.ensureCachedFile("bundle/"+archBundle, ghURL, irURL); cerr == nil {
			masterURL := h.masterDistBaseURL(h.createDistToken()) + "/bundle/" + archBundle
			fbCmd := mcArchSelfHealSh + mcFetchFileSh + fmt.Sprintf(`set -e
TMPD=$(mktemp -d)
trap 'rm -rf "$TMPD"' EXIT
mc_fetch_file %s "$TMPD/b.tar.gz" 8 60 1 && tar -xzf "$TMPD/b.tar.gz" -C "$TMPD"`+installBody, sshclient.ShQuote(masterURL))
			res = h.runOnServer(srv, fbCmd, 95*time.Second)
			if res.Err != nil {
				stageDir := fmt.Sprintf("/tmp/mc-tg-setup-%d-%d", srv.ID, time.Now().UnixNano())
				localPath := filepath.Join(h.cacheDir(), "bundle", archBundle)
				if perr := h.pushCachedBundleDirect(srv, localPath, stageDir); perr == nil {
					pushInstall := mcArchSelfHealSh + fmt.Sprintf(`set -e
TMPD=%s
trap 'rm -rf "$TMPD"' EXIT`+installBody, sshclient.ShQuote(stageDir))
					res = h.runOnServer(srv, pushInstall, 60*time.Second)
				}
			}
		}
	}
	_, _ = h.probeServer(id)
	kb := [][]map[string]string{{
		tgBtn(tgT(cfg, "‹ بازگشت به سرور", "‹ Back to Server"), fmt.Sprintf("mc:srv:view:%d", id)),
	}}
	if res.Err != nil {
		out := strings.TrimSpace(res.Output)
		if len(out) > 1600 {
			out = out[len(out)-1600:]
		}
		h.tgRender(token, chatID, msgID, fmt.Sprintf("✕ <b>%s</b> (%s · %s)\n<pre>%s</pre>",
			tgT(cfg, "خطا در نصب باندل", "Bundle Setup Failed"), tgEsc(srv.Name), srvArch, tgEsc(out+"\n"+res.Err.Error())), kb)
		return
	}
	h.tgRender(token, chatID, msgID, fmt.Sprintf("✓ <b>%s</b>\n▪ Server: <b>%s</b> (<code>%s</code>)\n▪ Bundle: <code>%s</code>",
		tgT(cfg, "باندل با موفقیت نصب و بررسی شد", "Bundle Installed & Verified"), tgEsc(srv.Name), srvArch, archBundle), kb)
}

func (h *Handler) handleTGServerExecText(token string, chatID, userMsgID, menuID int64, wiz *tgWizard, text string) {
	cfg := h.loadTelegramCfg()
	h.tgSetWizard(chatID, nil)
	if cfg.singleMsg() {
		h.tgDeleteMessage(token, chatID, userMsgID)
	}
	srv, err := h.store.GetServerWithSecret(wiz.ServerID)
	if err != nil {
		h.tgShowServersList(token, chatID, menuID, "all", 0)
		return
	}
	h.tgRender(token, chatID, menuID, fmt.Sprintf("▸ <code>%s</code>\n%s <b>%s</b>...", tgEsc(text), tgT(cfg, "در حال اجرا روی", "Running on"), tgEsc(srv.Name)), nil)
	res := h.runOnServer(srv, text, 25*time.Second)
	out := strings.TrimSpace(res.Output)
	if out == "" && res.Err != nil {
		out = res.Err.Error()
	}
	if out == "" {
		out = "(no output)"
	}
	if len(out) > 3000 {
		out = out[len(out)-3000:]
	}
	kb := [][]map[string]string{{
		tgBtn(tgT(cfg, "▸ دستور دیگر", "▸ Run Another"), fmt.Sprintf("mc:srv:exec:%d", srv.ID)),
		tgBtn(tgT(cfg, "‹ بازگشت به سرور", "‹ Back to Server"), fmt.Sprintf("mc:srv:view:%d", srv.ID)),
	}}
	h.tgRender(token, chatID, menuID, fmt.Sprintf("<b>%s</b> — <code>%s</code>\n<pre>%s</pre>", tgEsc(srv.Name), tgEsc(text), tgEsc(out)), kb)
}

func (h *Handler) tgDeleteServerDo(token string, chatID, msgID, id int64) {
	cfg := h.loadTelegramCfg()
	_ = h.store.DeleteServer(id)
	h.clearServerRuntimeState(id)
	h.invalidateCFStatusCache()
	h.tgRender(token, chatID, msgID, tgT(cfg, "✓ سرور با موفقیت از پنل حذف شد.", "✓ Server removed from panel."), [][]map[string]string{{
		tgBtn(tgT(cfg, "‹ لیست سرورها", "‹ Servers"), "mc:srv:list:all:0"),
	}})
}

// ── Multi-Step Add Server Wizard (6 Clean Steps) ──

func (h *Handler) tgStartAddServerWiz(token string, chatID, msgID int64) {
	wiz := &tgWizard{Kind: "add_srv", Step: "role", MenuMsgID: msgID, SSHPort: 22, Username: "root"}
	h.tgSetWizard(chatID, wiz)
	h.tgRenderAddServerStep(token, chatID, msgID, wiz)
}

func (h *Handler) tgRenderAddServerStep(token string, chatID, msgID int64, wiz *tgWizard) {
	cfg := h.loadTelegramCfg()
	switch wiz.Step {
	case "role":
		txt := fmt.Sprintf("<b>%s (1/6)</b>\n────────────────────\n%s",
			tgT(cfg, "＋ افزودن سرور جدید", "＋ Add New Server"),
			tgT(cfg, "نقش سرور را انتخاب کنید:", "Select the server role:"),
		)
		kb := [][]map[string]string{
			{
				tgBtn(tgT(cfg, "▪ سرور ایران (ورودی)", "▪ Iran Server (Entry)"), "mc:srv:add:role:iran"),
				tgBtn(tgT(cfg, "▪ سرور خارج (خروجی)", "▪ Foreign Server (Exit)"), "mc:srv:add:role:foreign"),
			},
			{tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:srv:list:all:0")},
		}
		h.tgRender(token, chatID, msgID, txt, kb)

	case "name":
		txt := fmt.Sprintf("<b>%s (2/6)</b>\n────────────────────\n▪ Role: <code>%s</code>\n\n%s",
			tgT(cfg, "＋ افزودن سرور جدید", "＋ Add New Server"),
			strings.ToUpper(wiz.Role),
			tgT(cfg, "نام نمایشی سرور را تایپ و ارسال کنید (مثلاً <code>Germany 4</code>):", "Send a display name for the server (e.g. <code>Germany 4</code>):"),
		)
		kb := [][]map[string]string{{
			tgBtn(tgT(cfg, "‹ مرحله قبل", "‹ Back"), "mc:srv:add:back:role"),
			tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:srv:list:all:0"),
		}}
		h.tgRender(token, chatID, msgID, txt, kb)

	case "host":
		txt := fmt.Sprintf("<b>%s (3/6)</b>\n────────────────────\n▪ Role: <code>%s</code> | Name: <b>%s</b>\n\n%s",
			tgT(cfg, "＋ افزودن سرور جدید", "＋ Add New Server"),
			strings.ToUpper(wiz.Role), tgEsc(wiz.Name),
			tgT(cfg, "آدرس IP یا دامنه سرور را ارسال کنید:", "Send the server IP address or hostname:"),
		)
		kb := [][]map[string]string{{
			tgBtn(tgT(cfg, "‹ مرحله قبل", "‹ Back"), "mc:srv:add:back:name"),
			tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:srv:list:all:0"),
		}}
		h.tgRender(token, chatID, msgID, txt, kb)

	case "port":
		txt := fmt.Sprintf("<b>%s (4/6)</b>\n────────────────────\n▪ Name: <b>%s</b> | Host: <code>%s</code>\n\n%s",
			tgT(cfg, "＋ افزودن سرور جدید", "＋ Add New Server"),
			tgEsc(wiz.Name), tgEsc(wiz.Host),
			tgT(cfg, "پورت SSH را انتخاب کنید یا شماره پورت دلخواه را ارسال کنید:", "Choose SSH port or reply with a custom port number:"),
		)
		kb := [][]map[string]string{
			{
				tgBtn("22 (Default)", "mc:srv:add:port:22"),
				tgBtn("2222", "mc:srv:add:port:2222"),
			},
			{
				tgBtn(tgT(cfg, "‹ مرحله قبل", "‹ Back"), "mc:srv:add:back:host"),
				tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:srv:list:all:0"),
			},
		}
		h.tgRender(token, chatID, msgID, txt, kb)

	case "auth":
		txt := fmt.Sprintf("<b>%s (5/6)</b>\n────────────────────\n▪ Target: <code>%s@%s:%d</code>\n\n%s",
			tgT(cfg, "＋ افزودن سرور جدید", "＋ Add New Server"),
			tgEsc(wiz.Username), tgEsc(wiz.Host), wiz.SSHPort,
			tgT(cfg, "روش احراز هویت SSH را انتخاب کنید:", "Select SSH authentication method:"),
		)
		var kb [][]map[string]string
		kb = append(kb, []map[string]string{
			tgBtn(tgT(cfg, "▸ ورود پسورد SSH (حذف خودکار پیام)", "▸ Enter SSH Password (auto-delete)"), "mc:srv:add:auth:pass"),
		})
		if profs, err := h.store.ListSSHProfiles(); err == nil && len(profs) > 0 {
			for i, p := range profs {
				if i >= 4 {
					break
				}
				kb = append(kb, []map[string]string{
					tgBtn(fmt.Sprintf("▪ Profile: %s (%s:%d)", p.Name, p.Username, p.Port), fmt.Sprintf("mc:srv:add:prof:%d", p.ID)),
				})
			}
		}
		kb = append(kb, []map[string]string{
			tgBtn(tgT(cfg, "‹ مرحله قبل", "‹ Back"), "mc:srv:add:back:port"),
			tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:srv:list:all:0"),
		})
		h.tgRender(token, chatID, msgID, txt, kb)

	case "secret":
		note := tgT(cfg, "پسورد SSH را ارسال کنید (پیام شما بلافاصله از چت حذف می‌شود).\nدر صورت متفاوت بودن یوزرنیم از root، به صورت <code>user:pass</code> بفرستید.",
			"Reply with the SSH password (your message is deleted immediately).\nFor non-root users, send <code>user:password</code>.")
		txt := fmt.Sprintf("<b>%s (5/6)</b>\n────────────────────\n▪ Target: <code>%s:%d</code>\n\n%s",
			tgT(cfg, "＋ افزودن سرور جدید", "＋ Add New Server"),
			tgEsc(wiz.Host), wiz.SSHPort, note,
		)
		kb := [][]map[string]string{{
			tgBtn(tgT(cfg, "‹ مرحله قبل", "‹ Back"), "mc:srv:add:back:auth"),
			tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:srv:list:all:0"),
		}}
		h.tgRender(token, chatID, msgID, txt, kb)

	case "review":
		txt := fmt.Sprintf(
			"<b>%s (6/6 — %s)</b>\n"+
				"────────────────────\n"+
				"▪ Role: <code>%s</code>\n"+
				"▪ Name: <b>%s</b>\n"+
				"▪ Address: <code>%s@%s:%d</code>\n"+
				"▪ Auth: <code>••••••</code>\n\n%s",
			tgT(cfg, "تایید نهایی سرور", "Review Server"),
			tgT(cfg, "بررسی", "Confirm"),
			strings.ToUpper(wiz.Role), tgEsc(wiz.Name),
			tgEsc(wiz.Username), tgEsc(wiz.Host), wiz.SSHPort,
			tgT(cfg, "نحوه ثبت سرور را انتخاب کنید:", "Choose how to save:"),
		)
		kb := [][]map[string]string{
			{
				tgBtn(tgT(cfg, "✓ ذخیره و تست اتصال", "✓ Save & Probe"), "mc:srv:add:save"),
			},
			{
				tgBtn(tgT(cfg, "▸ ذخیره + نصب باندل", "▸ Save + Install Bundle"), "mc:srv:add:save_setup"),
			},
			{
				tgBtn(tgT(cfg, "‹ مرحله قبل", "‹ Back"), "mc:srv:add:back:auth"),
				tgBtn(tgT(cfg, "× انصراف", "× Cancel"), "mc:srv:list:all:0"),
			},
		}
		h.tgRender(token, chatID, msgID, txt, kb)
	}
}

func (h *Handler) handleTGAddServerText(token string, chatID, userMsgID, menuID int64, wiz *tgWizard, text string) {
	cfg := h.loadTelegramCfg()
	if wiz.Step == "secret" {
		if cfg.delSecrets() {
			h.tgDeleteMessage(token, chatID, userMsgID)
		}
	} else if cfg.singleMsg() {
		h.tgDeleteMessage(token, chatID, userMsgID)
	}

	switch wiz.Step {
	case "name":
		nm := strings.TrimSpace(text)
		if nm == "" {
			h.tgRenderAddServerStep(token, chatID, menuID, wiz)
			return
		}
		wiz.Name = nm
		wiz.Step = "host"
	case "host":
		hs := strings.TrimSpace(text)
		if hs == "" || strings.ContainsAny(hs, " \t\n\r") {
			h.tgRenderAddServerStep(token, chatID, menuID, wiz)
			return
		}
		wiz.Host = hs
		wiz.Step = "port"
	case "port":
		p, err := strconv.Atoi(strings.TrimSpace(text))
		if err != nil || p < 1 || p > 65535 {
			p = 22
		}
		wiz.SSHPort = p
		wiz.Step = "auth"
	case "secret":
		raw := strings.TrimSpace(text)
		if idx := strings.Index(raw, ":"); idx > 0 && !strings.Contains(raw[:idx], " ") {
			wiz.Username = raw[:idx]
			wiz.Secret = raw[idx+1:]
		} else {
			wiz.Secret = raw
		}
		if wiz.Username == "" {
			wiz.Username = "root"
		}
		wiz.AuthType = "password"
		wiz.Step = "review"
	}
	wiz.MenuMsgID = menuID
	h.tgSetWizard(chatID, wiz)
	h.tgRenderAddServerStep(token, chatID, menuID, wiz)
}

func (h *Handler) tgFinishAddServer(token string, chatID, msgID int64, wiz *tgWizard, installBundle bool) {
	cfg := h.loadTelegramCfg()
	if qErr := h.checkLicenseQuota("servers"); qErr != nil {
		h.tgRender(token, chatID, msgID, "✕ "+tgEsc(qErr.Error()), h.mainMenuKB(cfg))
		return
	}
	if h.tenantMode {
		if _, rerr := resolvePublic(wiz.Host, 5*time.Second); rerr != nil {
			h.tgRender(token, chatID, msgID, "✕ "+tgEsc(rerr.Error()), h.mainMenuKB(cfg))
			return
		}
	}
	h.tgRender(token, chatID, msgID, fmt.Sprintf(tgT(cfg, "▸ در حال تست SSH و ثبت سرور <b>%s</b> (<code>%s</code>)...", "▸ Verifying SSH & adding <b>%s</b> (<code>%s</code>)..."), tgEsc(wiz.Name), tgEsc(wiz.Host)), nil)

	obCfg := h.loadOutboundCfg()
	obActive := !h.tenantMode && isOutboundActive()
	proxy := ""
	if wiz.Role == "foreign" && obCfg.UseForeign && obActive {
		proxy = fmt.Sprintf("127.0.0.1:%d", outboundSocksPort)
	}

	var g geo.Info
	var pingMs string
	var authR sshclient.Result
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); g = geo.LookupWithProxy(wiz.Host, h.geoSocksProxy()) }()
	go func() { defer wg.Done(); pingMs = sshclient.MeasurePingFromMaster(wiz.Host, wiz.SSHPort) }()
	go func() {
		defer wg.Done()
		authR = sshclient.Run(sshclient.Target{
			Host: wiz.Host, Port: wiz.SSHPort, User: wiz.Username,
			Secret: wiz.Secret, AuthType: "password", SocksProxy: proxy, PublicOnly: h.tenantMode,
		}, "true", 8*time.Second, 8*time.Second)
	}()
	wg.Wait()
	if authR.Err != nil && proxy == "" && obActive && wiz.Role == "foreign" {
		proxy = fmt.Sprintf("127.0.0.1:%d", outboundSocksPort)
		authR = sshclient.Run(sshclient.Target{
			Host: wiz.Host, Port: wiz.SSHPort, User: wiz.Username,
			Secret: wiz.Secret, AuthType: "password", SocksProxy: proxy, PublicOnly: h.tenantMode,
		}, "true", 8*time.Second, 8*time.Second)
	}

	if authR.Err != nil {
		kb := [][]map[string]string{{
			tgBtn(tgT(cfg, "↻ تلاش مجدد", "↻ Retry"), "mc:srv:add:start"),
			tgBtn(tgT(cfg, "‹ لیست سرورها", "‹ Servers"), "mc:srv:list:all:0"),
		}}
		h.tgRender(token, chatID, msgID, fmt.Sprintf("✕ <b>%s</b>\n▪ Host: <code>%s:%d</code>\n▪ Error: <code>%s</code>",
			tgT(cfg, "اتصال SSH ناموفق بود", "SSH Authentication Failed"),
			tgEsc(wiz.Host), wiz.SSHPort, tgEsc(authR.Err.Error())), kb)
		return
	}

	srv := &db.Server{
		Name:        wiz.Name,
		Role:        wiz.Role,
		Host:        wiz.Host,
		Port:        wiz.SSHPort,
		Username:    wiz.Username,
		Password:    wiz.Secret,
		AuthType:    "password",
		Country:     g.Country,
		CountryCode: g.CountryCode,
		Datacenter:  g.Datacenter,
		PingMs:      pingMs,
		Status:      "online",
	}
	id, err := h.store.AddServer(srv)
	if err != nil {
		h.tgRender(token, chatID, msgID, "✕ DB error: <code>"+tgEsc(err.Error())+"</code>", h.mainMenuKB(cfg))
		return
	}
	_, _ = h.probeServer(id)
	if installBundle {
		h.tgRunServerBundleSetup(token, chatID, msgID, id)
		return
	}
	h.tgShowServerDetail(token, chatID, msgID, id)
}
