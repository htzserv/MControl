package api

import (
	"fmt"
	"log"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/htzserv/MControl/internal/db"
	"github.com/htzserv/MControl/internal/geo"
	"github.com/htzserv/MControl/internal/sshclient"
)

type ServerReplaceStep struct {
	Key     string `json:"key"`
	Kind    string `json:"kind"`            // server | engine | domain | tunnel
	Group   string `json:"group,omitempty"` // connect | engines | domains | tunnels
	Title   string `json:"title"`
	TitleFa string `json:"title_fa"`
	State   string `json:"state"` // pending | running | done | failed | skipped
	Detail  string `json:"detail,omitempty"`
}

type ServerReplaceGroup struct {
	Key        string `json:"key"` // connect | engines | domains | tunnels
	Title      string `json:"title"`
	TitleFa    string `json:"title_fa"`
	State      string `json:"state"`   // pending | running | done | failed | skipped
	Percent    int    `json:"percent"` // 0..100
	DoneCount  int    `json:"done_count"`
	SkipCount  int    `json:"skip_count"`
	FailCount  int    `json:"fail_count"`
	TotalCount int    `json:"total_count"`
	Summary    string `json:"summary,omitempty"`
	SummaryFa  string `json:"summary_fa,omitempty"`
}

type ServerReplaceJob struct {
	ServerID       int64                `json:"server_id"`
	ServerName     string               `json:"server_name"`
	OldHost        string               `json:"old_host"`
	NewHost        string               `json:"new_host"`
	Running        bool                 `json:"running"`
	Done           bool                 `json:"done"`
	OK             bool                 `json:"ok"`
	Percent        int                  `json:"percent"`
	Stage          string               `json:"stage"`
	StageFa        string               `json:"stage_fa"`
	Groups         []ServerReplaceGroup `json:"groups"`
	Steps          []ServerReplaceStep  `json:"steps"`
	TunnelsRebuilt int                  `json:"tunnels_rebuilt"`
	TunnelsTotal   int                  `json:"tunnels_total"`
	DomainsUpdated int                  `json:"domains_updated"`
	DomainsTotal   int                  `json:"domains_total"`
	EnginesUpdated int                  `json:"engines_updated"`
	EnginesSkipped int                  `json:"engines_skipped"`
	EnginesTotal   int                  `json:"engines_total"`
	Error          string               `json:"error,omitempty"`
	StartedAt      int64                `json:"started_at"`
	UpdatedAt      int64                `json:"updated_at"`
}

func (h *Handler) pruneServerReplaceJobsLocked(now int64) {
	for k, j := range h.srvReplaceJobs {
		if j != nil && j.Done && now-j.UpdatedAt > 900 {
			delete(h.srvReplaceJobs, k)
		}
	}
}

func cloneServerReplaceJob(src *ServerReplaceJob) *ServerReplaceJob {
	if src == nil {
		return nil
	}
	cp := *src
	cp.Groups = append([]ServerReplaceGroup(nil), src.Groups...)
	cp.Steps = append([]ServerReplaceStep(nil), src.Steps...)
	return &cp
}

// recalcReplaceOverallPercent computes a smooth, monotonic 0..100 overall percent
// weighted across active (non-empty) groups.
func recalcReplaceOverallPercent(j *ServerReplaceJob) {
	if j == nil {
		return
	}
	if j.Done {
		j.Percent = 100
		return
	}
	baseWeights := map[string]float64{
		"connect": 25,
		"engines": 30,
		"domains": 20,
		"tunnels": 25,
	}
	var wSum, acc float64
	for _, g := range j.Groups {
		w := baseWeights[g.Key]
		if w <= 0 {
			continue
		}
		// Unselected or empty groups (TotalCount == 0 and skipped) don't dilute active progress
		if g.TotalCount == 0 && g.State == "skipped" {
			continue
		}
		p := g.Percent
		if p < 0 {
			p = 0
		} else if p > 100 {
			p = 100
		}
		wSum += w
		acc += w * float64(p)
	}
	if wSum <= 0 {
		return
	}
	pct := int(math.Round(acc / wSum))
	if pct < 0 {
		pct = 0
	}
	if pct > 99 {
		pct = 99
	}
	j.Percent = pct
}

func findReplaceGroup(j *ServerReplaceJob, key string) *ServerReplaceGroup {
	if j == nil {
		return nil
	}
	for i := range j.Groups {
		if j.Groups[i].Key == key {
			return &j.Groups[i]
		}
	}
	return nil
}

func (h *Handler) handleServerReplaceLiveStatus(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	h.srvReplaceMu.Lock()
	job := cloneServerReplaceJob(h.srvReplaceJobs[id])
	h.srvReplaceMu.Unlock()
	if job == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "running": false, "job": nil})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "running": job.Running, "job": job})
}

func (h *Handler) handleServerReplaceLiveStart(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	oldSrv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}

	var req struct {
		serverReq
		RebuildTunnels  bool     `json:"rebuild_tunnels"`
		DeleteTunnels   bool     `json:"delete_tunnels"`
		UpdateDomains   bool     `json:"update_domains"`
		DomainMode      string   `json:"domain_mode"`       // "all" | "custom"
		DomainRecordIDs []string `json:"domain_record_ids"` // selected A record IDs when domain_mode == "custom"
		ForceReinstall  bool     `json:"force_reinstall"`
	}
	if !readJSON(w, r, &req) {
		return
	}

	if req.SSHProfileID > 0 {
		if prof, perr := h.store.GetSSHProfileWithSecret(req.SSHProfileID); perr == nil {
			req.Username = prof.Username
			req.Port = prof.Port
			req.AuthType = "password"
			req.Secret = prof.Password
		}
	}
	if msg := req.normalize(); msg != "" {
		fail(w, http.StatusBadRequest, msg)
		return
	}
	if req.AuthType == "key" && req.Secret == "" && oldSrv.AuthType != "key" {
		fail(w, http.StatusBadRequest, "paste the private key to switch to key authentication")
		return
	}
	if req.AuthType == "key" && req.Secret != "" {
		if err := sshclient.ValidateKey(req.Secret); err != nil {
			fail(w, http.StatusBadRequest, "invalid private key (unencrypted OpenSSH/PEM key required): "+err.Error())
			return
		}
	}

	endpointChanged := req.ForceReinstall || req.Host != oldSrv.Host || req.Port != oldSrv.Port || strings.Contains(oldSrv.LastError, "HOST KEY CHANGED") || (oldSrv.AuthMode == "peer" && oldSrv.Status != "online")
	if endpointChanged && req.Secret == "" && strings.TrimSpace(oldSrv.Password) == "" {
		fail(w, http.StatusBadRequest, "SSH password (or Saved Profile) is required when changing the server IP")
		return
	}

	h.srvReplaceMu.Lock()
	if ex := h.srvReplaceJobs[id]; ex != nil && ex.Running {
		cp := cloneServerReplaceJob(ex)
		h.srvReplaceMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "already_running": true, "job": cp})
		return
	}
	h.srvReplaceMu.Unlock()

	// Pre-collect linked primary A-record domains OUTSIDE srvReplaceMu so external Cloudflare/Arvan HTTP syncs never stall other server ops.
	oldIPSet := map[string]bool{}
	for _, cand := range []string{oldSrv.Host, oldSrv.IPv4} {
		c := strings.ToLower(strings.TrimSpace(cand))
		if c != "" && c != "n/a" && !strings.Contains(c, ":") {
			oldIPSet[c] = true
		}
	}

	domMode := strings.ToLower(strings.TrimSpace(req.DomainMode))
	if domMode != "custom" {
		domMode = "all"
	}
	selectedDomIDs := map[string]bool{}
	for _, rid := range req.DomainRecordIDs {
		rClean := strings.TrimSpace(rid)
		if rClean != "" {
			selectedDomIDs[rClean] = true
		}
	}

	var matchedRecs []cfDNSRecord
	if req.UpdateDomains {
		cache := h.loadCFCache()
		if len(cache.Records) == 0 {
			cfg := h.loadCFConfig()
			if cfg.Enabled && (cfg.APIToken != "" || cfg.APIKey != "") {
				_, _ = h.syncDNSProvider(cfg, "cloudflare")
			}
			if cfg.ArvanEnabled && cfg.ArvanAPIKey != "" {
				_, _ = h.syncDNSProvider(cfg, "arvan")
			}
			cache = h.loadCFCache()
		}
		for _, rec := range cache.Records {
			if !strings.EqualFold(strings.TrimSpace(rec.Type), "A") {
				continue
			}
			hit := (rec.ServerID == id)
			if !hit {
				for _, part := range strings.Split(rec.Content, ",") {
					if oldIPSet[strings.ToLower(strings.TrimSpace(part))] {
						hit = true
						break
					}
				}
			}
			if !hit {
				continue
			}
			if domMode == "custom" && !selectedDomIDs[rec.ID] {
				continue
			}
			matchedRecs = append(matchedRecs, rec)
		}
	}

	// Collect all non-deleted tunnels attached to this server and check if kernel modules are needed.
	var linkedTuns []db.Tunnel
	needKernel := false
	if allTuns, terr := h.store.ListTunnels(); terr == nil {
		for _, tu := range allTuns {
			if tu.Status == "deleted" {
				continue
			}
			if tu.IranServerID == id || tu.ForeignServerID == id {
				if req.RebuildTunnels || req.DeleteTunnels {
					linkedTuns = append(linkedTuns, tu)
				}
				if !req.DeleteTunnels || req.RebuildTunnels {
					engLow := strings.ToLower(strings.TrimSpace(tu.Engine))
					if engLow == "gre" || engLow == "ip6gre" || engLow == "ipip" || engLow == "vxlan" ||
						(engLow == "mpulse" && mpulseIsKernelTransport(tu.Transport)) {
						needKernel = true
					}
					if engLow == "wattun" {
						if wc, _, _, _ := normalizeWattunTransport(tu.Transport); wattunIsBareIPCarrier(wc) {
							needKernel = true
						}
					}
					if engLow == "backpack" && normalizeBackPackTransport(tu.Transport).HasIface {
						needKernel = true
					}
					if engLow == "eztunnel" && normalizeEZTunnelTransport(tu.Transport).Raw {
						needKernel = true
					}
				}
			}
		}
	}

	sbPushes := h.existingStorageBoxPushes(id)
	hasSBFiles := len(sbPushes) > 0 && endpointChanged

	// Build Group 1: Connection & Changes
	var steps []ServerReplaceStep
	connectStepsCount := 2
	steps = append(steps,
		ServerReplaceStep{
			Key:     "srv_update",
			Kind:    "server",
			Group:   "connect",
			Title:   fmt.Sprintf("Update server IP (%s -> %s) & verify SSH", oldSrv.Host, req.Host),
			TitleFa: fmt.Sprintf("بروزرسانی آی‌پی سرور (%s ➔ %s) و تست اتصال SSH", oldSrv.Host, req.Host),
			State:   "running",
		},
		ServerReplaceStep{
			Key:     "srv_peer",
			Kind:    "server",
			Group:   "connect",
			Title:   "Install & pair MControl Peer Agent on server",
			TitleFa: "نصب و اتصال خودکار MControl Peer Agent روی سرور",
			State:   "pending",
		},
	)
	if hasSBFiles {
		connectStepsCount++
		nItems := 0
		for _, p := range sbPushes {
			nItems += len(p.Files)
		}
		steps = append(steps, ServerReplaceStep{
			Key:     "srv_files",
			Kind:    "server",
			Group:   "connect",
			Title:   fmt.Sprintf("Copy %d Storage Box item(s) previously pushed to this server", nItems),
			TitleFa: fmt.Sprintf("کپی %d فایل/پوشه‌ی Storage Box که قبلاً به این سرور داده شده بود", nItems),
			State:   "pending",
		})
	}

	// Build Group 2: Install / Check Engines (all core engines checked first; up-to-date engines skipped!)
	engSpecs := append([]liveEngineSpec(nil), stage1EngineSpecs...)
	engTotal := len(engSpecs)
	for _, sp := range engSpecs {
		steps = append(steps, ServerReplaceStep{
			Key:     "eng_" + sp.Key,
			Kind:    "engine",
			Group:   "engines",
			Title:   fmt.Sprintf("Check & ensure %s", sp.Label),
			TitleFa: fmt.Sprintf("بررسی و نصب/آپدیت %s", sp.Label),
			State:   "pending",
		})
	}
	if needKernel {
		engTotal++
		steps = append(steps, ServerReplaceStep{
			Key:     "eng_kernel",
			Kind:    "engine",
			Group:   "engines",
			Title:   "Enable kernel tunnel modules (GRE / IPIP / VXLAN)",
			TitleFa: "فعال‌سازی ماژول‌های کرنل تانل",
			State:   "pending",
		})
	}

	// Build Group 3: Replace Domains
	domGroup := ServerReplaceGroup{
		Key:     "domains",
		Title:   "Replace Domains",
		TitleFa: "جایگزینی دامنه‌ها",
	}
	if !req.UpdateDomains {
		domGroup.State = "skipped"
		domGroup.Percent = 0
		domGroup.TotalCount = 0
		domGroup.Summary = "Not selected"
		domGroup.SummaryFa = "انتخاب نشده"
	} else if len(matchedRecs) == 0 {
		domGroup.State = "skipped"
		domGroup.Percent = 100
		domGroup.TotalCount = 0
		domGroup.Summary = "No matching A records"
		domGroup.SummaryFa = "رکورد A مرتبطی یافت نشد"
		steps = append(steps, ServerReplaceStep{
			Key:     "dom_none",
			Kind:    "domain",
			Group:   "domains",
			Title:   "Cloudflare / ArvanCloud domains (no matching records)",
			TitleFa: "دامنه‌های Cloudflare / ArvanCloud (رکورد مرتبطی یافت نشد)",
			State:   "skipped",
		})
	} else {
		domGroup.State = "pending"
		domGroup.Percent = 0
		domGroup.TotalCount = len(matchedRecs)
		domGroup.Summary = fmt.Sprintf("0 / %d records", len(matchedRecs))
		domGroup.SummaryFa = fmt.Sprintf("۰ از %d دامنه", len(matchedRecs))
		for _, rec := range matchedRecs {
			steps = append(steps, ServerReplaceStep{
				Key:     "dom_" + rec.ID,
				Kind:    "domain",
				Group:   "domains",
				Title:   fmt.Sprintf("Update DNS %s (%s)", rec.Name, rec.Type),
				TitleFa: fmt.Sprintf("جایگزینی آی‌پی در دامنه %s (%s)", rec.Name, rec.Type),
				State:   "pending",
			})
		}
	}

	// Build Group 4: Rebuild (or Delete) Tunnels
	tunGroupTitle := "Rebuild Tunnels"
	tunGroupTitleFa := "ساخت مجدد تانل‌ها"
	if req.DeleteTunnels && !req.RebuildTunnels {
		tunGroupTitle = "Delete Tunnels"
		tunGroupTitleFa = "حذف تانل‌ها"
	}
	tunGroup := ServerReplaceGroup{
		Key:     "tunnels",
		Title:   tunGroupTitle,
		TitleFa: tunGroupTitleFa,
	}
	if !req.RebuildTunnels && !req.DeleteTunnels {
		tunGroup.State = "skipped"
		tunGroup.Percent = 0
		tunGroup.TotalCount = 0
		tunGroup.Summary = "Not selected"
		tunGroup.SummaryFa = "انتخاب نشده"
	} else if len(linkedTuns) == 0 {
		tunGroup.State = "skipped"
		tunGroup.Percent = 100
		tunGroup.TotalCount = 0
		tunGroup.Summary = "No linked tunnels"
		tunGroup.SummaryFa = "تانلی روی این سرور ثبت نشده"
		steps = append(steps, ServerReplaceStep{
			Key:     "tun_none",
			Kind:    "tunnel",
			Group:   "tunnels",
			Title:   "Linked tunnels (no tunnels attached to this server)",
			TitleFa: "تانل‌های سرور (تانلی روی این سرور ثبت نشده است)",
			State:   "skipped",
		})
	} else {
		tunGroup.State = "pending"
		tunGroup.Percent = 0
		tunGroup.TotalCount = len(linkedTuns)
		tunGroup.Summary = fmt.Sprintf("0 / %d tunnels", len(linkedTuns))
		tunGroup.SummaryFa = fmt.Sprintf("۰ از %d تانل", len(linkedTuns))
		for _, tu := range linkedTuns {
			if req.DeleteTunnels && !req.RebuildTunnels {
				steps = append(steps, ServerReplaceStep{
					Key:     fmt.Sprintf("tun_%d", tu.ID),
					Kind:    "tunnel",
					Group:   "tunnels",
					Title:   fmt.Sprintf("Delete tunnel %s (%s)", tu.Name, strings.ToUpper(tu.Engine)),
					TitleFa: fmt.Sprintf("حذف کامل تانل %s (%s)", tu.Name, strings.ToUpper(tu.Engine)),
					State:   "pending",
				})
			} else {
				steps = append(steps, ServerReplaceStep{
					Key:     fmt.Sprintf("tun_%d", tu.ID),
					Kind:    "tunnel",
					Group:   "tunnels",
					Title:   fmt.Sprintf("Rebuild & deploy tunnel %s (%s)", tu.Name, strings.ToUpper(tu.Engine)),
					TitleFa: fmt.Sprintf("ساخت مجدد و راه‌اندازی تانل %s (%s)", tu.Name, strings.ToUpper(tu.Engine)),
					State:   "pending",
				})
			}
		}
	}

	groups := []ServerReplaceGroup{
		{
			Key:        "connect",
			Title:      "Connection & Changes",
			TitleFa:    "اتصال و تغییر",
			State:      "running",
			Percent:    10,
			TotalCount: connectStepsCount,
			Summary:    "Connecting & saving changes...",
			SummaryFa:  "اتصال و اعمال تغییرات...",
		},
		{
			Key:        "engines",
			Title:      "Install Engines",
			TitleFa:    "نصب موتورها",
			State:      "pending",
			Percent:    0,
			TotalCount: engTotal,
			Summary:    fmt.Sprintf("0 / %d engines", engTotal),
			SummaryFa:  fmt.Sprintf("۰ از %d موتور", engTotal),
		},
		domGroup,
		tunGroup,
	}

	now := time.Now().Unix()
	h.srvReplaceMu.Lock()
	if ex := h.srvReplaceJobs[id]; ex != nil && ex.Running {
		cp := cloneServerReplaceJob(ex)
		h.srvReplaceMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "already_running": true, "job": cp})
		return
	}
	h.pruneServerReplaceJobsLocked(now)
	job := &ServerReplaceJob{
		ServerID:     id,
		ServerName:   req.Name,
		OldHost:      oldSrv.Host,
		NewHost:      req.Host,
		Running:      true,
		Percent:      3,
		Stage:        "Updating server IP & probing SSH...",
		StageFa:      "در حال ذخیره آی‌پی جدید و تست اتصال سرور...",
		Groups:       groups,
		Steps:        steps,
		TunnelsTotal: len(linkedTuns),
		DomainsTotal: len(matchedRecs),
		EnginesTotal: engTotal,
		StartedAt:    now,
		UpdatedAt:    now,
	}
	recalcReplaceOverallPercent(job)
	h.srvReplaceJobs[id] = job
	snap := cloneServerReplaceJob(job)
	h.srvReplaceMu.Unlock()

	go h.executeServerReplaceLiveJob(id, oldSrv, req.serverReq, endpointChanged, hasSBFiles, engSpecs, needKernel, req.UpdateDomains, matchedRecs, req.RebuildTunnels, req.DeleteTunnels, linkedTuns, job)

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": snap})
}

func (h *Handler) executeServerReplaceLiveJob(
	id int64,
	oldSrv *db.Server,
	req serverReq,
	endpointChanged bool,
	hasSBFiles bool,
	engSpecs []liveEngineSpec,
	needKernel bool,
	updateDomains bool,
	matchedRecs []cfDNSRecord,
	rebuildTunnels bool,
	deleteTunnels bool,
	linkedTuns []db.Tunnel,
	job *ServerReplaceJob,
) {
	updJob := func(fn func(j *ServerReplaceJob)) {
		h.srvReplaceMu.Lock()
		fn(job)
		recalcReplaceOverallPercent(job)
		job.UpdatedAt = time.Now().Unix()
		h.srvReplaceMu.Unlock()
	}
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[server-replace] panic recovered for server %d: %v", id, r)
			updJob(func(j *ServerReplaceJob) {
				j.Running = false
				j.Done = true
				j.OK = false
				j.Error = fmt.Sprintf("internal error: %v", r)
				j.Stage = "Server replacement aborted due to internal error"
				j.StageFa = "جایگزینی سرور به دلیل خطای داخلی متوقف شد"
			})
		}
	}()
	setStep := func(key, state, detail string) {
		updJob(func(j *ServerReplaceJob) {
			for i := range j.Steps {
				if j.Steps[i].Key == key {
					j.Steps[i].State = state
					if detail != "" {
						j.Steps[i].Detail = detail
					}
					break
				}
			}
		})
	}
	setGroup := func(key string, fn func(g *ServerReplaceGroup)) {
		updJob(func(j *ServerReplaceJob) {
			if g := findReplaceGroup(j, key); g != nil {
				fn(g)
			}
		})
	}

	// ═══════════════════════════════════════════════════════════════
	// GROUP 1: CONNECTION & CHANGES (اتصال و تغییر)
	// ═══════════════════════════════════════════════════════════════
	oldSrvCopy := *oldSrv
	hostChanged := (oldSrv.Host != req.Host)

	setGroup("connect", func(g *ServerReplaceGroup) {
		g.State = "running"
		g.Percent = 15
	})

	// Validate candidate endpoint BEFORE mutating DB or clearing the old server's cert pin / credentials.
	if h.tenantMode {
		if _, rerr := resolvePublic(req.Host, 5*time.Second); rerr != nil {
			setStep("srv_update", "failed", rerr.Error())
			updJob(func(j *ServerReplaceJob) {
				if g := findReplaceGroup(j, "connect"); g != nil {
					g.State = "failed"
					g.FailCount = 1
					g.Summary = "Target blocked"
					g.SummaryFa = "آدرس سرور مجاز نیست"
				}
				j.Running = false
				j.Done = true
				j.OK = false
				j.Error = rerr.Error()
			})
			return
		}
		req.UseOutbound = false
	}
	if endpointChanged {
		candSecret := req.Secret
		if candSecret == "" {
			candSecret = oldSrv.Password
		}
		candAuth := req.AuthType
		if candAuth == "" {
			candAuth = oldSrv.AuthType
		}
		if candAuth == "" {
			candAuth = "password"
		}
		candProxy := ""
		if !h.tenantMode && req.UseOutbound && isOutboundActive() {
			candProxy = fmt.Sprintf("127.0.0.1:%d", outboundSocksPort)
		}
		preChk := sshclient.Run(sshclient.Target{
			Host: req.Host, Port: req.Port, User: req.Username,
			Secret: candSecret, AuthType: candAuth, SocksProxy: candProxy, PublicOnly: h.tenantMode,
		}, "true", 8*time.Second, 8*time.Second)
		if preChk.Err != nil {
			setStep("srv_update", "failed", "New server SSH check failed (old server preserved): "+preChk.Err.Error())
			updJob(func(j *ServerReplaceJob) {
				if g := findReplaceGroup(j, "connect"); g != nil {
					g.State = "failed"
					g.FailCount = 1
					g.Summary = "Connection failed — old server kept intact"
					g.SummaryFa = "اتصال برقرار نشد — اطلاعات قبلی حفظ شد"
				}
				for i := range j.Groups {
					if j.Groups[i].Key != "connect" && j.Groups[i].State == "pending" {
						j.Groups[i].State = "skipped"
					}
				}
				for i := range j.Steps {
					if j.Steps[i].Key != "srv_update" && j.Steps[i].State == "pending" {
						j.Steps[i].State = "skipped"
					}
				}
				j.Running = false
				j.Done = true
				j.OK = false
				j.Error = preChk.Err.Error()
				j.Stage = "New server unreachable — aborted safely"
				j.StageFa = "سرور جدید در دسترس نبود — عملیات لغو شد"
			})
			return
		}
	}

	if hostChanged && oldSrvCopy.AgentPort > 0 {
		defer func(oldHost string, oldPort int) {
			sshclient.SetAgentCertPin(oldHost, oldPort, "")
			h.saveAgentCertPin(oldHost, oldPort, "")
		}(oldSrvCopy.Host, oldSrvCopy.AgentPort)
	}
	var newGeo *geo.Info
	if hostChanged {
		g := geo.LookupWithProxy(req.Host, h.geoSocksProxy())
		newGeo = &g
	}
	if req.Role == "" || req.Role == "auto" {
		if newGeo != nil && newGeo.CountryCode != "" {
			if strings.EqualFold(newGeo.CountryCode, "IR") {
				req.Role = "iran"
			} else {
				req.Role = "foreign"
			}
		} else if oldSrv.Role == "iran" || oldSrv.Role == "foreign" {
			req.Role = oldSrv.Role
		} else {
			req.Role = "foreign"
		}
	}
	if endpointChanged {
		if !hostChanged && oldSrv.AgentPort > 0 {
			sshclient.SetAgentCertPin(oldSrv.Host, oldSrv.AgentPort, "")
			h.saveAgentCertPin(oldSrv.Host, oldSrv.AgentPort, "")
		}
		h.invalidateServerBinCache(id)
	}

	setGroup("connect", func(g *ServerReplaceGroup) {
		g.State = "running"
		g.Percent = 25
	})

	if err := h.store.UpdateServer(id, req.Name, req.Role, req.Host, req.Port, req.Username, req.AuthType, req.Secret, endpointChanged, req.UseOutbound); err != nil {
		setStep("srv_update", "failed", err.Error())
		updJob(func(j *ServerReplaceJob) {
			if g := findReplaceGroup(j, "connect"); g != nil {
				g.State = "failed"
				g.FailCount = 1
				g.Summary = "Failed to save server"
				g.SummaryFa = "خطا در ذخیره سرور"
			}
			for i := range j.Groups {
				if j.Groups[i].Key != "connect" && j.Groups[i].State == "pending" {
					j.Groups[i].State = "skipped"
				}
			}
			for i := range j.Steps {
				if j.Steps[i].Key != "srv_update" && j.Steps[i].State == "pending" {
					j.Steps[i].State = "skipped"
				}
			}
			j.Running = false
			j.Done = true
			j.OK = false
			j.Error = err.Error()
			j.Stage = "Failed to update server"
			j.StageFa = "خطا در ذخیره اطلاعات سرور"
		})
		return
	}
	if newGeo != nil {
		_ = h.store.SetGeo(id, newGeo.Country, newGeo.CountryCode, newGeo.Datacenter)
	}

	setGroup("connect", func(g *ServerReplaceGroup) {
		g.Percent = 35
	})

	probeRes, probeErr := h.probeServerFresh(id)
	updatedSrv, _ := h.store.GetServerWithSecret(id)
	newV4 := strings.TrimSpace(req.Host)
	newV6 := ""
	if updatedSrv != nil {
		if eff := effectiveServerIPv4(updatedSrv); isValidIPv4Addr(eff) {
			newV4 = eff
		}
		if strings.Contains(updatedSrv.IPv6, ":") && updatedSrv.IPv6 != "N/A" {
			newV6 = strings.TrimSpace(updatedSrv.IPv6)
		}
	}
	probeErrMsg := ""
	if probeErr != nil {
		probeErrMsg = probeErr.Error()
	} else if probeRes == nil {
		probeErrMsg = "empty probe response"
	} else if probeRes.Error != "" {
		probeErrMsg = probeRes.Error
	}
	if probeErrMsg != "" {
		setStep("srv_update", "failed", "SSH/connection failed: "+probeErrMsg)
		updJob(func(j *ServerReplaceJob) {
			if g := findReplaceGroup(j, "connect"); g != nil {
				g.State = "failed"
				g.FailCount = 1
				g.Summary = "Connection failed"
				g.SummaryFa = "اتصال برقرار نشد"
			}
			for i := range j.Groups {
				if j.Groups[i].Key != "connect" && j.Groups[i].State == "pending" {
					j.Groups[i].State = "skipped"
					j.Groups[i].Summary = "Stopped — server unreachable"
					j.Groups[i].SummaryFa = "متوقف شد — سرور در دسترس نیست"
				}
			}
			for i := range j.Steps {
				if j.Steps[i].Key != "srv_update" && j.Steps[i].State == "pending" {
					j.Steps[i].State = "skipped"
					j.Steps[i].Detail = "Stopped because server is unreachable"
				}
			}
			j.Running = false
			j.Done = true
			j.OK = false
			j.Error = "Server connection failed: " + probeErrMsg
			j.Stage = "Stopped: cannot connect to server (" + probeErrMsg + ")"
			j.StageFa = "توقف عملیات: اتصال به سرور برقرار نشد (" + probeErrMsg + ")"
		})
		return
	}
	det := newV4
	if newV6 != "" {
		det += " • " + newV6
	}
	setStep("srv_update", "done", det)

	connDone, connSkip, connFail := 1, 0, 0
	connTotal := 2
	if hasSBFiles {
		connTotal = 3
	}
	setGroup("connect", func(g *ServerReplaceGroup) {
		g.DoneCount = connDone
		g.Percent = int(float64(connDone) / float64(connTotal) * 100)
		g.Summary = fmt.Sprintf("%d / %d connected", connDone, connTotal)
		g.SummaryFa = fmt.Sprintf("%d از %d انجام شد", connDone, connTotal)
	})

	var warnErrs []string

	// Step 1b: Install & pair MControl Peer Agent
	if updatedSrv != nil && updatedSrv.AuthMode == "peer" && !endpointChanged {
		setStep("srv_peer", "skipped", "Peer Agent already paired")
		connSkip++
	} else {
		setStep("srv_peer", "running", "")
		updJob(func(j *ServerReplaceJob) {
			j.Stage = "Installing & pairing MControl Peer Agent..."
			j.StageFa = "در حال نصب و اتصال Peer Agent روی سرور..."
			if g := findReplaceGroup(j, "connect"); g != nil {
				g.Percent = int((float64(connDone) + 0.45) / float64(connTotal) * 100)
			}
		})
		if updatedSrv == nil {
			updatedSrv, _ = h.store.GetServerWithSecret(id)
		}
		if outPair, perr := h.pairServerInternal(updatedSrv); perr != nil {
			setStep("srv_peer", "failed", perr.Error())
			warnErrs = append(warnErrs, "Peer Agent: "+perr.Error())
			connFail++
		} else {
			portInfo := "Peer v4.1 paired"
			if outPair != nil && outPair.AgentPort > 0 {
				portInfo = fmt.Sprintf("Peer v4.1 paired (port %d)", outPair.AgentPort)
			}
			setStep("srv_peer", "done", portInfo)
			connDone++
			if freshSrv, ferr := h.store.GetServerWithSecret(id); ferr == nil && freshSrv != nil {
				updatedSrv = freshSrv
			}
		}
	}

	setGroup("connect", func(g *ServerReplaceGroup) {
		g.DoneCount = connDone
		g.SkipCount = connSkip
		g.FailCount = connFail
		g.Percent = int(float64(connDone+connSkip+connFail) / float64(connTotal) * 100)
	})

	// Step 1c: Re-send Storage Box files if previously pushed to this server
	if hasSBFiles && updatedSrv != nil {
		if pushes := h.existingStorageBoxPushes(id); len(pushes) > 0 {
			setStep("srv_files", "running", "")
			updJob(func(j *ServerReplaceJob) {
				j.Stage = "Copying Storage Box files to the new server..."
				j.StageFa = "در حال کپی فایل‌های Storage Box روی سرور جدید..."
				if g := findReplaceGroup(j, "connect"); g != nil {
					g.Percent = 85
				}
			})
			copied, failMsg := 0, ""
			for _, p := range pushes {
				res, _, _, _, perr := h.storageBoxPush(p.Files, []int64{id}, p.DestDir)
				if perr != nil {
					failMsg = perr.Error()
					continue
				}
				for _, r := range res {
					copied += r.Copied
					if !r.OK && failMsg == "" {
						failMsg = r.Error
					}
				}
			}
			if failMsg != "" {
				setStep("srv_files", "failed", fmt.Sprintf("%d file(s) copied; error: %s", copied, failMsg))
				warnErrs = append(warnErrs, "Storage Box files: "+failMsg)
				connFail++
			} else {
				setStep("srv_files", "done", fmt.Sprintf("%d file(s) copied", copied))
				connDone++
			}
		} else {
			setStep("srv_files", "skipped", "No Storage Box files to copy")
			connSkip++
		}
	}

	setGroup("connect", func(g *ServerReplaceGroup) {
		g.DoneCount = connDone
		g.SkipCount = connSkip
		g.FailCount = connFail
		g.Percent = 100
		if connFail > 0 && connDone == 0 {
			g.State = "failed"
		} else {
			g.State = "done"
		}
		if connFail > 0 {
			g.Summary = fmt.Sprintf("Connected (%d warning)", connFail)
			g.SummaryFa = fmt.Sprintf("متصل شد (%d هشدار)", connFail)
		} else {
			g.Summary = "Connected & ready"
			g.SummaryFa = "متصل و آماده"
		}
	})

	// ═══════════════════════════════════════════════════════════════
	// GROUP 2: INSTALL ENGINES (نصب موتورها — check first, skip installed/up-to-date!)
	// ═══════════════════════════════════════════════════════════════
	if updatedSrv == nil {
		updatedSrv, _ = h.store.GetServerWithSecret(id)
	}
	engTotal := len(engSpecs)
	if needKernel {
		engTotal++
	}
	if engTotal == 0 {
		engTotal = 1
	}

	updJob(func(j *ServerReplaceJob) {
		j.Stage = "Checking installed engines & latest versions..."
		j.StageFa = "در حال بررسی موتورهای نصب‌شده و نسخه‌های جدید..."
		if g := findReplaceGroup(j, "engines"); g != nil {
			g.State = "running"
			g.Percent = 6
			g.Summary = "Checking installed engines..."
			g.SummaryFa = "در حال بررسی موتورهای نصب‌شده..."
		}
	})

	if updatedSrv == nil {
		setGroup("engines", func(g *ServerReplaceGroup) {
			g.State = "skipped"
			g.Percent = 100
			g.Summary = "Server unavailable"
			g.SummaryFa = "اطلاعات سرور در دسترس نیست"
		})
	} else {
		latest := h.fetchManifestVersionsCached(false)
		bi := h.inspectOneServerBins(updatedSrv, latest)
		if bi.Checked {
			h.binCacheMu.Lock()
			h.binStatusCache[id] = bi
			h.binCacheMu.Unlock()
		}

		var toInstall []string
		updateReasonEn := map[string]string{}
		skipCnt := 0

		for _, sp := range engSpecs {
			installed := bi.Checked && bi.Installed[sp.Key]
			curVer := strings.TrimSpace(bi.Versions[sp.Key])
			latVer := strings.TrimSpace(latest[sp.Key])
			hasUpdate := installed && latVer != "" && binVersionsDiffer(curVer, latVer)

			if installed && !hasUpdate {
				skipCnt++
				detSkip := "Installed & up to date (skipped)"
				if curVer != "" {
					detSkip = fmt.Sprintf("%s • Up to date (skipped)", curVer)
				}
				setStep("eng_"+sp.Key, "skipped", detSkip)
			} else if installed && hasUpdate {
				toInstall = append(toInstall, sp.Key)
				updateReasonEn[sp.Key] = fmt.Sprintf("Update %s ➔ %s", curVer, latVer)
				setStep("eng_"+sp.Key, "pending", fmt.Sprintf("Update available: %s ➔ %s", curVer, latVer))
			} else {
				toInstall = append(toInstall, sp.Key)
				updateReasonEn[sp.Key] = "Install"
				if latVer != "" {
					setStep("eng_"+sp.Key, "pending", "Missing — will install "+latVer)
				} else {
					setStep("eng_"+sp.Key, "pending", "Missing — will install")
				}
			}
		}

		needKernelInstall := false
		if needKernel {
			if bi.Checked && bi.Installed["kernel"] {
				skipCnt++
				setStep("eng_kernel", "skipped", "Kernel modules already active (skipped)")
			} else {
				needKernelInstall = true
			}
		}

		updJob(func(j *ServerReplaceJob) {
			j.EnginesSkipped = skipCnt
			if g := findReplaceGroup(j, "engines"); g != nil {
				g.SkipCount = skipCnt
			}
		})

		if len(toInstall) == 0 && !needKernelInstall {
			updJob(func(j *ServerReplaceJob) {
				j.EnginesUpdated = 0
				j.EnginesSkipped = skipCnt
				j.Stage = fmt.Sprintf("All %d engines already up to date — skipped", skipCnt)
				j.StageFa = fmt.Sprintf("همه %d موتور نصب و بروز بودند (رد شد)", skipCnt)
				if g := findReplaceGroup(j, "engines"); g != nil {
					g.State = "done"
					g.Percent = 100
					g.DoneCount = 0
					g.SkipCount = skipCnt
					g.FailCount = 0
					g.Summary = fmt.Sprintf("0 updated • %d skipped", skipCnt)
					g.SummaryFa = fmt.Sprintf("۰ آپدیت • %d رد شد", skipCnt)
				}
			})
		} else {
			workTotal := len(toInstall)
			if needKernelInstall {
				workTotal++
			}
			basePct := int(float64(skipCnt) / float64(engTotal) * 100)
			if basePct < 8 {
				basePct = 8
			}
			if basePct > 92 {
				basePct = 92
			}
			updJob(func(j *ServerReplaceJob) {
				j.Stage = fmt.Sprintf("Installing/updating %d engine(s) (%d skipped)...", workTotal, skipCnt)
				j.StageFa = fmt.Sprintf("در حال نصب/آپدیت %d موتور (%d موتور رد شد)...", workTotal, skipCnt)
				if g := findReplaceGroup(j, "engines"); g != nil {
					g.Percent = basePct
					g.Summary = fmt.Sprintf("0/%d updating • %d skipped", workTotal, skipCnt)
					g.SummaryFa = fmt.Sprintf("۰/%d در حال نصب • %d رد شد", workTotal, skipCnt)
				}
			})

			applyEngSnap := func(snap *ServerLiveSetupJob, prefixEn, prefixFa string) {
				if snap == nil {
					return
				}
				updJob(func(j *ServerReplaceJob) {
					doneNow, failNow := 0, 0
					for _, ek := range toInstall {
						es := snap.Engines[ek]
						if es == nil {
							continue
						}
						var st, detStr string
						switch es.State {
						case "installing":
							st = "running"
							detStr = updateReasonEn[ek]
						case "done":
							st = "done"
							doneNow++
							if es.Version != "" {
								detStr = es.Version
								if r, okR := updateReasonEn[ek]; okR && strings.HasPrefix(r, "Update ") {
									detStr = r + " (" + es.Version + ")"
								}
							} else {
								detStr = "Installed"
							}
						case "failed":
							st = "failed"
							failNow++
							detStr = es.Error
						default:
							continue
						}
						for i := range j.Steps {
							if j.Steps[i].Key == "eng_"+ek {
								j.Steps[i].State = st
								if detStr != "" {
									j.Steps[i].Detail = detStr
								}
								break
							}
						}
					}
					if snap.Stage != "" {
						j.Stage = prefixEn + snap.Stage
					}
					if snap.StageFa != "" {
						j.StageFa = prefixFa + snap.StageFa
					}
					j.EnginesUpdated = doneNow
					if g := findReplaceGroup(j, "engines"); g != nil {
						subRatio := float64(snap.Percent) / 100.0
						if subRatio < 0 {
							subRatio = 0
						} else if subRatio > 1 {
							subRatio = 1
						}
						pct := int(math.Round((float64(skipCnt) + float64(workTotal)*subRatio) / float64(engTotal) * 100.0))
						if pct < basePct {
							pct = basePct
						}
						if pct > 99 {
							pct = 99
						}
						g.Percent = pct
						g.DoneCount = doneNow
						g.SkipCount = skipCnt
						g.FailCount = failNow
						g.Summary = fmt.Sprintf("%d/%d updated • %d skipped", doneNow, workTotal, skipCnt)
						g.SummaryFa = fmt.Sprintf("%d/%d آپدیت • %d رد شد", doneNow, workTotal, skipCnt)
					}
				})
			}

			okCnt, failCnt, usedSrc, finalEngStates, coreErr := h.ensureSpecificEnginesWithProgress(updatedSrv, toInstall, needKernelInstall, func(snap *ServerLiveSetupJob) {
				applyEngSnap(snap, "", "")
			})
			if coreErr != nil || (len(toInstall) > 0 && okCnt == 0) {
				time.Sleep(1200 * time.Millisecond)
				okCnt, failCnt, usedSrc, finalEngStates, coreErr = h.ensureSpecificEnginesWithProgress(updatedSrv, toInstall, needKernelInstall, func(snap *ServerLiveSetupJob) {
					applyEngSnap(snap, "Retry: ", "تلاش مجدد: ")
				})
			}
			h.invalidateServerBinCache(id)

			// Reconcile final engine steps cleanly
			finalDone, finalFail := 0, 0
			for _, ek := range toInstall {
				es := finalEngStates[ek]
				if es != nil && es.State == "done" {
					finalDone++
					verDet := es.Version
					if verDet == "" {
						verDet = "OK (" + usedSrc + ")"
					} else if usedSrc != "" {
						verDet = verDet + " (" + usedSrc + ")"
					}
					setStep("eng_"+ek, "done", verDet)
				} else {
					finalFail++
					errMsg := "install failed"
					if es != nil && es.Error != "" {
						errMsg = es.Error
					} else if coreErr != nil {
						errMsg = coreErr.Error()
					}
					setStep("eng_"+ek, "failed", errMsg)
				}
			}
			if needKernelInstall {
				setStep("eng_kernel", "done", "Kernel modules enabled")
				finalDone++
			}
			if finalFail > 0 || (coreErr != nil && finalDone == 0) {
				errTxt := fmt.Sprintf("%d engine(s) failed", finalFail)
				if coreErr != nil {
					errTxt = coreErr.Error()
				}
				warnErrs = append(warnErrs, "Engines: "+errTxt)
			}

			updJob(func(j *ServerReplaceJob) {
				j.EnginesUpdated = finalDone
				j.EnginesSkipped = skipCnt
				if g := findReplaceGroup(j, "engines"); g != nil {
					g.Percent = 100
					g.DoneCount = finalDone
					g.SkipCount = skipCnt
					g.FailCount = finalFail
					if finalFail > 0 && finalDone == 0 && skipCnt == 0 {
						g.State = "failed"
					} else {
						g.State = "done"
					}
					if finalFail > 0 {
						g.Summary = fmt.Sprintf("%d updated • %d skipped • %d failed", finalDone, skipCnt, finalFail)
						g.SummaryFa = fmt.Sprintf("%d آپدیت • %d رد شد • %d خطا", finalDone, skipCnt, finalFail)
					} else {
						g.Summary = fmt.Sprintf("%d updated • %d skipped", finalDone, skipCnt)
						g.SummaryFa = fmt.Sprintf("%d آپدیت • %d رد شد", finalDone, skipCnt)
					}
				}
			})
			_ = okCnt
			_ = failCnt
		}
	}

	// ═══════════════════════════════════════════════════════════════
	// GROUP 3: REPLACE DOMAINS (جایگزینی دامنه‌ها)
	// ═══════════════════════════════════════════════════════════════
	if updateDomains && len(matchedRecs) > 0 {
		cfg := h.loadCFConfig()
		needCFSync, needArvanSync := false, false
		domDone, domSkip, domFail := 0, 0, 0
		domTotal := len(matchedRecs)

		setGroup("domains", func(g *ServerReplaceGroup) {
			g.State = "running"
			g.Percent = 5
		})

		for idx, rec := range matchedRecs {
			stepKey := "dom_" + rec.ID
			setStep(stepKey, "running", "")
			updJob(func(j *ServerReplaceJob) {
				j.Stage = fmt.Sprintf("Updating DNS %s (%d/%d)...", rec.Name, idx+1, domTotal)
				j.StageFa = fmt.Sprintf("جایگزینی آی‌پی در دامنه %s (%d از %d)...", rec.Name, idx+1, domTotal)
				if g := findReplaceGroup(j, "domains"); g != nil {
					p := int(math.Round((float64(idx) + 0.35) / float64(domTotal) * 100.0))
					if p < 5 {
						p = 5
					}
					if p > 99 {
						p = 99
					}
					g.Percent = p
				}
			})

			if !strings.EqualFold(strings.TrimSpace(rec.Type), "A") {
				domSkip++
				setStep(stepKey, "skipped", "Only primary A records are updated")
			} else {
				targetContent := replaceIPInCSV(rec.Content, oldSrv.Host, oldSrv.IPv4, newV4)

				var dnsErr error
				if strings.HasPrefix(rec.ZoneID, "arvan:") || rec.Provider == "arvan" {
					domain := strings.TrimPrefix(rec.ZoneID, "arvan:")
					if domain == "" {
						domain = rec.ZoneName
					}
					sub := arvanSubName(rec.Name, domain)
					u := fmt.Sprintf("https://napi.arvancloud.ir/cdn/4.0/domains/%s/dns-records/%s", url.PathEscape(domain), url.PathEscape(rec.ID))
					raw, code, err := h.arvanHTTPDo("PUT", u, cfg.ArvanAPIKey, buildArvanPayload(rec.Type, sub, targetContent, rec.TTL, rec.Proxied))
					if err != nil {
						dnsErr = err
					} else if code < 200 || code >= 300 {
						dnsErr = fmt.Errorf("ArvanCloud HTTP %d: %s", code, string(raw))
					} else {
						needArvanSync = true
					}
				} else {
					ttl := rec.TTL
					if ttl <= 0 {
						ttl = 1
					}
					u := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records/%s", url.PathEscape(rec.ZoneID), url.PathEscape(rec.ID))
					raw, err := h.cfHTTPDo("PUT", u, cfg, map[string]any{
						"type":    rec.Type,
						"name":    rec.Name,
						"content": targetContent,
						"ttl":     ttl,
						"proxied": rec.Proxied,
					})
					if err != nil {
						dnsErr = err
					} else if okCF, msg := parseCFError(raw); !okCF {
						dnsErr = fmt.Errorf("%s", msg)
					} else {
						needCFSync = true
					}
				}

				if dnsErr != nil {
					domFail++
					setStep(stepKey, "failed", dnsErr.Error())
					warnErrs = append(warnErrs, fmt.Sprintf("DNS %s: %v", rec.Name, dnsErr))
				} else {
					domDone++
					setStep(stepKey, "done", fmt.Sprintf("%s ➔ %s", rec.Content, targetContent))
				}
			}

			updJob(func(j *ServerReplaceJob) {
				j.DomainsUpdated = domDone
				if g := findReplaceGroup(j, "domains"); g != nil {
					g.DoneCount = domDone
					g.SkipCount = domSkip
					g.FailCount = domFail
					g.Percent = int(math.Round(float64(idx+1) / float64(domTotal) * 100.0))
					g.Summary = fmt.Sprintf("%d / %d updated", domDone, domTotal)
					g.SummaryFa = fmt.Sprintf("%d از %d دامنه", domDone, domTotal)
				}
			})
		}

		if needCFSync {
			_, _ = h.syncDNSProvider(cfg, "cloudflare")
		}
		if needArvanSync {
			_, _ = h.syncDNSProvider(cfg, "arvan")
		}

		setGroup("domains", func(g *ServerReplaceGroup) {
			g.Percent = 100
			g.DoneCount = domDone
			g.SkipCount = domSkip
			g.FailCount = domFail
			if domFail > 0 && domDone == 0 {
				g.State = "failed"
			} else {
				g.State = "done"
			}
			if domFail > 0 {
				g.Summary = fmt.Sprintf("%d updated • %d failed", domDone, domFail)
				g.SummaryFa = fmt.Sprintf("%d جایگزین شد • %d خطا", domDone, domFail)
			} else {
				g.Summary = fmt.Sprintf("%d / %d updated", domDone, domTotal)
				g.SummaryFa = fmt.Sprintf("%d از %d جایگزین شد", domDone, domTotal)
			}
		})
	}

	// ═══════════════════════════════════════════════════════════════
	// GROUP 4a: DELETE TUNNELS (when user chose Delete Tunnels on Reinstall)
	// ═══════════════════════════════════════════════════════════════
	if deleteTunnels && !rebuildTunnels && len(linkedTuns) > 0 {
		delDone := 0
		tunTotal := len(linkedTuns)
		setGroup("tunnels", func(g *ServerReplaceGroup) {
			g.State = "running"
			g.Percent = 5
		})
		for idx, tu := range linkedTuns {
			stepKey := fmt.Sprintf("tun_%d", tu.ID)
			setStep(stepKey, "running", "")
			updJob(func(j *ServerReplaceJob) {
				j.Stage = fmt.Sprintf("Deleting tunnel %s (%d/%d)...", tu.Name, idx+1, tunTotal)
				j.StageFa = fmt.Sprintf("در حال حذف تانل %s (%d از %d)...", tu.Name, idx+1, tunTotal)
				if g := findReplaceGroup(j, "tunnels"); g != nil {
					p := int(math.Round((float64(idx) + 0.35) / float64(tunTotal) * 100.0))
					if p < 5 {
						p = 5
					}
					if p > 99 {
						p = 99
					}
					g.Percent = p
				}
			})
			h.markTunnelDeleting(tu.ID, true)
			iranSrv, _ := h.store.GetServerWithSecret(tu.IranServerID)
			forSrv, _ := h.store.GetServerWithSecret(tu.ForeignServerID)
			var dwg sync.WaitGroup
			dwg.Add(1)
			go func(tid int64) {
				defer dwg.Done()
				h.cleanupTunnelOnServers(tid, 15*time.Second, iranSrv, forSrv)
			}(tu.ID)
			if hostChanged {
				dwg.Add(1)
				go func(tid int64) {
					defer dwg.Done()
					h.cleanupTunnelOnServers(tid, 8*time.Second, &oldSrvCopy)
				}(tu.ID)
			}
			dwg.Wait()
			h.clearTunnelRuntimeState(tu.ID, true)
			_ = h.store.DeleteTunnel(tu.ID)
			h.markTunnelDeleting(tu.ID, false)
			delDone++
			setStep(stepKey, "done", "Removed from panel & peer server")
			updJob(func(j *ServerReplaceJob) {
				j.TunnelsRebuilt = delDone
				if g := findReplaceGroup(j, "tunnels"); g != nil {
					g.DoneCount = delDone
					g.Percent = int(math.Round(float64(idx+1) / float64(tunTotal) * 100.0))
					g.Summary = fmt.Sprintf("%d / %d deleted", delDone, tunTotal)
					g.SummaryFa = fmt.Sprintf("%d از %d حذف شد", delDone, tunTotal)
				}
			})
		}
		setGroup("tunnels", func(g *ServerReplaceGroup) {
			g.Percent = 100
			g.State = "done"
		})
	}

	// ═══════════════════════════════════════════════════════════════
	// GROUP 4b: REBUILD & REDEPLOY TUNNELS (ساخت مجدد تانل‌ها)
	// ═══════════════════════════════════════════════════════════════
	if rebuildTunnels && len(linkedTuns) > 0 {
		tunDone, tunFail := 0, 0
		tunTotal := len(linkedTuns)
		setGroup("tunnels", func(g *ServerReplaceGroup) {
			g.State = "running"
			g.Percent = 5
		})
		for idx, tu := range linkedTuns {
			stepKey := fmt.Sprintf("tun_%d", tu.ID)
			setStep(stepKey, "running", "")
			updJob(func(j *ServerReplaceJob) {
				j.Stage = fmt.Sprintf("Rebuilding tunnel %s (%d/%d)...", tu.Name, idx+1, tunTotal)
				j.StageFa = fmt.Sprintf("ساخت مجدد تانل %s (%d از %d)...", tu.Name, idx+1, tunTotal)
				if g := findReplaceGroup(j, "tunnels"); g != nil {
					p := int(math.Round((float64(idx) + 0.35) / float64(tunTotal) * 100.0))
					if p < 5 {
						p = 5
					}
					if p > 99 {
						p = 99
					}
					g.Percent = p
				}
			})

			iranSrv, errI := h.store.GetServerWithSecret(tu.IranServerID)
			forSrv, errF := h.store.GetServerWithSecret(tu.ForeignServerID)
			if errI != nil || errF != nil || iranSrv == nil || forSrv == nil {
				msg := "Iran or Foreign server missing"
				tunFail++
				setStep(stepKey, "failed", msg)
				warnErrs = append(warnErrs, fmt.Sprintf("Tunnel %s: %s", tu.Name, msg))
			} else {
				_, portList, perr := normalizePorts(tu.Ports)
				if perr != nil || len(portList) == 0 {
					portList = []int{443}
				}

				if _, ipmEff := splitTransportIPMode(tu.Transport); ipmEff == "v6" || ipmEff == "v64" || ipmEff == "v46" || ipmEff == "6to6" || tu.Engine == "ip6gre" {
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

				// Clean old Smart Tunnel / stale units on old IP (if replaced) + both current endpoints BEFORE redeploying
				var cwg sync.WaitGroup
				cwg.Add(1)
				go func(tid int64) {
					defer cwg.Done()
					h.cleanupTunnelOnServers(tid, 15*time.Second, iranSrv, forSrv)
				}(tu.ID)
				if hostChanged {
					cwg.Add(1)
					go func(tid int64) {
						defer cwg.Done()
						h.cleanupTunnelOnServers(tid, 8*time.Second, &oldSrvCopy)
					}(tu.ID)
				}
				cwg.Wait()

				_ = h.store.UpdateTunnelStatus(tu.ID, "deploying", "")
				iranCmd, forCmd := buildTunnelDeployScripts(&tu, iranSrv, forSrv, portList, h.panelInstanceID())

				var resIran, resFor sshclient.Result
				if tunnelNeedsForeignFirst(&tu) {
					resFor = h.runOnServer(forSrv, forCmd, 60*time.Second)
					if resFor.Err == nil {
						resIran = h.runOnServer(iranSrv, iranCmd, 60*time.Second)
					}
				} else if tunnelNeedsIranFirst(&tu) {
					resIran = h.runOnServer(iranSrv, iranCmd, 60*time.Second)
					if resIran.Err == nil {
						resFor = h.runOnServer(forSrv, forCmd, 60*time.Second)
					}
				} else {
					var wg sync.WaitGroup
					wg.Add(2)
					go func() { defer wg.Done(); resIran = h.runOnServer(iranSrv, iranCmd, 60*time.Second) }()
					go func() { defer wg.Done(); resFor = h.runOnServer(forSrv, forCmd, 60*time.Second) }()
					wg.Wait()
				}

				var tErrs []string
				if resIran.Err != nil {
					tErrs = append(tErrs, formatTunnelSideErr("Iran", resIran))
				}
				if resFor.Err != nil {
					tErrs = append(tErrs, formatTunnelSideErr("Foreign", resFor))
				}
				if len(tErrs) > 0 {
					errMsg := strings.Join(tErrs, " | ")
					_ = h.store.UpdateTunnelStatus(tu.ID, "error", errMsg)
					tunFail++
					setStep(stepKey, "failed", errMsg)
					warnErrs = append(warnErrs, fmt.Sprintf("Tunnel %s: %s", tu.Name, errMsg))
				} else {
					_ = h.store.UpdateTunnelStatus(tu.ID, "active", "")
					h.clearTunnelRuntimeState(tu.ID, false)
					h.resetSmartFailoverStreak(tu.ID, iranSrv.ID, forSrv.ID, tu.Name)
					tunDone++
					setStep(stepKey, "done", fmt.Sprintf("%s ⇄ %s", iranSrv.Host, forSrv.Host))
				}
			}

			updJob(func(j *ServerReplaceJob) {
				j.TunnelsRebuilt = tunDone
				if g := findReplaceGroup(j, "tunnels"); g != nil {
					g.DoneCount = tunDone
					g.FailCount = tunFail
					g.Percent = int(math.Round(float64(idx+1) / float64(tunTotal) * 100.0))
					g.Summary = fmt.Sprintf("%d / %d rebuilt", tunDone, tunTotal)
					g.SummaryFa = fmt.Sprintf("%d از %d تانل", tunDone, tunTotal)
				}
			})
		}
		setGroup("tunnels", func(g *ServerReplaceGroup) {
			g.Percent = 100
			g.DoneCount = tunDone
			g.FailCount = tunFail
			if tunFail > 0 && tunDone == 0 {
				g.State = "failed"
			} else {
				g.State = "done"
			}
			if tunFail > 0 {
				g.Summary = fmt.Sprintf("%d rebuilt • %d failed", tunDone, tunFail)
				g.SummaryFa = fmt.Sprintf("%d ساخته شد • %d خطا", tunDone, tunFail)
			} else {
				g.Summary = fmt.Sprintf("%d / %d rebuilt", tunDone, tunTotal)
				g.SummaryFa = fmt.Sprintf("%d از %d ساخته شد", tunDone, tunTotal)
			}
		})
	}

	if !rebuildTunnels && !deleteTunnels && hostChanged {
		if allTuns, terr := h.store.ListTunnels(); terr == nil {
			var owg sync.WaitGroup
			for _, tu := range allTuns {
				if tu.Status == "deleted" || (tu.IranServerID != id && tu.ForeignServerID != id) {
					continue
				}
				tid := tu.ID
				irID, frID, tnm := tu.IranServerID, tu.ForeignServerID, tu.Name
				h.resetSmartFailoverStreak(tid, irID, frID, tnm)
				owg.Add(1)
				go func() {
					defer owg.Done()
					h.cleanupTunnelOnServers(tid, 8*time.Second, &oldSrvCopy)
				}()
			}
			owg.Wait()
		}
	}

	log.Printf("server #%d replaced (%s -> %s): engines=%d/%d(skip=%d) domains=%d/%d tunnels=%d/%d",
		id, oldSrv.Host, req.Host, job.EnginesUpdated, job.EnginesTotal, job.EnginesSkipped, job.DomainsUpdated, job.DomainsTotal, job.TunnelsRebuilt, job.TunnelsTotal)

	errSummary := strings.Join(warnErrs, " | ")
	updJob(func(j *ServerReplaceJob) {
		j.Running = false
		j.Done = true
		j.OK = (len(warnErrs) == 0)
		j.Percent = 100
		j.Error = errSummary
		if len(warnErrs) == 0 {
			j.Stage = "Completed"
			j.StageFa = "تموم شد"
		} else {
			j.Stage = fmt.Sprintf("Completed with %d warning(s)", len(warnErrs))
			j.StageFa = fmt.Sprintf("تموم شد (با %d هشدار)", len(warnErrs))
		}
	})
}

// replaceIPInCSV replaces only the old server IPv4 inside a single or comma-separated A record content,
// preserving any additional IPs configured on multi-IP records (e.g. ArvanCloud round-robin A records).
func replaceIPInCSV(content, oldHost, oldIPv4, newIPv4 string) string {
	newIPv4 = strings.TrimSpace(newIPv4)
	if newIPv4 == "" {
		return strings.TrimSpace(content)
	}
	parts := strings.Split(content, ",")
	if len(parts) <= 1 {
		return newIPv4
	}
	oldSet := map[string]bool{}
	for _, cand := range []string{oldHost, oldIPv4} {
		c := strings.ToLower(strings.TrimSpace(cand))
		if c != "" && c != "n/a" && !strings.Contains(c, ":") {
			oldSet[c] = true
		}
	}
	seen := map[string]bool{}
	var out []string
	replaced := false
	for _, p := range parts {
		ip := strings.TrimSpace(p)
		if ip == "" {
			continue
		}
		if oldSet[strings.ToLower(ip)] {
			ip = newIPv4
			replaced = true
		}
		if !seen[strings.ToLower(ip)] {
			seen[strings.ToLower(ip)] = true
			out = append(out, ip)
		}
	}
	if !replaced {
		return newIPv4
	}
	return strings.Join(out, ",")
}
