package api

import (
	"fmt"
	"log"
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
	Kind    string `json:"kind"` // server | domain | tunnel
	Title   string `json:"title"`
	TitleFa string `json:"title_fa"`
	State   string `json:"state"` // pending | running | done | failed | skipped
	Detail  string `json:"detail,omitempty"`
}

type ServerReplaceJob struct {
	ServerID       int64               `json:"server_id"`
	ServerName     string              `json:"server_name"`
	OldHost        string              `json:"old_host"`
	NewHost        string              `json:"new_host"`
	Running        bool                `json:"running"`
	Done           bool                `json:"done"`
	OK             bool                `json:"ok"`
	Percent        int                 `json:"percent"`
	Stage          string              `json:"stage"`
	StageFa        string              `json:"stage_fa"`
	Steps          []ServerReplaceStep `json:"steps"`
	TunnelsRebuilt int                 `json:"tunnels_rebuilt"`
	TunnelsTotal   int                 `json:"tunnels_total"`
	DomainsUpdated int                 `json:"domains_updated"`
	DomainsTotal   int                 `json:"domains_total"`
	Error          string              `json:"error,omitempty"`
	StartedAt      int64               `json:"started_at"`
	UpdatedAt      int64               `json:"updated_at"`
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
	cp.Steps = append([]ServerReplaceStep(nil), src.Steps...)
	return &cp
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

	// Inspect all non-deleted tunnels attached to this server to determine which engine(s) are ACTUALLY needed in Stage 1
	var linkedTuns []db.Tunnel
	neededEngSet := map[string]bool{}
	var neededEngines []string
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
					switch engLow {
					case "mpulse", "backhaul", "rathole", "gost", "paqet", "wattun", "eztunnel":
						if !neededEngSet[engLow] {
							neededEngSet[engLow] = true
							neededEngines = append(neededEngines, engLow)
						}
					case "gre", "ip6gre", "ipip", "vxlan", "wireguard":
						needKernel = true
						if strings.EqualFold(strings.TrimSpace(tu.Forwarder), "realm") && !neededEngSet["realm"] {
							neededEngSet["realm"] = true
							neededEngines = append(neededEngines, "realm")
						}
					}
				}
			}
		}
	}

	coresTitleEn := "Stage 1: Required tunnel engine(s) — rest in background"
	coresTitleFa := "مرحله ۱: نصب موتور(های) مورد نیاز تانل — بقیه در پس‌زمینه"
	if len(neededEngines) > 0 {
		upperList := make([]string, len(neededEngines))
		for i, k := range neededEngines {
			upperList[i] = strings.ToUpper(k)
		}
		joined := strings.Join(upperList, ", ")
		coresTitleEn = fmt.Sprintf("Stage 1: Install needed engine (%s) — rest in background", joined)
		coresTitleFa = fmt.Sprintf("مرحله ۱: نصب سریع موتور مورد نیاز (%s) — بقیه در پس‌زمینه", joined)
	} else if needKernel {
		coresTitleEn = "Stage 1: Enable kernel tunnel modules — rest in background"
		coresTitleFa = "مرحله ۱: فعال‌سازی ماژول‌های کرنل — بقیه در پس‌زمینه"
	}

	steps := []ServerReplaceStep{
		{
			Key:     "srv_update",
			Kind:    "server",
			Title:   fmt.Sprintf("Update server IP (%s -> %s) & verify SSH", oldSrv.Host, req.Host),
			TitleFa: fmt.Sprintf("بروزرسانی آی‌پی سرور (%s ➔ %s) و تست اتصال SSH", oldSrv.Host, req.Host),
			State:   "running",
		},
		{
			Key:     "srv_peer",
			Kind:    "server",
			Title:   "Install & pair MControl Peer Agent on server",
			TitleFa: "نصب و اتصال خودکار MControl Peer Agent روی سرور جدید",
			State:   "pending",
		},
		{
			Key:     "srv_cores",
			Kind:    "server",
			Title:   coresTitleEn,
			TitleFa: coresTitleFa,
			State:   "pending",
		},
	}
	sbPushes := h.existingStorageBoxPushes(id)
	if len(sbPushes) > 0 && oldSrv.Host != req.Host {
		nItems := 0
		for _, p := range sbPushes {
			nItems += len(p.Files)
		}
		steps = append(steps, ServerReplaceStep{
			Key:     "srv_files",
			Kind:    "server",
			Title:   fmt.Sprintf("Copy %d Storage Box item(s) previously pushed to this server", nItems),
			TitleFa: fmt.Sprintf("کپی %d فایل/پوشه‌ی Storage Box که قبلاً به این سرور داده شده بود", nItems),
			State:   "pending",
		})
	}
	if req.UpdateDomains {
		if len(matchedRecs) == 0 {
			steps = append(steps, ServerReplaceStep{
				Key:     "dom_none",
				Kind:    "domain",
				Title:   "Cloudflare / ArvanCloud domains (no matching records)",
				TitleFa: "دامنه‌های Cloudflare / ArvanCloud (رکورد مرتبطی یافت نشد)",
				State:   "pending",
			})
		} else {
			for _, rec := range matchedRecs {
				steps = append(steps, ServerReplaceStep{
					Key:     "dom_" + rec.ID,
					Kind:    "domain",
					Title:   fmt.Sprintf("Update DNS %s (%s)", rec.Name, rec.Type),
					TitleFa: fmt.Sprintf("جایگزینی آی‌پی در دامنه %s (%s)", rec.Name, rec.Type),
					State:   "pending",
				})
			}
		}
	}
	if req.RebuildTunnels || req.DeleteTunnels {
		if len(linkedTuns) == 0 {
			steps = append(steps, ServerReplaceStep{
				Key:     "tun_none",
				Kind:    "tunnel",
				Title:   "Linked tunnels (no tunnels attached to this server)",
				TitleFa: "تانل‌های سرور (تانلی روی این سرور ثبت نشده است)",
				State:   "pending",
			})
		} else if req.DeleteTunnels && !req.RebuildTunnels {
			for _, tu := range linkedTuns {
				steps = append(steps, ServerReplaceStep{
					Key:     fmt.Sprintf("tun_%d", tu.ID),
					Kind:    "tunnel",
					Title:   fmt.Sprintf("Delete tunnel %s (%s)", tu.Name, strings.ToUpper(tu.Engine)),
					TitleFa: fmt.Sprintf("حذف کامل تانل %s (%s)", tu.Name, strings.ToUpper(tu.Engine)),
					State:   "pending",
				})
			}
		} else {
			for _, tu := range linkedTuns {
				steps = append(steps, ServerReplaceStep{
					Key:     fmt.Sprintf("tun_%d", tu.ID),
					Kind:    "tunnel",
					Title:   fmt.Sprintf("Rebuild & deploy tunnel %s (%s)", tu.Name, strings.ToUpper(tu.Engine)),
					TitleFa: fmt.Sprintf("ساخت مجدد و راه‌اندازی تانل %s (%s)", tu.Name, strings.ToUpper(tu.Engine)),
					State:   "pending",
				})
			}
		}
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
		Percent:      8,
		Stage:        "Updating server IP & probing SSH...",
		StageFa:      "در حال ذخیره آی‌پی جدید و تست اتصال سرور...",
		Steps:        steps,
		TunnelsTotal: len(linkedTuns),
		DomainsTotal: len(matchedRecs),
		StartedAt:    now,
		UpdatedAt:    now,
	}
	h.srvReplaceJobs[id] = job
	snap := cloneServerReplaceJob(job)
	h.srvReplaceMu.Unlock()

	go h.executeServerReplaceLiveJob(id, oldSrv, req.serverReq, endpointChanged, neededEngines, needKernel, req.UpdateDomains, matchedRecs, req.RebuildTunnels, req.DeleteTunnels, linkedTuns, job)

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": snap})
}

func (h *Handler) executeServerReplaceLiveJob(
	id int64,
	oldSrv *db.Server,
	req serverReq,
	endpointChanged bool,
	neededEngines []string,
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

	// Step 1: Update server in DB, Geo lookup, reset stale Peer/TLS pin, probe new server
	oldSrvCopy := *oldSrv
	hostChanged := (oldSrv.Host != req.Host)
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
	if err := h.store.UpdateServer(id, req.Name, req.Role, req.Host, req.Port, req.Username, req.AuthType, req.Secret, endpointChanged, req.UseOutbound); err != nil {
		setStep("srv_update", "failed", err.Error())
		updJob(func(j *ServerReplaceJob) {
			j.Running = false
			j.Done = true
			j.OK = false
			j.Percent = 100
			j.Error = err.Error()
			j.Stage = "Failed to update server"
			j.StageFa = "خطا در ذخیره اطلاعات سرور"
		})
		return
	}
	if newGeo != nil {
		_ = h.store.SetGeo(id, newGeo.Country, newGeo.CountryCode, newGeo.Datacenter)
	}

	probeRes, probeErr := h.probeServerFresh(id)
	updatedSrv, _ := h.store.GetServerWithSecret(id)
	newV4 := strings.TrimSpace(req.Host)
	newV6 := ""
	if updatedSrv != nil {
		if isValidIPv4Addr(updatedSrv.IPv4) {
			newV4 = strings.TrimSpace(updatedSrv.IPv4)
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
			for i := range j.Steps {
				if j.Steps[i].Key != "srv_update" && j.Steps[i].State == "pending" {
					j.Steps[i].State = "skipped"
					j.Steps[i].Detail = "Stopped because server is unreachable"
				}
			}
			j.Running = false
			j.Done = true
			j.OK = false
			j.Percent = 100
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

	updJob(func(j *ServerReplaceJob) {
		j.Percent = 18
	})

	var warnErrs []string

	// Step 1b (ALWAYS FORCED): Install & pair MControl Peer Agent on the replaced server
	if updatedSrv != nil && updatedSrv.AuthMode == "peer" && !endpointChanged {
		setStep("srv_peer", "done", "Peer Agent already paired")
	} else {
		setStep("srv_peer", "running", "")
		updJob(func(j *ServerReplaceJob) {
			j.Percent = 22
			j.Stage = "Installing & pairing MControl Peer Agent..."
			j.StageFa = "در حال نصب و اتصال اجباری Peer Agent روی سرور جدید..."
		})
		if updatedSrv == nil {
			updatedSrv, _ = h.store.GetServerWithSecret(id)
		}
		if outPair, perr := h.pairServerInternal(updatedSrv); perr != nil {
			setStep("srv_peer", "failed", perr.Error())
			warnErrs = append(warnErrs, "Peer Agent: "+perr.Error())
		} else {
			portInfo := "Peer v4.1 paired"
			if outPair != nil && outPair.AgentPort > 0 {
				portInfo = fmt.Sprintf("Peer v4.1 paired (port %d)", outPair.AgentPort)
			}
			setStep("srv_peer", "done", portInfo)
			if freshSrv, ferr := h.store.GetServerWithSecret(id); ferr == nil && freshSrv != nil {
				updatedSrv = freshSrv
			}
		}
	}

	// Step 1b2: re-send Storage Box files that master previously pushed to this server
	if endpointChanged && updatedSrv != nil {
		if pushes := h.existingStorageBoxPushes(id); len(pushes) > 0 {
			setStep("srv_files", "running", "")
			updJob(func(j *ServerReplaceJob) {
				j.Stage = "Copying Storage Box files to the new server..."
				j.StageFa = "در حال کپی فایل‌های Storage Box روی سرور جدید..."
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
			} else {
				setStep("srv_files", "done", fmt.Sprintf("%d file(s) copied", copied))
			}
		} else {
			setStep("srv_files", "skipped", "No Storage Box files to copy")
		}
	} else {
		setStep("srv_files", "skipped", "")
	}

	// Step 1c (FAST STAGE 1): Install ONLY the engine(s) actively used on this server; queue remaining engines & prereqs in background!
	setStep("srv_cores", "running", "")
	if updatedSrv == nil {
		updatedSrv, _ = h.store.GetServerWithSecret(id)
	}
	stage1Installed := map[string]bool{}
	triggerBgStage2 := endpointChanged

	var missingNeeded []string
	if updatedSrv != nil && (len(neededEngines) > 0 || needKernel) {
		if endpointChanged {
			missingNeeded = append([]string(nil), neededEngines...)
		} else {
			latest := h.fetchManifestVersionsCached(false)
			bi := h.inspectOneServerBins(updatedSrv, latest)
			for _, ek := range neededEngines {
				if !bi.Checked || !bi.Installed[ek] {
					missingNeeded = append(missingNeeded, ek)
				} else {
					stage1Installed[ek] = true
				}
			}
			if !bi.Checked || len(bi.Missing) > 0 || bi.NeedsUpdate {
				triggerBgStage2 = true
			}
		}
	}

	if updatedSrv == nil {
		setStep("srv_cores", "skipped", "Server record unavailable")
	} else if len(missingNeeded) == 0 && !needKernel {
		if triggerBgStage2 {
			setStep("srv_cores", "done", "Ready — remaining engines & prerequisites queued in background")
		} else {
			setStep("srv_cores", "done", "Required tunnel engine(s) already installed")
		}
	} else {
		updJob(func(j *ServerReplaceJob) {
			j.Percent = 28
			j.Stage = "Stage 1: Installing required tunnel engine(s)..."
			j.StageFa = "مرحله ۱: نصب سریع موتور(های) مورد نیاز تانل..."
		})
		okCnt, failCnt, usedSrc, coreErr := h.ensureSpecificEnginesInstalled(updatedSrv, missingNeeded, needKernel, func(st, stFa string) {
			updJob(func(j *ServerReplaceJob) {
				j.Stage = st
				j.StageFa = stFa
			})
		})
		if coreErr != nil || okCnt == 0 {
			time.Sleep(1200 * time.Millisecond)
			okCnt, failCnt, usedSrc, coreErr = h.ensureSpecificEnginesInstalled(updatedSrv, missingNeeded, needKernel, func(st, stFa string) {
				updJob(func(j *ServerReplaceJob) {
					j.Stage = "Retry: " + st
					j.StageFa = "تلاش مجدد: " + stFa
				})
			})
		}
		h.invalidateServerBinCache(id)
		if coreErr != nil || okCnt == 0 {
			errMsg := "failed to install required engine(s)"
			if coreErr != nil {
				errMsg = coreErr.Error()
			}
			setStep("srv_cores", "failed", errMsg)
			warnErrs = append(warnErrs, "Stage 1 Engine: "+errMsg)
		} else {
			for _, ek := range missingNeeded {
				stage1Installed[ek] = true
			}
			det := fmt.Sprintf("Stage 1 ready (%s) — remaining engines & prereqs in background", usedSrc)
			if len(missingNeeded) > 0 {
				det = fmt.Sprintf("%d/%d needed engine(s) ready (%s) — rest in background", okCnt, okCnt+failCnt, usedSrc)
			}
			setStep("srv_cores", "done", det)
		}
	}

	updJob(func(j *ServerReplaceJob) {
		j.Percent = 40
	})

	// Step 2: Auto-replace IP in linked Cloudflare / ArvanCloud DNS records
	if updateDomains {
		if len(matchedRecs) == 0 {
			setStep("dom_none", "skipped", "No linked domains")
			updJob(func(j *ServerReplaceJob) { j.Percent = 55 })
		} else {
			cfg := h.loadCFConfig()
			needCFSync, needArvanSync := false, false
			domDone := 0
			for idx, rec := range matchedRecs {
				pct := 40 + int(float64(idx+1)/float64(len(matchedRecs))*15)
				stepKey := "dom_" + rec.ID
				setStep(stepKey, "running", "")
				updJob(func(j *ServerReplaceJob) {
					j.Stage = fmt.Sprintf("Updating DNS %s (%d/%d)...", rec.Name, idx+1, len(matchedRecs))
					j.StageFa = fmt.Sprintf("جایگزینی آی‌پی در دامنه %s (%d از %d)...", rec.Name, idx+1, len(matchedRecs))
				})

				if !strings.EqualFold(strings.TrimSpace(rec.Type), "A") {
					setStep(stepKey, "skipped", "Only primary A records are updated")
					updJob(func(j *ServerReplaceJob) { j.Percent = pct })
					continue
				}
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
					setStep(stepKey, "failed", dnsErr.Error())
					warnErrs = append(warnErrs, fmt.Sprintf("DNS %s: %v", rec.Name, dnsErr))
				} else {
					domDone++
					setStep(stepKey, "done", fmt.Sprintf("%s ➔ %s", rec.Content, targetContent))
				}
				updJob(func(j *ServerReplaceJob) {
					j.DomainsUpdated = domDone
					j.Percent = pct
				})
			}
			if needCFSync {
				_, _ = h.syncDNSProvider(cfg, "cloudflare")
			}
			if needArvanSync {
				_, _ = h.syncDNSProvider(cfg, "arvan")
			}
		}
	}

	// Step 3a: Delete all tunnels attached to this server (when user chooses "Delete Tunnels" on Reinstall)
	if deleteTunnels && !rebuildTunnels {
		if len(linkedTuns) == 0 {
			setStep("tun_none", "skipped", "No linked tunnels")
			updJob(func(j *ServerReplaceJob) { j.Percent = 96 })
		} else {
			delDone := 0
			for idx, tu := range linkedTuns {
				pct := 55 + int(float64(idx+1)/float64(len(linkedTuns))*41)
				stepKey := fmt.Sprintf("tun_%d", tu.ID)
				setStep(stepKey, "running", "")
				updJob(func(j *ServerReplaceJob) {
					j.Stage = fmt.Sprintf("Deleting tunnel %s (%d/%d)...", tu.Name, idx+1, len(linkedTuns))
					j.StageFa = fmt.Sprintf("در حال حذف تانل %s (%d از %d)...", tu.Name, idx+1, len(linkedTuns))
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
					j.Percent = pct
				})
			}
		}
	}

	// Step 3b: Rebuild & redeploy all tunnels attached to this server with the new IP
	if rebuildTunnels {
		if len(linkedTuns) == 0 {
			setStep("tun_none", "skipped", "No linked tunnels")
			updJob(func(j *ServerReplaceJob) { j.Percent = 96 })
		} else {
			tunDone := 0
			for idx, tu := range linkedTuns {
				pct := 55 + int(float64(idx+1)/float64(len(linkedTuns))*41)
				stepKey := fmt.Sprintf("tun_%d", tu.ID)
				setStep(stepKey, "running", "")
				updJob(func(j *ServerReplaceJob) {
					j.Stage = fmt.Sprintf("Rebuilding tunnel %s (%d/%d)...", tu.Name, idx+1, len(linkedTuns))
					j.StageFa = fmt.Sprintf("ساخت مجدد تانل %s (%d از %d)...", tu.Name, idx+1, len(linkedTuns))
				})

				iranSrv, errI := h.store.GetServerWithSecret(tu.IranServerID)
				forSrv, errF := h.store.GetServerWithSecret(tu.ForeignServerID)
				if errI != nil || errF != nil || iranSrv == nil || forSrv == nil {
					msg := "Iran or Foreign server missing"
					setStep(stepKey, "failed", msg)
					warnErrs = append(warnErrs, fmt.Sprintf("Tunnel %s: %s", tu.Name, msg))
					updJob(func(j *ServerReplaceJob) { j.Percent = pct })
					continue
				}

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
				if tu.Engine == "gost" || tu.Engine == "paqet" || (tu.Engine == "wattun" && !wattunIsReverse(&tu)) || (tu.Engine == "eztunnel" && eztunnelIsDirect(&tu)) || (tu.Engine == "mpulse" && mpulseIsDirect(&tu)) {
					resFor = h.runOnServer(forSrv, forCmd, 60*time.Second)
					if resFor.Err == nil {
						resIran = h.runOnServer(iranSrv, iranCmd, 60*time.Second)
					}
				} else if tu.Engine == "mpulse" || tu.Engine == "rathole" || tu.Engine == "backhaul" || (tu.Engine == "wattun" && wattunIsReverse(&tu)) || (tu.Engine == "eztunnel" && !eztunnelIsDirect(&tu)) {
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
					setStep(stepKey, "failed", errMsg)
					warnErrs = append(warnErrs, fmt.Sprintf("Tunnel %s: %s", tu.Name, errMsg))
				} else {
					_ = h.store.UpdateTunnelStatus(tu.ID, "active", "")
					h.clearTunnelRuntimeState(tu.ID, false)
					h.resetSmartFailoverStreak(tu.ID, iranSrv.ID, forSrv.ID, tu.Name)
					tunDone++
					setStep(stepKey, "done", fmt.Sprintf("%s ⇄ %s", iranSrv.Host, forSrv.Host))
				}
				updJob(func(j *ServerReplaceJob) {
					j.TunnelsRebuilt = tunDone
					j.Percent = pct
				})
			}
		}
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

	if triggerBgStage2 && updatedSrv != nil {
		h.startBackgroundServerRestSetup(updatedSrv, stage1Installed)
	}
	log.Printf("server #%d replaced (%s -> %s): tunnels=%d/%d domains=%d/%d (bg_stage2=%v)",
		id, oldSrv.Host, req.Host, job.TunnelsRebuilt, job.TunnelsTotal, job.DomainsUpdated, job.DomainsTotal, triggerBgStage2)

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
