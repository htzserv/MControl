package api

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/htzserv/MControl/internal/db"
	"github.com/htzserv/MControl/internal/license"
	"github.com/htzserv/MControl/internal/updater"
	"github.com/htzserv/MControl/internal/version"
)

func (h *Handler) collectLicenseTelemetry() license.Telemetry {
	host, _ := os.Hostname()
	srvs, _ := h.store.ListServers()
	tuns, _ := h.store.ListTunnels()
	mons, _ := h.store.ListMonitors()
	return license.Telemetry{
		Version:       version.Current,
		Hostname:      host,
		PanelName:     h.store.GetSettings().PanelName,
		ServersCount:  len(srvs),
		TunnelsCount:  len(tuns),
		MonitorsCount: len(mons),
		SocksProxy:    h.githubSocksProxy(),
	}
}

func (h *Handler) IsLicenseLocked() (bool, string) {
	if h.lic == nil {
		return false, ""
	}
	return h.lic.IsLocked()
}

func (h *Handler) isLicenseTunnelsCut() bool {
	if h.lic == nil {
		return false
	}
	return h.lic.IsTunnelsCut()
}

func (h *Handler) applyRemoteTunnelsCut(cut bool) {
	tuns, _ := h.store.ListTunnels()
	if cut {
		var activeIDs []int64
		srvUnits := map[int64][]string{}
		for _, t := range tuns {
			if t.Status == "active" {
				activeIDs = append(activeIDs, t.ID)
				u := fmt.Sprintf("mcontrol-tun-%d.service", t.ID)
				if t.IranServerID > 0 {
					srvUnits[t.IranServerID] = append(srvUnits[t.IranServerID], u)
				}
				if t.ForeignServerID > 0 {
					srvUnits[t.ForeignServerID] = append(srvUnits[t.ForeignServerID], u)
				}
			}
		}
		if len(activeIDs) > 0 {
			if raw, err := json.Marshal(activeIDs); err == nil {
				_ = h.store.SetSetting("license_cut_active_tuns", string(raw))
			}
		}
		var wg sync.WaitGroup
		sem := make(chan struct{}, 6)
		for sid, units := range srvUnits {
			srvFull, err := h.store.GetServerWithSecret(sid)
			if err != nil {
				continue
			}
			stopCmd := fmt.Sprintf(`for u in %s; do [ -f "/etc/systemd/system/$u" ] && systemctl stop "$u" >/dev/null 2>&1 || true; done`, strings.Join(units, " "))
			wg.Add(1)
			sem <- struct{}{}
			go func(sv *db.Server, c string) {
				defer wg.Done()
				defer func() { <-sem }()
				_ = h.runOnServer(sv, c, 20*time.Second)
			}(srvFull, stopCmd)
		}
		wg.Wait()
		for _, tid := range activeIDs {
			_ = h.store.UpdateTunnelStatus(tid, "stopped", "Cut by license administrator")
		}
		log.Printf("[license] remote CUT TUNNELS executed across %d server(s) (%d active tunnel(s) halted)", len(srvUnits), len(activeIDs))
		return
	}

	var restoreIDs []int64
	if raw := strings.TrimSpace(h.store.GetSetting("license_cut_active_tuns")); raw != "" {
		_ = json.Unmarshal([]byte(raw), &restoreIDs)
	}
	_ = h.store.SetSetting("license_cut_active_tuns", "")
	if len(restoreIDs) == 0 {
		return
	}
	restoreSet := map[int64]bool{}
	for _, id := range restoreIDs {
		restoreSet[id] = true
	}
	srvUnits := map[int64][]string{}
	for _, t := range tuns {
		if !restoreSet[t.ID] {
			continue
		}
		u := fmt.Sprintf("mcontrol-tun-%d.service", t.ID)
		if t.IranServerID > 0 {
			srvUnits[t.IranServerID] = append(srvUnits[t.IranServerID], u)
		}
		if t.ForeignServerID > 0 {
			srvUnits[t.ForeignServerID] = append(srvUnits[t.ForeignServerID], u)
		}
	}
	var wg sync.WaitGroup
	for sid, units := range srvUnits {
		srvFull, err := h.store.GetServerWithSecret(sid)
		if err != nil {
			continue
		}
		cmd := fmt.Sprintf("for u in %s; do [ -f \"/etc/systemd/system/$u\" ] && systemctl start \"$u\" >/dev/null 2>&1 || true; done", strings.Join(units, " "))
		wg.Add(1)
		go func(sv *db.Server, c string) {
			defer wg.Done()
			_ = h.runOnServer(sv, c, 25*time.Second)
		}(srvFull, cmd)
	}
	wg.Wait()
	for _, tid := range restoreIDs {
		_ = h.store.UpdateTunnelStatus(tid, "active", "")
	}
	log.Printf("[license] remote RESTORE TUNNELS executed for %d tunnel(s)", len(restoreIDs))
}

func (h *Handler) pausedExcessTunnelIDs() []int64 {
	var ids []int64
	if raw := strings.TrimSpace(h.store.GetSetting("license_grace_paused_tuns")); raw != "" {
		_ = json.Unmarshal([]byte(raw), &ids)
	}
	return ids
}

func (h *Handler) savePausedExcessTunnelIDs(ids []int64) {
	if len(ids) == 0 {
		_ = h.store.SetSetting("license_grace_paused_tuns", "")
		return
	}
	if raw, err := json.Marshal(ids); err == nil {
		_ = h.store.SetSetting("license_grace_paused_tuns", string(raw))
	}
}

func (h *Handler) licenseStatusView() license.StatusView {
	if h.lic == nil {
		return license.StatusView{Tier: "free", PlanName: "Free"}
	}
	sv := h.lic.Status()
	sv.PausedExcessTunnels = len(h.pausedExcessTunnelIDs())
	return sv
}

// reconcileLicenseTunnels enforces post-grace excess tunnel pausing and automatic renewal resumption:
//   - When on Free (after 1-hour grace ends) with MaxTunnels > 0: keeps the oldest MaxTunnels active
//     and auto-pauses excess active tunnels, storing their IDs in `license_grace_paused_tuns`.
//   - When renewed to Pro/Admin/Owner (or during Trial/Grace): auto-restarts all previously paused
//     excess tunnels seamlessly without manual intervention.
func (h *Handler) reconcileLicenseTunnels() {
	if h.lic == nil {
		return
	}
	h.licTunMu.Lock()
	defer h.licTunMu.Unlock()

	st := h.lic.Status()
	if st.TunnelsCut {
		return
	}

	tuns, err := h.store.ListTunnels()
	if err != nil {
		return
	}

	// Case 1: Active paid tier / trial / 1h grace -> auto-resume any previously paused excess tunnels
	if st.Tier == "pro" || st.Tier == "admin" || st.Tier == "owner" || st.Tier == "trial" || st.Tier == "grace" {
		if st.Tier == "pro" || st.Tier == "admin" || st.Tier == "owner" {
			if strings.TrimSpace(h.store.GetSetting("license_restore_grace_until")) != "" {
				_ = h.store.SetSetting("license_restore_grace_until", "")
			}
		}
		pausedIDs := h.pausedExcessTunnelIDs()
		if len(pausedIDs) == 0 {
			return
		}
		activeCnt := 0
		for _, t := range tuns {
			if t.Status == "active" {
				activeCnt++
			}
		}
		var toResume []int64
		var keepPaused []int64
		for _, pid := range pausedIDs {
			if st.MaxTunnels > 0 && activeCnt+len(toResume) >= st.MaxTunnels {
				keepPaused = append(keepPaused, pid)
				continue
			}
			toResume = append(toResume, pid)
		}
		if len(toResume) == 0 {
			return
		}
		resumeSet := map[int64]bool{}
		for _, id := range toResume {
			resumeSet[id] = true
		}
		srvUnits := map[int64][]string{}
		var actuallyFound []int64
		for _, t := range tuns {
			if !resumeSet[t.ID] {
				continue
			}
			actuallyFound = append(actuallyFound, t.ID)
			u := fmt.Sprintf("mcontrol-tun-%d.service", t.ID)
			if t.IranServerID > 0 {
				srvUnits[t.IranServerID] = append(srvUnits[t.IranServerID], u)
			}
			if t.ForeignServerID > 0 {
				srvUnits[t.ForeignServerID] = append(srvUnits[t.ForeignServerID], u)
			}
		}
		var wg sync.WaitGroup
		for sid, units := range srvUnits {
			srvFull, err := h.store.GetServerWithSecret(sid)
			if err != nil {
				continue
			}
			cmd := fmt.Sprintf(`for u in %s; do [ -f "/etc/systemd/system/$u" ] && systemctl start "$u" >/dev/null 2>&1 || true; done`, strings.Join(units, " "))
			wg.Add(1)
			go func(sv *db.Server, c string) {
				defer wg.Done()
				_ = h.runOnServer(sv, c, 25*time.Second)
			}(srvFull, cmd)
		}
		wg.Wait()
		for _, tid := range actuallyFound {
			_ = h.store.UpdateTunnelStatus(tid, "active", "")
		}
		h.savePausedExcessTunnelIDs(keepPaused)
		log.Printf("[license] auto-resumed %d previously paused excess tunnel(s) after renewal (tier=%s)", len(actuallyFound), st.Tier)
		return
	}

	// Case 2: Free tier (after 1-hour grace ended) with Enforced policy and MaxTunnels > 0 -> auto-pause excess active tunnels
	if st.Tier == "free" && st.Enforced && st.MaxTunnels > 0 {
		// Protect already-running production tunnels during the 24h post-restore migration window
		// so migrating to a new server never kills live traffic before the admin activates their license.
		if rawG := strings.TrimSpace(h.store.GetSetting("license_restore_grace_until")); rawG != "" {
			if gUntil, gerr := strconv.ParseInt(rawG, 10, 64); gerr == nil && time.Now().Unix() < gUntil {
				return
			}
		}
		var activeTuns []db.Tunnel
		for _, t := range tuns {
			if t.Status == "active" {
				activeTuns = append(activeTuns, t)
			}
		}
		if len(activeTuns) <= st.MaxTunnels {
			return
		}
		sort.Slice(activeTuns, func(i, j int) bool { return activeTuns[i].ID < activeTuns[j].ID })
		excess := activeTuns[st.MaxTunnels:]

		srvUnits := map[int64][]string{}
		var newlyPaused []int64
		for _, t := range excess {
			newlyPaused = append(newlyPaused, t.ID)
			u := fmt.Sprintf("mcontrol-tun-%d.service", t.ID)
			if t.IranServerID > 0 {
				srvUnits[t.IranServerID] = append(srvUnits[t.IranServerID], u)
			}
			if t.ForeignServerID > 0 {
				srvUnits[t.ForeignServerID] = append(srvUnits[t.ForeignServerID], u)
			}
		}
		var wg sync.WaitGroup
		for sid, units := range srvUnits {
			srvFull, err := h.store.GetServerWithSecret(sid)
			if err != nil {
				continue
			}
			cmd := fmt.Sprintf(`for u in %s; do [ -f "/etc/systemd/system/$u" ] && systemctl stop "$u" >/dev/null 2>&1 || true; done`, strings.Join(units, " "))
			wg.Add(1)
			go func(sv *db.Server, c string) {
				defer wg.Done()
				_ = h.runOnServer(sv, c, 25*time.Second)
			}(srvFull, cmd)
		}
		wg.Wait()

		seen := map[int64]bool{}
		var merged []int64
		for _, id := range h.pausedExcessTunnelIDs() {
			if !seen[id] {
				seen[id] = true
				merged = append(merged, id)
			}
		}
		for _, tid := range newlyPaused {
			_ = h.store.UpdateTunnelStatus(tid, "stopped", "Paused: license expired (excess tunnel — auto-resumes on renewal)")
			if !seen[tid] {
				seen[tid] = true
				merged = append(merged, tid)
			}
		}
		h.savePausedExcessTunnelIDs(merged)
		log.Printf("[license] auto-paused %d excess tunnel(s) after grace expiry (Free limit=%d)", len(newlyPaused), st.MaxTunnels)
	}
}

func (h *Handler) checkLicenseActiveTunnelQuota() error {
	if h.lic == nil {
		return nil
	}
	st := h.lic.Status()
	if !st.Enforced || st.MaxTunnels <= 0 {
		return nil
	}
	list, err := h.store.ListTunnels()
	if err != nil {
		return nil
	}
	activeCnt := 0
	for _, t := range list {
		if t.Status == "active" {
			activeCnt++
		}
	}
	if activeCnt >= st.MaxTunnels {
		return fmt.Errorf("active tunnel quota reached (%d/%d on %s plan) — renew license to auto-resume paused tunnels", activeCnt, st.MaxTunnels, st.PlanName)
	}
	return nil
}

func (h *Handler) StartLicenseDaemon() {
	if h.lic == nil {
		return
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[license-daemon] panic recovered: %v", r)
			}
		}()
		select {
		case <-h.stopCh:
			return
		case <-time.After(5 * time.Second):
		}
		for {
			if h.isStopped() {
				return
			}
			if h.lic.IsConfigured() {
				lp, cutChanged, err := h.lic.SyncNow(h.collectLicenseTelemetry())
				if err == nil && lp != nil {
					if cutChanged {
						h.applyRemoteTunnelsCut(lp.TunnelsCut)
					}
					h.maybeTriggerLicenseUpdate(lp)
				}
			}
			// Always reconcile excess tunnels (handles post-1h-grace pause & renewal auto-resume even offline)
			h.reconcileLicenseTunnels()
			select {
			case <-h.stopCh:
				return
			case <-time.After(60 * time.Second):
			}
		}
	}()
}

var (
	licUpdateMu      sync.Mutex
	licUpdateLastSig string
	licUpdateLastAt  time.Time
)

func (h *Handler) maybeTriggerLicenseUpdate(lp *license.LeasePayload) {
	if lp == nil || lp.UpdateCmd == nil || strings.TrimSpace(lp.UpdateCmd.Channel) == "" {
		return
	}
	cmd := *lp.UpdateCmd
	go h.triggerMControlSelfUpdate(cmd)
}

func (h *Handler) triggerMControlSelfUpdate(cmd license.UpdateCommand) {
	licUpdateMu.Lock()
	defer licUpdateMu.Unlock()

	if cmd.IssuedAt > 0 {
		lastStr := strings.TrimSpace(h.store.GetSetting("last_lic_update_issued_at"))
		if lastVal, err := strconv.ParseInt(lastStr, 10, 64); err == nil && lastVal >= cmd.IssuedAt {
			return
		}
	}

	st := h.store.GetSettings()
	ch := strings.ToLower(strings.TrimSpace(cmd.Channel))
	dlURL := strings.TrimSpace(cmd.DownloadURL)
	cmdSig := fmt.Sprintf("%s|%s|%s|%d", ch, dlURL, version.Current, st.InstalledBetaBuild)
	nowUnix := time.Now().Unix()

	// Guard against missing/rolling IssuedAt causing a tight self-update restart loop.
	if licUpdateLastSig == cmdSig && !licUpdateLastAt.IsZero() && time.Since(licUpdateLastAt) < 15*time.Minute {
		return
	}
	if prevSig := strings.TrimSpace(h.store.GetSetting("last_lic_update_sig")); prevSig == cmdSig {
		if prevAt, err := strconv.ParseInt(strings.TrimSpace(h.store.GetSetting("last_lic_update_at")), 10, 64); err == nil && nowUnix-prevAt < 900 {
			licUpdateLastSig = cmdSig
			licUpdateLastAt = time.Unix(prevAt, 0)
			return
		}
	}

	persistHandled := func() {
		licUpdateLastSig = cmdSig
		licUpdateLastAt = time.Now()
		_ = h.store.SetSetting("last_lic_update_sig", cmdSig)
		_ = h.store.SetSetting("last_lic_update_at", strconv.FormatInt(nowUnix, 10))
		if cmd.IssuedAt > 0 {
			_ = h.store.SetSetting("last_lic_update_issued_at", strconv.FormatInt(cmd.IssuedAt, 10))
		}
	}

	// Pre-flight version check before downloading ~18-35MB archives:
	// if this panel is already on the latest build for the requested channel, skip completely.
	if dlURL == "" {
		chk := updater.CheckAll(st.PanelGitHubURL, st.PanelMirrorURL, h.githubSocksProxy(), ch == "beta", st.InstalledBetaBuild)
		if ch == "beta" {
			hasBetaMeta := chk.Beta.Build > 0 || chk.BetaMirror.Build > 0
			if st.InstalledBetaBuild > 0 && hasBetaMeta && !chk.Beta.Available && !chk.BetaMirror.Available {
				persistHandled()
				log.Printf("[license-update] already on latest beta #%d — skipping remote self-update", st.InstalledBetaBuild)
				return
			}
		} else {
			hasStableMeta := strings.TrimSpace(chk.GitHub.Version) != "" || strings.TrimSpace(chk.Mirror.Version) != ""
			if st.InstalledBetaBuild == 0 && hasStableMeta && !chk.GitHub.Available && !chk.Mirror.Available {
				persistHandled()
				log.Printf("[license-update] already on latest stable v%s — skipping remote self-update", version.Current)
				return
			}
		}
	}

	onRestart := func() {
		time.Sleep(1500 * time.Millisecond)
		h.requestShutdown()
	}
	allowUnverified := st.AllowUnverified || cmd.Force

	// Record markers BEFORE launching async update so a fast shutdown cannot race with persistence.
	persistHandled()
	log.Printf("[license-update] triggered remote self-update (channel=%s force=%v url=%q)", ch, cmd.Force, dlURL)
	var err error
	if dlURL != "" {
		err = updater.StartDirectURLUpdate(dlURL, h.githubSocksProxy(), allowUnverified, onRestart)
	} else {
		source := "github"
		if ch == "beta" {
			source = "beta"
		}
		err = updater.StartRemoteUpdate(source, st.PanelGitHubURL, st.PanelMirrorURL, h.githubSocksProxy(), allowUnverified, func(build int) {
			_ = h.store.SetInstalledBetaBuild(build)
			if build > 0 {
				_ = h.store.SetSetting("beta_builds", "1")
			} else {
				_ = h.store.SetSetting("beta_builds", "0")
			}
		}, onRestart)
	}
	if err != nil {
		log.Printf("[license-update] self-update failed to start: %v", err)
		return
	}
}

func (h *Handler) checkLicenseQuota(kind string) error {
	if h.lic == nil {
		return nil
	}
	var count int
	switch kind {
	case "servers":
		if list, err := h.store.ListServers(); err == nil {
			count = len(list)
		}
	case "tunnels":
		if list, err := h.store.ListTunnels(); err == nil {
			count = len(list)
		}
	case "monitors":
		if list, err := h.store.ListMonitors(); err == nil {
			count = len(list)
		}
	}
	return h.lic.CheckQuota(kind, count)
}

func (h *Handler) checkLicenseFeature(feat string) error {
	if h.lic == nil {
		return nil
	}
	return h.lic.CheckFeature(feat)
}

func (h *Handler) handleLicenseStatus(w http.ResponseWriter, r *http.Request) {
	if h.lic == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "license": license.StatusView{Tier: "free", PlanName: "Free"}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "license": h.licenseStatusView()})
}

func (h *Handler) handleLicenseActivate(w http.ResponseWriter, r *http.Request) {
	if h.lic == nil {
		fail(w, http.StatusInternalServerError, "license client unavailable")
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	lp, cutChanged, err := h.lic.ActivateAndSync(strings.TrimSpace(req.Token), h.collectLicenseTelemetry())
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      false,
			"error":   err.Error(),
			"license": h.licenseStatusView(),
		})
		return
	}
	if lp != nil && cutChanged {
		go h.applyRemoteTunnelsCut(lp.TunnelsCut)
	}
	h.maybeTriggerLicenseUpdate(lp)
	go h.reconcileLicenseTunnels()
	msg := "Stealth license channel synced!"
	if lp != nil && (lp.Tier == "pro" || lp.Tier == "admin" || lp.Tier == "owner") {
		msg = fmt.Sprintf("License activated: %s (%s)", lp.CustomerName, lp.PlanName)
	}
	h.logAudit(r.Header.Get("X-MC-User"), "POST", r.URL.Path, msg)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": msg,
		"license": h.licenseStatusView(),
	})
}

func (h *Handler) handleLicenseSync(w http.ResponseWriter, r *http.Request) {
	if h.lic == nil || !h.lic.IsConfigured() {
		fail(w, http.StatusBadRequest, "enter your authentication token first")
		return
	}
	lp, cutChanged, err := h.lic.SyncNow(h.collectLicenseTelemetry())
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      false,
			"error":   "Sync unreachable (last verified state preserved)",
			"license": h.licenseStatusView(),
		})
		return
	}
	if lp != nil && cutChanged {
		go h.applyRemoteTunnelsCut(lp.TunnelsCut)
	}
	h.maybeTriggerLicenseUpdate(lp)
	go h.reconcileLicenseTunnels()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "License synced cleanly!",
		"license": h.licenseStatusView(),
	})
}

func (h *Handler) handleLicenseClear(w http.ResponseWriter, r *http.Request) {
	if h.lic == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	if locked, _ := h.lic.IsLocked(); locked || h.lic.IsTunnelsCut() {
		fail(w, http.StatusForbidden, "cannot remove authentication token while panel is locked or tunnels are cut; enter a valid renewal token instead")
		return
	}
	_ = h.lic.ClearToken()
	if h.lic.IsConfigured() {
		_, _, _ = h.lic.SyncNow(h.collectLicenseTelemetry())
	}
	h.logAudit(r.Header.Get("X-MC-User"), "POST", r.URL.Path, "Cleared license token")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "Authentication token removed.",
		"license": h.licenseStatusView(),
	})
}

func (h *Handler) handleLicenseOwnerRPC(w http.ResponseWriter, r *http.Request) {
	if h.lic == nil || !h.lic.IsOwnerPanelAllowed() {
		fail(w, http.StatusForbidden, "owner license control panel is not enabled for this server")
		return
	}
	var req struct {
		Action string          `json:"action"`
		Data   json.RawMessage `json:"data"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Action) == "" {
		fail(w, http.StatusBadRequest, "rpc action is required")
		return
	}
	resp, err := h.lic.OwnerRPC(req.Action, req.Data, h.githubSocksProxy())
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}
