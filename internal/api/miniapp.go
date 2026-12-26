package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/htzserv/MControl/internal/version"
)

type tgMiniAppUser struct {
	ID        int64  `json:"id"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
	Username  string `json:"username"`
}

func unwrapTGInitData(rawInitData string) string {
	rawInitData = strings.TrimSpace(rawInitData)
	rawInitData = strings.TrimPrefix(rawInitData, "#")
	rawInitData = strings.TrimPrefix(rawInitData, "?")
	if rawInitData == "" {
		return ""
	}
	if strings.Contains(rawInitData, "tgWebAppData=") {
		for _, part := range strings.Split(rawInitData, "&") {
			if strings.HasPrefix(part, "tgWebAppData=") {
				val := strings.TrimPrefix(part, "tgWebAppData=")
				if dec, err := url.QueryUnescape(val); err == nil && dec != "" {
					return strings.TrimSpace(dec)
				}
				if dec, err := url.PathUnescape(val); err == nil && dec != "" {
					return strings.TrimSpace(dec)
				}
				return strings.TrimSpace(val)
			}
		}
	}
	return rawInitData
}

func parseInitDataPairs(raw string, usePathUnescape bool) (map[string]string, bool) {
	out := map[string]string{}
	for _, part := range strings.Split(raw, "&") {
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		var dk, dv string
		var err1, err2 error
		if usePathUnescape {
			dk, err1 = url.PathUnescape(k)
			dv, err2 = url.PathUnescape(v)
		} else {
			dk, err1 = url.QueryUnescape(k)
			dv, err2 = url.QueryUnescape(v)
		}
		if err1 != nil {
			dk = k
		}
		if err2 != nil {
			dv = v
		}
		out[dk] = dv
	}
	return out, len(out) > 0
}

// verifyTelegramInitData validates Telegram WebApp initData using HMAC-SHA256
// without failing on minor VPS clock drift or URL '+' decoding differences.
func verifyTelegramInitData(rawInitData, botToken string) (*tgMiniAppUser, bool) {
	raw := unwrapTGInitData(rawInitData)
	botToken = strings.TrimSpace(botToken)
	if raw == "" || botToken == "" {
		return nil, false
	}

	secretMAC := hmac.New(sha256.New, []byte("WebAppData"))
	secretMAC.Write([]byte(botToken))
	secretKey := secretMAC.Sum(nil)

	for _, pathMode := range []bool{false, true} {
		pairs, ok := parseInitDataPairs(raw, pathMode)
		if !ok {
			continue
		}
		gotHash := strings.ToLower(strings.TrimSpace(pairs["hash"]))
		if gotHash == "" {
			continue
		}
		if adStr := strings.TrimSpace(pairs["auth_date"]); adStr != "" {
			if ad, perr := strconv.ParseInt(adStr, 10, 64); perr == nil && ad > 0 {
				now := time.Now().Unix()
				if ad > now+600 || now-ad > 72*3600 {
					continue
				}
			}
		}
		keys := make([]string, 0, len(pairs))
		for k := range pairs {
			if k == "hash" {
				continue
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		lines := make([]string, 0, len(keys))
		for _, k := range keys {
			lines = append(lines, k+"="+pairs[k])
		}
		dataCheckString := strings.Join(lines, "\n")

		checkMAC := hmac.New(sha256.New, secretKey)
		checkMAC.Write([]byte(dataCheckString))
		wantHash := hex.EncodeToString(checkMAC.Sum(nil))
		if !hmac.Equal([]byte(wantHash), []byte(gotHash)) {
			continue
		}
		userRaw := strings.TrimSpace(pairs["user"])
		if userRaw == "" {
			continue
		}
		var u tgMiniAppUser
		if json.Unmarshal([]byte(userRaw), &u) == nil && u.ID > 0 {
			return &u, true
		}
	}
	return nil, false
}

// resolveMiniAppBaseURL returns the clean HTTPS Mini App URL (without launch token).
// Uses cfg.MiniAppURL if configured; otherwise derives from listen_domain + panel_port + web_path.
func (h *Handler) resolveMiniAppBaseURL(cfg telegramConfig) string {
	raw := strings.TrimSpace(cfg.MiniAppURL)
	if raw != "" {
		if !strings.HasPrefix(strings.ToLower(raw), "https://") {
			return ""
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return ""
		}
		p := strings.TrimRight(u.Path, "/")
		if !strings.HasSuffix(p, "/miniapp") && !strings.HasSuffix(p, "/app") {
			p += "/miniapp"
		}
		u.Path = p
		u.RawQuery = ""
		u.Fragment = ""
		return u.String()
	}

	dom, _ := h.store.GetDomainConfig()
	dom = strings.TrimSpace(dom)
	if dom == "" {
		return ""
	}
	setupDone, webPath, port := h.store.GetPanelConfig(h.currentPort)
	hostPort := dom
	if port != "" && port != "443" && port != "80" {
		hostPort = dom + ":" + port
	}
	basePath := "/miniapp"
	if setupDone && webPath != "" {
		basePath = "/" + strings.Trim(webPath, "/") + "/miniapp"
	}
	return "https://" + hostPort + basePath
}

// resolveMiniAppURL returns the HTTPS Mini App URL, optionally with a per-admin signed launch token (?k=...).
func (h *Handler) resolveMiniAppURL(cfg telegramConfig, chatID int64) string {
	base := h.resolveMiniAppBaseURL(cfg)
	if base == "" {
		return ""
	}
	if chatID != 0 && cfg.Enabled && parseAdminIDs(cfg.AdminIDs)[chatID] {
		tok := h.makeToken("tg:" + strconv.FormatInt(chatID, 10))
		if tok != "" {
			return base + "?k=" + url.QueryEscape(tok)
		}
	}
	return base
}

// tgSyncChatMenuButton updates Telegram's native WebApp Menu Button next to the chat input.
func (h *Handler) tgSyncChatMenuButton(token string, cfg telegramConfig) {
	if strings.TrimSpace(token) == "" {
		return
	}
	baseURL := h.resolveMiniAppBaseURL(cfg)
	if baseURL != "" {
		_, _, _ = h.tgAPIJSON(token, "setChatMenuButton", map[string]any{
			"menu_button": map[string]any{
				"type":    "web_app",
				"text":    tgT(cfg, "مینی‌اپ", "MControl"),
				"web_app": map[string]string{"url": baseURL},
			},
		}, 10*time.Second)
	} else {
		_, _, _ = h.tgAPIJSON(token, "setChatMenuButton", map[string]any{
			"menu_button": map[string]any{"type": "commands"},
		}, 10*time.Second)
	}
}

// handleMiniAppAuth authenticates the MControl Telegram Admin Mini App via:
// 1) Server-signed launch token (?k=...) generated by the bot for whitelisted admins, or
// 2) Cryptographically verified Telegram WebApp initData HMAC-SHA256.
func (h *Handler) handleMiniAppAuth(w http.ResponseWriter, r *http.Request) {
	if !h.store.IsSetupDone() {
		fail(w, http.StatusForbidden, "initial setup required")
		return
	}
	ip := clientIP(r)
	if d := h.limiter.wait(ip); d > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(d.Seconds())+1))
		fail(w, http.StatusTooManyRequests, "too many attempts, retry in "+d.Round(time.Second).String())
		return
	}
	var req struct {
		InitData    string `json:"init_data"`
		LaunchToken string `json:"launch_token"`
	}
	if !readJSON(w, r, &req) {
		return
	}

	cfg := h.loadTelegramCfg()
	if !cfg.Enabled || strings.TrimSpace(cfg.BotToken) == "" {
		fail(w, http.StatusForbidden, "ربات تلگرام در پنل MControl غیرفعال است.")
		return
	}
	admins := parseAdminIDs(cfg.AdminIDs)
	st := h.store.GetSettings()
	panelName := strings.TrimSpace(st.PanelName)
	if panelName == "" {
		panelName = "MControl"
	}
	h.tg().mu.Lock()
	botUser := h.tg().botUsername
	h.tg().mu.Unlock()

	// 1. Fast path: server-signed launch token (?k=...)
	if lk := strings.TrimSpace(req.LaunchToken); lk != "" {
		if uName, ok := h.verifyToken(lk); ok && strings.HasPrefix(uName, "tg:") {
			tgID, _ := strconv.ParseInt(strings.TrimPrefix(uName, "tg:"), 10, 64)
			if admins[tgID] {
				h.limiter.ok(ip)
				writeJSON(w, http.StatusOK, map[string]any{
					"ok":           true,
					"token":        lk,
					"tg_id":        tgID,
					"admin_name":   "Admin",
					"panel_name":   panelName,
					"bot_username": botUser,
					"version":      version.Current,
					"expires_in":   int(tokenTTL.Seconds()),
				})
				return
			}
		}
	}

	// 2. Cryptographic Telegram WebApp initData HMAC-SHA256 verification
	tgUser, ok := verifyTelegramInitData(req.InitData, cfg.BotToken)
	if !ok || tgUser == nil {
		h.limiter.fail(ip)
		log.Printf("[miniapp] rejected unverified initData (has_init=%v)", strings.TrimSpace(req.InitData) != "")
		fail(w, http.StatusUnauthorized, "تایید امضای تلگرام ناموفق بود؛ یک‌بار /start را در ربات بزنید و دوباره مینی‌اپ را باز کنید.")
		return
	}
	if !admins[tgUser.ID] {
		h.limiter.fail(ip)
		fail(w, http.StatusForbidden, "دسترسی غیرمجاز — این مینی‌اپ فقط مخصوص ادمین‌های ثبت‌شده MControl است.")
		return
	}

	h.limiter.ok(ip)
	principal := "tg:" + strconv.FormatInt(tgUser.ID, 10)
	tok := h.makeToken(principal)
	adminName := strings.TrimSpace(tgUser.FirstName)
	if adminName == "" {
		adminName = tgUser.Username
	}
	if adminName == "" {
		adminName = "Admin"
	}
	h.logAudit(principal, "POST", "/api/miniapp/auth", "telegram miniapp login")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"token":        tok,
		"tg_id":        tgUser.ID,
		"admin_name":   adminName,
		"panel_name":   panelName,
		"bot_username": botUser,
		"version":      version.Current,
		"expires_in":   int(tokenTTL.Seconds()),
	})
}
