package api

import (
	"crypto/tls"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/htzserv/MControl/internal/db"
	"github.com/htzserv/MControl/internal/sshclient"
	"github.com/htzserv/MControl/internal/updater"
)

type UptimeNotifyConfig struct {
	Enabled             bool   `json:"enabled"`
	BotToken            string `json:"bot_token"`
	ChatID              string `json:"chat_id"`
	TopicID             int64  `json:"topic_id"`
	NotifySSL           bool   `json:"notify_ssl"`
	SSLWarnDays         int    `json:"ssl_warn_days"`
	NotifyLatency       bool   `json:"notify_latency"`
	RepeatAlertMin      int    `json:"repeat_alert_min"` // 0 = off, else repeat DOWN Telegram alert every N minutes
	DailySummary        bool   `json:"daily_summary"`
	PublicStatusEnabled bool   `json:"public_status_enabled"`
	PublicStatusTitle   string `json:"public_status_title"`
	PublicStatusTheme   string `json:"public_status_theme"`
}

var (
	pingMsRe = regexp.MustCompile(`time[=<]\s*([0-9.]+)\s*ms`)
)

func (h *Handler) loadUptimeCfg() UptimeNotifyConfig {
	raw := h.store.GetSetting("uptime_notify_cfg_enc")
	cfg := UptimeNotifyConfig{
		NotifySSL:           true,
		SSLWarnDays:         7,
		NotifyLatency:       true,
		RepeatAlertMin:      5,
		PublicStatusEnabled: false,
		PublicStatusTitle:   "MControl Service Status",
	}
	if raw == "" {
		return cfg
	}
	plain, err := h.store.Decrypt(raw)
	if err != nil {
		return cfg
	}
	_ = json.Unmarshal([]byte(plain), &cfg)
	if !strings.Contains(plain, "repeat_alert_min") {
		cfg.RepeatAlertMin = 5
	}
	if cfg.RepeatAlertMin < 0 {
		cfg.RepeatAlertMin = 0
	} else if cfg.RepeatAlertMin > 1440 {
		cfg.RepeatAlertMin = 1440
	}
	if cfg.SSLWarnDays <= 0 {
		cfg.SSLWarnDays = 7
	}
	if strings.TrimSpace(cfg.PublicStatusTitle) == "" {
		cfg.PublicStatusTitle = "MControl Service Status"
	}
	if strings.TrimSpace(cfg.PublicStatusTheme) == "" {
		cfg.PublicStatusTheme = "mdesign-dark"
	}
	return cfg
}

func (h *Handler) saveUptimeCfg(cfg UptimeNotifyConfig) error {
	b, _ := json.Marshal(cfg)
	enc, err := h.store.Encrypt(string(b))
	if err != nil {
		return err
	}
	return h.store.SetSetting("uptime_notify_cfg_enc", enc)
}

func countryCodeToFlagEmoji(cc string) string {
	s := strings.ToUpper(strings.TrimSpace(cc))
	if len(s) != 2 || s[0] < 'A' || s[0] > 'Z' || s[1] < 'A' || s[1] > 'Z' {
		return ""
	}
	return string([]rune{rune(0x1F1E6 + int(s[0]-'A')), rune(0x1F1E6 + int(s[1]-'A'))})
}

func hasFlagEmoji(s string) bool {
	for _, r := range s {
		if r >= 0x1F1E6 && r <= 0x1F1FF {
			return true
		}
	}
	return false
}

var monCountryRules = []struct {
	cc string
	re *regexp.Regexp
}{
	{"US", regexp.MustCompile(`(?i)\b(usa|united states|america|us|new york|dallas|miami|ashburn|los angeles|chicago)\b|آمریکا|امریکا`)},
	{"DE", regexp.MustCompile(`(?i)\b(germany|german|ger|de|frankfurt|falkenstein|nuremberg|berlin)\b|آلمان|المان`)},
	{"NL", regexp.MustCompile(`(?i)\b(holland|netherlands|dutch|nl|amsterdam)\b|هلند`)},
	{"TR", regexp.MustCompile(`(?i)\b(turkey|turkiye|türkiye|turk|tr|istanbul|ankara)\b|ترکیه`)},
	{"SE", regexp.MustCompile(`(?i)\b(sweden|swe|se|stockholm)\b|سوئد`)},
	{"GB", regexp.MustCompile(`(?i)\b(uk|united kingdom|britain|england|london|gb)\b|انگلیس|بریتانیا`)},
	{"FR", regexp.MustCompile(`(?i)\b(france|french|paris|fr)\b|فرانسه`)},
	{"FI", regexp.MustCompile(`(?i)\b(finland|helsinki|fi)\b|فنلاند`)},
	{"AE", regexp.MustCompile(`(?i)\b(uae|dubai|emirates|ae)\b|امارات|دبی`)},
	{"RU", regexp.MustCompile(`(?i)\b(russia|moscow|ru)\b|روسیه`)},
	{"AT", regexp.MustCompile(`(?i)\b(austria|vienna|at)\b|اتریش`)},
	{"CH", regexp.MustCompile(`(?i)\b(switzerland|swiss|zurich|ch)\b|سوئیس|سوییس`)},
	{"PL", regexp.MustCompile(`(?i)\b(poland|warsaw|pl)\b|لهستان`)},
	{"CA", regexp.MustCompile(`(?i)\b(canada|toronto|montreal|ca)\b|کانادا`)},
	{"JP", regexp.MustCompile(`(?i)\b(japan|tokyo|jp)\b|ژاپن`)},
	{"SG", regexp.MustCompile(`(?i)\b(singapore|sg)\b|سنگاپور`)},
	{"IR", regexp.MustCompile(`(?i)\b(iran|tehran|ir)\b|ایران`)},
	{"IT", regexp.MustCompile(`(?i)\b(italy|milan|rome|it)\b|ایتالیا`)},
	{"ES", regexp.MustCompile(`(?i)\b(spain|madrid|es)\b|اسپانیا`)},
	{"RO", regexp.MustCompile(`(?i)\b(romania|bucharest|ro)\b|رومانی`)},
	{"BG", regexp.MustCompile(`(?i)\b(bulgaria|sofia|bg)\b|بلغارستان`)},
	{"NO", regexp.MustCompile(`(?i)\b(norway|oslo|no)\b|نروژ`)},
	{"DK", regexp.MustCompile(`(?i)\b(denmark|copenhagen|dk)\b|دانمارک`)},
	{"BE", regexp.MustCompile(`(?i)\b(belgium|brussels|be)\b|بلژیک`)},
	{"CZ", regexp.MustCompile(`(?i)\b(czech|prague|cz)\b|چک`)},
	{"HU", regexp.MustCompile(`(?i)\b(hungary|budapest|hu)\b|مجارستان`)},
	{"IE", regexp.MustCompile(`(?i)\b(ireland|dublin|ie)\b|ایرلند`)},
	{"UA", regexp.MustCompile(`(?i)\b(ukraine|kyiv|ua)\b|اوکراین`)},
	{"AM", regexp.MustCompile(`(?i)\b(armenia|yerevan|am)\b|ارمنستان`)},
	{"GE", regexp.MustCompile(`(?i)\b(georgia|tbilisi|ge)\b|گرجستان`)},
	{"IN", regexp.MustCompile(`(?i)\b(india|mumbai|in)\b|هند`)},
	{"HK", regexp.MustCompile(`(?i)\b(hong kong|hk)\b|هنگ کنگ`)},
	{"KR", regexp.MustCompile(`(?i)\b(korea|seoul|kr)\b|کره`)},
	{"AU", regexp.MustCompile(`(?i)\b(australia|sydney|au)\b|استرالیا`)},
	{"BR", regexp.MustCompile(`(?i)\b(brazil|br)\b|برزیل`)},
}

func (h *Handler) monitorTitleWithFlag(m *db.Monitor) string {
	if m == nil {
		return ""
	}
	name := strings.TrimSpace(m.Name)
	if hasFlagEmoji(name) {
		return html.EscapeString(name)
	}
	cc := ""
	// 1. Linked server country
	srvID := m.LinkedServerID
	if srvID == 0 && strings.EqualFold(strings.TrimSpace(m.Type), "server") && strings.HasPrefix(strings.ToLower(strings.TrimSpace(m.Target)), "server:") {
		srvID, _ = strconv.ParseInt(strings.TrimSpace(m.Target[7:]), 10, 64)
	}
	if srvID > 0 {
		if srv, err := h.store.GetServerWithSecret(srvID); err == nil && srv != nil && srv.CountryCode != "" {
			cc = srv.CountryCode
		}
	}
	// 2. Linked tunnel's foreign server country
	if cc == "" && (m.LinkedTunnelID > 0 || m.Type == "tunnel") {
		tid := m.LinkedTunnelID
		if tid == 0 && strings.HasPrefix(strings.ToLower(m.Target), "tunnel:") {
			tid, _ = strconv.ParseInt(strings.TrimSpace(m.Target[7:]), 10, 64)
		}
		if tid > 0 {
			if tu, err := h.store.GetTunnel(tid); err == nil && tu != nil {
				if fs, err := h.store.GetServerWithSecret(tu.ForeignServerID); err == nil && fs != nil && fs.CountryCode != "" {
					cc = fs.CountryCode
				}
			}
		}
	}
	// 3. Name / PublicName keyword match
	if cc == "" {
		txt := strings.TrimSpace(m.Name + " " + m.PublicName)
		for _, rule := range monCountryRules {
			if rule.re.MatchString(txt) {
				cc = rule.cc
				break
			}
		}
	}
	// 4. Target host match against panel servers or subdomain country prefix (e.g. us.domain.com)
	if cc == "" && m.Target != "" {
		rawHost := strings.TrimSpace(m.Target)
		if u, err := url.Parse(rawHost); err == nil && u.Hostname() != "" {
			rawHost = u.Hostname()
		} else {
			rawHost, _ = splitHostPortLoose(rawHost)
		}
		if srvs, err := h.store.ListServers(); err == nil {
			for i := range srvs {
				if hostMatches(rawHost, &srvs[i]) && srvs[i].CountryCode != "" {
					cc = srvs[i].CountryCode
					break
				}
			}
		}
		if cc == "" && strings.Contains(rawHost, ".") {
			sub := strings.ToUpper(strings.SplitN(rawHost, ".", 2)[0])
			if len(sub) == 2 {
				for _, rule := range monCountryRules {
					if rule.cc == sub {
						cc = sub
						break
					}
				}
			}
		}
	}
	flag := countryCodeToFlagEmoji(cc)
	if flag != "" {
		return flag + " " + html.EscapeString(name)
	}
	return html.EscapeString(name)
}

func (h *Handler) sendUptimeTelegram(msg string) error {
	cfg := h.loadUptimeCfg()
	if !cfg.Enabled || strings.TrimSpace(cfg.BotToken) == "" || strings.TrimSpace(cfg.ChatID) == "" {
		return fmt.Errorf("dedicated uptime Telegram bot is not configured or disabled")
	}
	return h.sendUptimeTelegramWithCfg(cfg, msg)
}

func (h *Handler) sendUptimeTelegramWithCfg(cfg UptimeNotifyConfig, msg string) error {
	tok := strings.TrimSpace(cfg.BotToken)
	chatRaw := strings.TrimSpace(cfg.ChatID)
	if tok == "" || chatRaw == "" {
		return fmt.Errorf("bot token and chat ID are required")
	}
	apiURL := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", tok)
	payload := map[string]any{
		"chat_id":                  chatRaw,
		"text":                     msg,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}
	if cfg.TopicID > 0 {
		payload["message_thread_id"] = cfg.TopicID
	}
	bodyBytes, _ := json.Marshal(payload)

	trySend := func(proxy string) error {
		client := updater.MakeHTTPClient(12*time.Second, proxy)
		req, err := http.NewRequest(http.MethodPost, apiURL, bytes.NewReader(bodyBytes))
		if err != nil {
			return fmt.Errorf("%s", strings.ReplaceAll(err.Error(), tok, "<redacted>"))
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("%s", strings.ReplaceAll(err.Error(), tok, "<redacted>"))
		}
		defer resp.Body.Close()
		rb, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("Telegram HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(rb)))
		}
		return nil
	}

	if !h.tenantMode && isOutboundActive() {
		if err := trySend(fmt.Sprintf("127.0.0.1:%d", outboundSocksPort)); err == nil {
			return nil
		}
	}
	return trySend("")
}

func formatDurationHuman(sec int64) string {
	if sec < 60 {
		return fmt.Sprintf("%ds", sec)
	}
	if sec < 3600 {
		return fmt.Sprintf("%dm %ds", sec/60, sec%60)
	}
	return fmt.Sprintf("%dh %dm", sec/3600, (sec%3600)/60)
}

type probeOutcome struct {
	Up        bool
	LatencyMs int
	SSLDays   int
	Msg       string
}

func (h *Handler) runMonitorProbe(m *db.Monitor) probeOutcome {
	timeoutSec := m.TimeoutSec
	if timeoutSec < 2 {
		timeoutSec = 10
	}
	if m.IntervalSec >= 2 && m.IntervalSec < timeoutSec {
		timeoutSec = m.IntervalSec
	}
	if m.Status == "down" || (m.FailStreak > 0 && m.FailStreak < m.Retries) {
		if !strings.HasPrefix(m.ProbeFrom, "server:") && !strings.EqualFold(strings.TrimSpace(m.Type), "tunnel") {
			if timeoutSec > 4 {
				timeoutSec = 4
			}
		} else if timeoutSec > 5 {
			timeoutSec = 5
		}
	}
	timeout := time.Duration(timeoutSec) * time.Second
	start := time.Now()
	out := probeOutcome{SSLDays: -1}

	// Native MControl Tunnel Live Health Probe (uses unified handleTunnelLivePings engine)
	if strings.EqualFold(strings.TrimSpace(m.Type), "tunnel") {
		tid := m.LinkedTunnelID
		if tid <= 0 {
			tidStr := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(m.Target)), "tunnel:")
			tid, _ = strconv.ParseInt(strings.TrimSpace(tidStr), 10, 64)
		}
		if tid <= 0 {
			out.Msg = "invalid tunnel ID"
			return out
		}
		tun, err := h.store.GetTunnel(tid)
		if err != nil || tun == nil || tun.Status == "deleted" {
			out.Msg = fmt.Sprintf("tunnel #%d not found", tid)
			return out
		}
		if h.isTunnelInMaintenanceGrace(tid) {
			out.Up = true
			out.LatencyMs = m.LastLatencyMs
			out.Msg = "maintenance/reconnect grace"
			return out
		}
		live, ok := h.probeTunnelLive(tid)
		elapsed := int(time.Since(start).Milliseconds())
		if elapsed < 1 {
			elapsed = 1
		}
		pingStr := strings.TrimSpace(strings.TrimSuffix(strings.ToLower(live.PingMs), "ms"))
		ms := 0
		if fv, perr := strconv.ParseFloat(strings.TrimSpace(pingStr), 64); perr == nil && fv > 0 {
			ms = int(fv + 0.5)
			if ms < 1 {
				ms = 1
			}
		}
		if ok && live.Connected {
			if ms <= 0 {
				ms = elapsed
			}
			out.Up = true
			out.LatencyMs = ms
			eng := strings.ToUpper(strings.TrimSpace(tun.Engine))
			if eng == "" {
				eng = "TUNNEL"
			}
			if strings.TrimSpace(live.ConnDetail) != "" {
				out.Msg = fmt.Sprintf("CONNECTED (%s) • %dms • %s", eng, ms, strings.TrimSpace(live.ConnDetail))
			} else {
				out.Msg = fmt.Sprintf("CONNECTED (%s) • %dms", eng, ms)
			}
			return out
		}
		out.LatencyMs = elapsed
		if !ok {
			out.Msg = "tunnel live probe returned no result"
		} else if !live.ServiceActive {
			if strings.TrimSpace(live.ConnDetail) != "" {
				out.Msg = strings.TrimSpace(live.ConnDetail)
			} else {
				out.Msg = "service inactive"
			}
		} else if strings.TrimSpace(live.ConnDetail) != "" {
			out.Msg = strings.TrimSpace(live.ConnDetail)
		} else {
			out.Msg = "DISCONNECTED"
		}
		return out
	}

	// Native MControl Server Live Health Probe (Peer Agent / SSH probe)
	if strings.EqualFold(strings.TrimSpace(m.Type), "server") {
		sid := m.LinkedServerID
		if sid <= 0 {
			sidStr := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(m.Target)), "server:")
			sid, _ = strconv.ParseInt(strings.TrimSpace(sidStr), 10, 64)
		}
		if sid <= 0 {
			out.Msg = "invalid server ID"
			return out
		}
		p, err := h.probeServerBg(sid)
		elapsed := int(time.Since(start).Milliseconds())
		if elapsed < 1 {
			elapsed = 1
		}
		if err != nil || p == nil {
			out.LatencyMs = elapsed
			if err != nil {
				out.Msg = "server probe failed: " + err.Error()
			} else {
				out.Msg = "server not found or probe failed"
			}
			return out
		}
		pingStr := strings.TrimSpace(strings.TrimSuffix(strings.ToLower(p.PingMs), "ms"))
		ms := 0
		if fv, perr := strconv.ParseFloat(strings.TrimSpace(pingStr), 64); perr == nil && fv > 0 {
			ms = int(fv + 0.5)
			if ms < 1 {
				ms = 1
			}
		}
		if ms <= 0 {
			ms = elapsed
		}
		out.LatencyMs = ms
		if p.Online {
			out.Up = true
			cpuTxt := strings.TrimSpace(p.CPU)
			ramTxt := strings.TrimSpace(p.RAM)
			if cpuTxt != "" && ramTxt != "" {
				out.Msg = fmt.Sprintf("ONLINE • CPU %s • RAM %s • %dms", cpuTxt, ramTxt, ms)
			} else {
				out.Msg = fmt.Sprintf("ONLINE • %dms", ms)
			}
			return out
		}
		if strings.TrimSpace(p.Error) != "" {
			out.Msg = strings.TrimSpace(p.Error)
		} else {
			out.Msg = "Server unreachable"
		}
		return out
	}

	// Remote node probe (Iran / Foreign server)
	if strings.HasPrefix(m.ProbeFrom, "server:") {
		sid, _ := strconv.ParseInt(strings.TrimPrefix(m.ProbeFrom, "server:"), 10, 64)
		srv, err := h.store.GetServerWithSecret(sid)
		if err != nil {
			out.Msg = "probe node not found"
			return out
		}
		var cmd string
		switch m.Type {
		case "ping":
			flag := "-4"
			if strings.Contains(m.Target, ":") {
				flag = "-6"
			}
			pingWait := timeoutSec
			if pingWait > 2 {
				pingWait = 2
			}
			cmd = fmt.Sprintf(`ping %s -c 3 -W %d -- %s 2>&1`, flag, pingWait, sshclient.ShQuote(m.Target))
		case "tcp":
			host, port, err := net.SplitHostPort(m.Target)
			if err != nil || strings.HasPrefix(host, "-") || !safeMonitorHostRe.MatchString(host) || !safeMonitorPort(port) {
				out.Msg = "invalid host:port"
				return out
			}
			cmd = fmt.Sprintf(`timeout %d bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ %s %s 2>&1 && echo "TCP_OK"`, timeoutSec, sshclient.ShQuote(host), sshclient.ShQuote(port))
		case "dns":
			cmd = fmt.Sprintf(`getent hosts -- %s 2>&1 | head -n 3`, sshclient.ShQuote(m.Target))
		default: // http
			targetURL := strings.TrimSpace(m.Target)
			if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
				targetURL = "http://" + targetURL
			}
			exp := strings.TrimSpace(m.Expected)
			if exp != "" {
				if _, isCode := strconv.Atoi(exp); isCode != nil {
					cmd = fmt.Sprintf(`BODY=$(mktemp /tmp/mcmon.XXXXXX); trap 'rm -f "$BODY"' EXIT; META=$(curl -skL -o "$BODY" -w "HTTP_CODE=%%{http_code} TIME_MS=%%{time_total}" --max-time %d %s 2>&1); KW=0; grep -Fq -- %s "$BODY" 2>/dev/null && KW=1; echo "$META KW_OK=$KW"`, timeoutSec, sshclient.ShQuote(targetURL), sshclient.ShQuote(exp))
				} else {
					cmd = fmt.Sprintf(`curl -skL -o /dev/null -w "HTTP_CODE=%%{http_code} TIME_MS=%%{time_total}" --max-time %d %s 2>&1`, timeoutSec, sshclient.ShQuote(targetURL))
				}
			} else {
				cmd = fmt.Sprintf(`curl -skL -o /dev/null -w "HTTP_CODE=%%{http_code} TIME_MS=%%{time_total}" --max-time %d %s 2>&1`, timeoutSec, sshclient.ShQuote(targetURL))
			}
		}
		viaTag := srv.Name + " [SSH]"
		if srv.AuthMode == "peer" {
			viaTag = srv.Name + " [Agent]"
		}
		res := h.runOnServer(srv, cmd, timeout+8*time.Second)
		elapsed := int(time.Since(start).Milliseconds())
		out.LatencyMs = elapsed
		if res.Err != nil && strings.TrimSpace(res.Output) == "" {
			out.Msg = fmt.Sprintf("Probe node %s unreachable", viaTag)
			return out
		}
		switch m.Type {
		case "ping":
			if res.Err == nil {
				out.Up = true
				if mm := pingMsRe.FindStringSubmatch(res.Output); len(mm) == 2 {
					if v, err := strconv.ParseFloat(mm[1], 64); err == nil {
						out.LatencyMs = int(v + 0.5)
					}
				}
				out.Msg = fmt.Sprintf("OK via %s (%dms)", viaTag, out.LatencyMs)
			} else {
				out.Msg = fmt.Sprintf("Ping failed via %s", viaTag)
			}
		case "tcp":
			if strings.Contains(res.Output, "TCP_OK") {
				out.Up = true
				out.Msg = fmt.Sprintf("TCP open via %s", viaTag)
			} else {
				out.Msg = fmt.Sprintf("TCP unreachable via %s", viaTag)
			}
		case "dns":
			if res.Err == nil && strings.TrimSpace(res.Output) != "" {
				if m.Expected != "" && !strings.Contains(res.Output, m.Expected) {
					out.Msg = "DNS mismatch: " + strings.TrimSpace(res.Output)
				} else {
					out.Up = true
					out.Msg = "DNS resolved via " + srv.Name
				}
			} else {
				out.Msg = "DNS failed via " + srv.Name
			}
		default:
			if strings.Contains(res.Output, "HTTP_CODE=") {
				parts := strings.Fields(res.Output)
				code := 0
				for _, p := range parts {
					if strings.HasPrefix(p, "HTTP_CODE=") {
						code, _ = strconv.Atoi(strings.TrimPrefix(p, "HTTP_CODE="))
					} else if strings.HasPrefix(p, "TIME_MS=") {
						if sec, err := strconv.ParseFloat(strings.TrimPrefix(p, "TIME_MS="), 64); err == nil {
							out.LatencyMs = int(sec * 1000)
						}
					}
				}
				okCode := code >= 200 && code < 400
				exp := strings.TrimSpace(m.Expected)
				if exp != "" {
					if codeExp, err := strconv.Atoi(exp); err == nil {
						okCode = code == codeExp
					} else if !strings.Contains(res.Output, "KW_OK=1") {
						okCode = false
						out.Msg = fmt.Sprintf("HTTP %d (keyword %q missing) via %s", code, exp, srv.Name)
						return out
					}
				}
				if okCode {
					out.Up = true
					out.Msg = fmt.Sprintf("HTTP %d via %s", code, srv.Name)
				} else {
					out.Msg = fmt.Sprintf("HTTP %d via %s", code, srv.Name)
				}
			} else {
				out.Msg = fmt.Sprintf("HTTP error via %s", srv.Name)
			}
		}
		return out
	}

	// Local Master or Master Outbound probe
	proxy := ""
	if m.ProbeFrom == "outbound" && isOutboundActive() {
		proxy = fmt.Sprintf("127.0.0.1:%d", outboundSocksPort)
	}

	if h.tenantMode {
		proxy = "" // a master-side proxy would resolve names out of our reach
		switch m.Type {
		case "tcp", "ping":
			host, port := m.Target, ""
			if m.Type == "tcp" {
				var err error
				if host, port, err = net.SplitHostPort(m.Target); err != nil {
					out.Msg = err.Error()
					return out
				}
			}
			ip, err := resolvePublic(host, timeout)
			if err != nil {
				out.Msg = err.Error()
				return out
			}
			cp := *m
			cp.Target = ip
			if port != "" {
				cp.Target = net.JoinHostPort(ip, port)
			}
			m = &cp
		}
	}

	switch m.Type {
	case "tcp":
		var conn net.Conn
		var err error
		if proxy != "" {
			conn, err = sshclient.DialViaSOCKS5(proxy, m.Target, timeout)
		} else {
			conn, err = net.DialTimeout("tcp", m.Target, timeout)
		}
		out.LatencyMs = int(time.Since(start).Milliseconds())
		if err != nil {
			out.Msg = err.Error()
			return out
		}
		_ = conn.Close()
		out.Up = true
		out.Msg = fmt.Sprintf("TCP OK (%dms)", out.LatencyMs)
		return out

	case "ping":
		flag := "-4"
		if strings.Contains(m.Target, ":") {
			flag = "-6"
		}
		pingWait := timeoutSec
		if pingWait > 2 {
			pingWait = 2
		}
		pCtx, pCancel := context.WithTimeout(context.Background(), time.Duration(pingWait*3+4)*time.Second)
		cmd := exec.CommandContext(pCtx, "ping", flag, "-c", "3", "-W", strconv.Itoa(pingWait), "--", m.Target)
		raw, err := cmd.CombinedOutput()
		pCancel()
		out.LatencyMs = int(time.Since(start).Milliseconds())
		if err != nil {
			out.Msg = "Ping timeout / unreachable"
			return out
		}
		if mm := pingMsRe.FindStringSubmatch(string(raw)); len(mm) == 2 {
			if v, e := strconv.ParseFloat(mm[1], 64); e == nil {
				out.LatencyMs = int(v + 0.5)
			}
		}
		out.Up = true
		out.Msg = fmt.Sprintf("ICMP OK (%dms)", out.LatencyMs)
		return out

	case "dns":
		dCtx, dCancel := context.WithTimeout(context.Background(), timeout)
		addrs, err := net.DefaultResolver.LookupHost(dCtx, m.Target)
		dCancel()
		out.LatencyMs = int(time.Since(start).Milliseconds())
		if err != nil || len(addrs) == 0 {
			out.Msg = "DNS lookup failed"
			return out
		}
		joined := strings.Join(addrs, ", ")
		if m.Expected != "" && !strings.Contains(joined, m.Expected) {
			out.Msg = "DNS mismatch: " + joined
			return out
		}
		out.Up = true
		out.Msg = "Resolved: " + addrs[0]
		return out

	default: // http / https
		targetURL := m.Target
		if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
			targetURL = "http://" + targetURL
		}
		client := updater.MakeHTTPClientInsecure(timeout, proxy)
		if h.tenantMode {
			tr := publicOnlyTransport()
			tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // reported below, not hidden
			client = &http.Client{Timeout: timeout, Transport: tr}
		}
		req, err := http.NewRequest(http.MethodGet, targetURL, nil)
		if err != nil {
			out.Msg = err.Error()
			return out
		}
		req.Header.Set("User-Agent", "MControl-Monitor/1.3.0")
		resp, err := client.Do(req)
		out.LatencyMs = int(time.Since(start).Milliseconds())
		if err != nil {
			out.Msg = err.Error()
			return out
		}
		defer func() {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
		}()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 32768))
		if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
			days := int(time.Until(resp.TLS.PeerCertificates[0].NotAfter).Hours() / 24)
			out.SSLDays = days
		}
		okCode := resp.StatusCode >= 200 && resp.StatusCode < 400
		if m.Expected != "" {
			if codeExp, err := strconv.Atoi(strings.TrimSpace(m.Expected)); err == nil {
				okCode = resp.StatusCode == codeExp
			} else if !strings.Contains(string(body), m.Expected) {
				out.Msg = fmt.Sprintf("HTTP %d (keyword %q missing)", resp.StatusCode, m.Expected)
				return out
			}
		}
		if !okCode {
			out.Msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
			return out
		}
		out.Up = true
		out.Msg = fmt.Sprintf("HTTP %d (%dms)", resp.StatusCode, out.LatencyMs)
		if warn := certWarning(resp.TLS, resp.Request.URL.Hostname()); warn != "" {
			out.Msg += " ⚠ untrusted TLS certificate: " + warn
		}
		return out
	}
}

func (h *Handler) executeMonitorCheck(m *db.Monitor) {
	res := h.runMonitorProbe(m)
	now := time.Now().Unix()
	prevStatus := m.Status
	failStreak := m.FailStreak
	downSince := m.DownSince
	newStatus := prevStatus
	beatStatus := "up"

	if res.Up {
		h.monMu.Lock()
		delete(h.monOKStreak, m.ID)
		h.monMu.Unlock()
		failStreak = 0
		newStatus = "up"
		// Ping/latency sensitivity disabled: reachable monitors are always UP
	} else {
		h.monMu.Lock()
		delete(h.monOKStreak, m.ID)
		h.monMu.Unlock()
		failStreak++
		beatStatus = "down"
		if failStreak >= m.Retries {
			newStatus = "down"
			if downSince == 0 {
				downSince = now
			}
		} else if prevStatus == "pending" {
			newStatus = "pending"
		}
	}

	lastErr := ""
	if !res.Up {
		lastErr = res.Msg
	}

	_ = h.store.AddMonitorBeat(m.ID, beatStatus, res.LatencyMs, res.Msg)
	_ = h.store.UpdateMonitorState(m.ID, newStatus, failStreak, res.LatencyMs, res.SSLDays, lastErr, now, func() int64 {
		if newStatus == "up" {
			return 0
		}
		return downSince
	}())
	if newStatus != prevStatus {
		h.invalidateMonitorListCache()
	}
	h.broadcastLive("monitors")

	cfg := h.loadUptimeCfg()
	// Transition: UP/pending -> DOWN
	if newStatus == "down" && prevStatus != "down" {
		h.monMu.Lock()
		if h.monDownLastAlert == nil {
			h.monDownLastAlert = map[int64]int64{}
		}
		h.monDownLastAlert[m.ID] = now
		h.monMu.Unlock()
		_ = h.store.AddIncident(m.ID, m.Name, "down", res.Msg, 0)
		msg := fmt.Sprintf("🔴 <b>%s — DOWN</b>", h.monitorTitleWithFlag(m))
		uptimeAlertSent := h.sendUptimeTelegram(msg) == nil

		// Alert-Only Mode (v1.0.8.4): never auto-restart linked tunnels on transient blips.
		// Avoid sending a duplicate Telegram alert if the dedicated Uptime bot already notified.
		if !uptimeAlertSent && m.AutoHeal == "restart_tunnel" && m.LinkedTunnelID > 0 {
			go h.autoHealLinkedTunnel(m.ID, m.Name, m.LinkedTunnelID)
		}
	} else if !res.Up && newStatus == "down" && prevStatus == "down" && cfg.RepeatAlertMin > 0 && m.RepeatAlertMin > 0 {
		// Repeat DOWN alert every N minutes as configured in Monitor Notification Bot settings
		// (0 = off / once only), while DOWN monitors keep fast-polling for recovery.
		repMin := cfg.RepeatAlertMin
		if repMin > 1440 {
			repMin = 1440
		}
		repeatEverySec := int64(repMin) * 60
		h.monMu.Lock()
		if h.monDownLastAlert == nil {
			h.monDownLastAlert = map[int64]int64{}
		}
		lastAlertAt := h.monDownLastAlert[m.ID]
		if lastAlertAt == 0 {
			lastAlertAt = downSince
		}
		shouldRepeat := lastAlertAt > 0 && now-lastAlertAt >= repeatEverySec
		if shouldRepeat {
			h.monDownLastAlert[m.ID] = now
		}
		h.monMu.Unlock()
		if shouldRepeat {
			dur := int64(0)
			if downSince > 0 && now > downSince {
				dur = now - downSince
			}
			msg := fmt.Sprintf("🔴 <b>%s — DOWN</b>\n• Downtime: <b>%s</b>",
				h.monitorTitleWithFlag(m), formatDurationHuman(dur))
			_ = h.sendUptimeTelegram(msg)
		}
	}

	// Transition: DOWN -> UP (Recovered!)
	if newStatus == "up" && prevStatus == "down" {
		h.monMu.Lock()
		delete(h.monDownLastAlert, m.ID)
		h.monMu.Unlock()
		dur := int64(0)
		if downSince > 0 && now > downSince {
			dur = now - downSince
		}
		_ = h.store.AddIncident(m.ID, m.Name, "up", fmt.Sprintf("Recovered after %s (%dms)", formatDurationHuman(dur), res.LatencyMs), dur)
		msg := fmt.Sprintf("🟢 <b>%s — UP</b>", h.monitorTitleWithFlag(m))
		if dur > 0 {
			msg += fmt.Sprintf("\n• Downtime: <b>%s</b>", formatDurationHuman(dur))
		}
		_ = h.sendUptimeTelegram(msg)
	}

	// SSL Expiry Warning (once per 24h)
	if res.Up && cfg.NotifySSL && res.SSLDays >= 0 && res.SSLDays <= cfg.SSLWarnDays {
		h.monMu.Lock()
		if h.monSSLAlerted == nil { h.monSSLAlerted = map[int64]time.Time{} }
		last := h.monSSLAlerted[m.ID]
		shouldSend := time.Since(last) > 24*time.Hour
		if shouldSend {
			h.monSSLAlerted[m.ID] = time.Now()
		}
		h.monMu.Unlock()
		if shouldSend {
			_ = h.store.AddIncident(m.ID, m.Name, "ssl", fmt.Sprintf("SSL certificate expires in %d day(s)", res.SSLDays), 0)
			_ = h.sendUptimeTelegram(fmt.Sprintf("⚠️ <b>SSL EXPIRY WARNING — %s</b>\n• Target: <code>%s</code>\n• Certificate expires in <b>%d day(s)</b>.", html.EscapeString(m.Name), html.EscapeString(m.Target), res.SSLDays))
		}
	}

	// High-latency / ping alerts disabled (pure UP/DOWN reachability only)

}

func (h *Handler) autoHealLinkedTunnel(monID int64, monName string, tunnelID int64) {
	// Alert-Only Mode (v1.0.8.4): never automatically restart or disrupt tunnels.
	// Record panel alert event & send Telegram notification only.
	if h.isLicenseTunnelsCut() || h.isTunnelInMaintenanceGrace(tunnelID) {
		return
	}
	h.notifyTunnelDownAlert(tunnelID, "monitor:"+monName)
}

func (h *Handler) acquireMonitorFlight(id int64) bool {
	h.monMu.Lock()
	defer h.monMu.Unlock()
	if h.monInFlight == nil {
		h.monInFlight = map[int64]bool{}
	}
	if h.monInFlight[id] {
		return false
	}
	h.monInFlight[id] = true
	return true
}

func (h *Handler) releaseMonitorFlight(id int64) {
	h.monMu.Lock()
	delete(h.monInFlight, id)
	h.monMu.Unlock()
}

func (h *Handler) StartMonitorDaemon() {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[monitor-warmup] panic recovered: %v", r)
			}
		}()
		select {
		case <-h.stopCh:
			return
		case <-time.After(1500 * time.Millisecond):
		}
		if h.isStopped() {
			return
		}
		_, _ = h.buildMonitorsListJSON()
	}()
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[monitor-daemon] panic recovered: %v", r)
			}
		}()
		lastPrune := time.Now()
		sem := make(chan struct{}, 10)
		ticker := time.NewTicker(1 * time.Second)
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
			now := time.Now().Unix()
			list, err := h.store.ListMonitors()
			if err == nil {
				for i := range list {
					m := list[i]
					if !m.Enabled {
						continue
					}
					waitSec := int64(m.IntervalSec)
					if waitSec < 1 {
						waitSec = 10
					}
					// Bounded retry re-check (<=5s) so transient 2-3s reconnect blips do not exhaust all retries
					// within 4s while real outages still confirm DOWN quickly, and <=5s while DOWN for fast UP recovery.
					if m.FailStreak > 0 && m.FailStreak < m.Retries {
						if waitSec > 5 {
							waitSec = 5
						}
					} else if m.Status == "down" {
						if waitSec > 5 {
							waitSec = 5
						}
					}
					if now-m.LastCheckAt < waitSec {
						continue
					}
					if !h.acquireMonitorFlight(m.ID) {
						continue
					}
					monCopy := m
					go func(mc db.Monitor) {
						sem <- struct{}{}
						defer func() {
							if rec := recover(); rec != nil {
								log.Printf("[monitor] panic on %s: %v", mc.Name, rec)
							}
							<-sem
							h.releaseMonitorFlight(mc.ID)
						}()
						h.executeMonitorCheck(&mc)
					}(monCopy)
				}
			}
			if time.Since(lastPrune) > 6*time.Hour {
				lastPrune = time.Now()
				h.store.PruneMonitorHistory(30)
			}
		}
	}()
}

// ── Monitor HTTP API Handlers ────────────────────────────────────────────────

type monitorView struct {
	db.Monitor
	Beats        []db.MonitorBeat `json:"beats"`
	Uptime24     float64          `json:"uptime_24h"`
	Uptime7d     float64          `json:"uptime_7d"`
	Uptime30     float64          `json:"uptime_30d"`
	AvgLatency24 int              `json:"avg_latency_24h"`
}

type pubStatusCacheEntry struct {
	data []byte
	at   time.Time
}

var (
	pubStatusCacheMu sync.RWMutex
	pubStatusCache   = map[string]pubStatusCacheEntry{}
)

func (h *Handler) invalidateMonitorListCache() {
	h.monCacheMu.Lock()
	h.monCacheJSON = nil
	h.monCacheAt = time.Time{}
	h.monCacheMu.Unlock()
	if h.store != nil {
		pubStatusCacheMu.Lock()
		delete(pubStatusCache, h.store.DataDir())
		pubStatusCacheMu.Unlock()
	}
}

func (h *Handler) buildMonitorsListJSON() ([]byte, error) {
	h.monBuildMu.Lock()
	defer h.monBuildMu.Unlock()
	h.monCacheMu.RLock()
	if len(h.monCacheJSON) > 0 && time.Since(h.monCacheAt) < 1500*time.Millisecond {
		cached := h.monCacheJSON
		h.monCacheMu.RUnlock()
		return cached, nil
	}
	h.monCacheMu.RUnlock()

	list, err := h.store.ListMonitors()
	if err != nil {
		return nil, err
	}
	beatsMap := h.store.ListAllRecentMonitorBeatsBulk(50)
	statsMap := h.store.GetAllMonitorStatsBulk()
	views := make([]monitorView, 0, len(list))
	upCnt, downCnt, maintCnt, unknownCnt, pausedCnt := 0, 0, 0, 0, 0
	var avgSum float64
	for _, m := range list {
		beats := beatsMap[m.ID]
		if beats == nil {
			beats = []db.MonitorBeat{}
		}
		st, okSt := statsMap[m.ID]
		u24, u7, u30, avgLat := 100.0, 100.0, 100.0, 0
		if okSt {
			u24, u7, u30, avgLat = st.Uptime24, st.Uptime7d, st.Uptime30, st.AvgLatency24
		}
		if !m.Enabled {
			pausedCnt++
		} else if m.Status == "up" {
			upCnt++
		} else if m.Status == "down" {
			downCnt++
		} else {
			unknownCnt++
		}
		avgSum += u24
		views = append(views, monitorView{
			Monitor:      m,
			Beats:        beats,
			Uptime24:     u24,
			Uptime7d:     u7,
			Uptime30:     u30,
			AvgLatency24: avgLat,
		})
	}
	avgUptime := 100.0
	if len(views) > 0 {
		avgUptime = float64(int((avgSum/float64(len(views)))*100+0.5)) / 100.0
	}
	payload, err := json.Marshal(map[string]any{
		"ok":          true,
		"monitors":    views,
		"total":       len(views),
		"up":          upCnt,
		"down":        downCnt,
		"maintenance": maintCnt,
		"unknown":     unknownCnt,
		"paused":      pausedCnt,
		"avg_uptime":  avgUptime,
	})
	if err != nil {
		return nil, err
	}
	h.monCacheMu.Lock()
	h.monCacheJSON = payload
	h.monCacheAt = time.Now()
	h.monCacheMu.Unlock()
	return payload, nil
}

func (h *Handler) handleMonitorsList(w http.ResponseWriter, r *http.Request) {
	force := r.URL.Query().Get("force") == "1"
	if !force {
		h.monCacheMu.RLock()
		cached := h.monCacheJSON
		age := time.Since(h.monCacheAt)
		h.monCacheMu.RUnlock()
		if len(cached) > 0 && age < 2*time.Second {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(cached)
			return
		}
	}
	payload, err := h.buildMonitorsListJSON()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

var safeMonitorHostRe = regexp.MustCompile(`^[A-Za-z0-9._:\[\]-]{1,253}$`)

func safeMonitorPort(p string) bool {
	n, err := strconv.Atoi(strings.TrimSpace(p))
	return err == nil && n >= 1 && n <= 65535
}

func validateMonitorTarget(mType, target string) error {
	target = strings.TrimSpace(target)
	if target == "" || len(target) > 512 {
		return fmt.Errorf("monitor target is empty or too long")
	}
	if strings.ContainsAny(target, "\r\n\x00`$;|&<>'\"\\") {
		return fmt.Errorf("monitor target contains disallowed characters")
	}
	switch strings.ToLower(strings.TrimSpace(mType)) {
	case "tunnel":
		tidStr := strings.TrimPrefix(strings.ToLower(target), "tunnel:")
		if tid, err := strconv.ParseInt(strings.TrimSpace(tidStr), 10, 64); err != nil || tid <= 0 {
			return fmt.Errorf("tunnel monitor target must be a valid tunnel:<id>")
		}
	case "server":
		sidStr := strings.TrimPrefix(strings.ToLower(target), "server:")
		if sid, err := strconv.ParseInt(strings.TrimSpace(sidStr), 10, 64); err != nil || sid <= 0 {
			return fmt.Errorf("server monitor target must be a valid server:<id>")
		}
	case "tcp":
		h, p, err := net.SplitHostPort(target)
		if err != nil || strings.HasPrefix(h, "-") || !safeMonitorHostRe.MatchString(h) || !safeMonitorPort(p) {
			return fmt.Errorf("tcp monitor target must be a valid host:port")
		}
	case "ping", "dns":
		if strings.HasPrefix(target, "-") || !safeMonitorHostRe.MatchString(target) {
			return fmt.Errorf("%s monitor target must be a valid hostname or IP", mType)
		}
	case "http", "https":
		u, err := url.Parse(target)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("http monitor target must be a valid http(s) URL")
		}
	}
	return nil
}

func (h *Handler) handleMonitorCreate(w http.ResponseWriter, r *http.Request) {
	if err := h.checkLicenseFeature("monitor"); err != nil {
		fail(w, http.StatusPaymentRequired, err.Error())
		return
	}
	if err := h.checkLicenseQuota("monitors"); err != nil {
		fail(w, http.StatusPaymentRequired, err.Error())
		return
	}
	var m db.Monitor
	if !readJSON(w, r, &m) {
		return
	}
	m.Name = strings.TrimSpace(m.Name)
	m.Target = strings.TrimSpace(m.Target)
	if m.Type == "" {
		m.Type = "http"
	}
	if m.Type == "http" && m.Target != "" && !strings.HasPrefix(strings.ToLower(m.Target), "http://") && !strings.HasPrefix(strings.ToLower(m.Target), "https://") {
		m.Target = "http://" + m.Target
	}
	if m.RepeatAlertMin < 0 {
		m.RepeatAlertMin = 0
	} else if m.RepeatAlertMin > 1000 {
		m.RepeatAlertMin = 1000
	}
	if m.Name == "" || m.Target == "" {
		fail(w, http.StatusBadRequest, "monitor name and target are required")
		return
	}
	if err := validateMonitorTarget(m.Type, m.Target); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	m.Enabled = true
	id, err := h.store.AddMonitor(&m)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	m.ID = id
	go func(mc db.Monitor) {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[monitor] create probe panic on %s: %v", mc.Name, recStr(r))
			}
		}()
		if !h.acquireMonitorFlight(mc.ID) {
			return
		}
		defer h.releaseMonitorFlight(mc.ID)
		h.executeMonitorCheck(&mc)
	}(m)
	h.invalidateMonitorListCache()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id, "message": "Monitor created & probing started."})
}

func (h *Handler) handleMonitorUpdate(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	cur, err := h.store.GetMonitor(id)
	if err != nil {
		fail(w, http.StatusNotFound, "monitor not found")
		return
	}
	var req db.Monitor
	if !readJSON(w, r, &req) {
		return
	}
	req.ID = id
	req.Name = strings.TrimSpace(req.Name)
	req.Target = strings.TrimSpace(req.Target)
	if req.Name == "" {
		req.Name = cur.Name
	}
	if req.Target == "" {
		req.Target = cur.Target
	}
	if req.Type == "" {
		req.Type = cur.Type
	}
	if req.Type == "http" && req.Target != "" && !strings.HasPrefix(strings.ToLower(req.Target), "http://") && !strings.HasPrefix(strings.ToLower(req.Target), "https://") {
		req.Target = "http://" + req.Target
	}
	if req.RepeatAlertMin < 0 {
		req.RepeatAlertMin = 0
	} else if req.RepeatAlertMin > 1000 {
		req.RepeatAlertMin = 1000
	}
	if req.ProbeFrom == "" {
		req.ProbeFrom = cur.ProbeFrom
	}
	if err := validateMonitorTarget(req.Type, req.Target); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.store.UpdateMonitor(&req); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !req.Enabled {
		h.monMu.Lock()
		delete(h.monOKStreak, id)
		delete(h.monDownLastAlert, id)
		h.monMu.Unlock()
	}
	h.invalidateMonitorListCache()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Monitor updated."})
}

func (h *Handler) handleMonitorDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := h.store.DeleteMonitor(id); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.monMu.Lock()
	delete(h.monDownLastAlert, id)
	delete(h.monSSLAlerted, id)
	delete(h.monOKStreak, id)
	h.monMu.Unlock()
	h.invalidateMonitorListCache()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) handleMonitorCheckNow(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	m, err := h.store.GetMonitor(id)
	if err != nil {
		fail(w, http.StatusNotFound, "monitor not found")
		return
	}
	if h.acquireMonitorFlight(id) {
		defer h.releaseMonitorFlight(id)
		h.executeMonitorCheck(m)
	} else {
		for i := 0; i < 10; i++ {
			time.Sleep(300 * time.Millisecond)
			h.monMu.Lock()
			busy := h.monInFlight[id]
			h.monMu.Unlock()
			if !busy {
				break
			}
		}
	}
	h.invalidateMonitorListCache()
	updated, _ := h.store.GetMonitor(id)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "monitor": updated})
}

func (h *Handler) handleMonitorImport(w http.ResponseWriter, r *http.Request) {
	if err := h.checkLicenseFeature("monitor"); err != nil {
		fail(w, http.StatusPaymentRequired, err.Error())
		return
	}
	var req struct {
		Kind      string `json:"kind"`       // servers | tunnels
		ProbeFrom string `json:"probe_from"` // master | outbound | server:<id>
		CheckType string `json:"check_type"` // https | http | tcp | ping
		Port      int    `json:"port"`       // custom port to test
	}
	if !readJSON(w, r, &req) {
		return
	}
	ct := strings.ToLower(strings.TrimSpace(req.CheckType))
	if ct == "" {
		if req.Kind == "tunnels" {
			ct = "tunnel"
		} else {
			ct = "server"
		}
	}
	buildTarget := func(host string, fallbackPort int) (string, string) {
		p := req.Port
		urlHost := host
		if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
			urlHost = "[" + host + "]"
		}
		switch ct {
		case "https":
			if p <= 0 || p > 65535 {
				p = 443
			}
			if p == 443 {
				return "http", "https://" + urlHost
			}
			return "http", fmt.Sprintf("https://%s:%d", urlHost, p)
		case "http":
			if p <= 0 || p > 65535 {
				p = 80
			}
			if p == 80 {
				return "http", "http://" + urlHost
			}
			return "http", fmt.Sprintf("http://%s:%d", urlHost, p)
		case "tcp":
			if p <= 0 || p > 65535 {
				p = fallbackPort
			}
			if p <= 0 {
				p = 443
			}
			return "tcp", net.JoinHostPort(host, strconv.Itoa(p))
		default:
			return "ping", host
		}
	}

	existing, _ := h.store.ListMonitors()
	hasTarget := map[string]bool{}
	for _, m := range existing {
		hasTarget[m.Type+"|"+m.Target] = true
	}
	added := 0
	if req.Kind == "tunnels" {
		tuns, _ := h.store.ListTunnels()
		for _, t := range tuns {
			if t.Status == "deleted" {
				continue
			}
			tgt := fmt.Sprintf("tunnel:%d", t.ID)
			if hasTarget["tunnel|"+tgt] {
				continue
			}
			if err := h.checkLicenseQuota("monitors"); err != nil {
				break
			}
			m := &db.Monitor{
				Name:           "Tunnel: " + t.Name,
				Type:           "tunnel",
				Target:         tgt,
				IntervalSec:    20,
				TimeoutSec:     12,
				Retries:        3,
				ProbeFrom:      "master",
				LinkedTunnelID: t.ID,
				AutoHeal:       "none",
				IsPublic:       true,
				PublicName:     t.Name,
				Enabled:        true,
			}
			if id, err := h.store.AddMonitor(m); err == nil {
				m.ID = id
				added++
				go func(mc db.Monitor) {
					if !h.acquireMonitorFlight(mc.ID) {
						return
					}
					defer h.releaseMonitorFlight(mc.ID)
					h.executeMonitorCheck(&mc)
				}(*m)
			}
		}
	} else {
		srvs, _ := h.store.ListServers()
		importSem := make(chan struct{}, 8)
		for _, s := range srvs {
			var mType, tgt string
			if ct == "server" {
				mType = "server"
				tgt = fmt.Sprintf("server:%d", s.ID)
			} else {
				mType, tgt = buildTarget(s.Host, s.Port)
			}
			if hasTarget[mType+"|"+tgt] {
				continue
			}
			if err := h.checkLicenseQuota("monitors"); err != nil {
				break
			}
			pf := strings.TrimSpace(req.ProbeFrom)
			if pf == "" || pf == fmt.Sprintf("server:%d", s.ID) || mType == "server" {
				pf = "master"
			}
			m := &db.Monitor{
				Name:           "Server: " + s.Name,
				Type:           mType,
				Target:         tgt,
				IntervalSec:    15,
				TimeoutSec:     8,
				Retries:        2,
				ProbeFrom:      pf,
				LinkedServerID: s.ID,
				AutoHeal:       "none",
				IsPublic:       true,
				PublicName:     s.Name,
				Enabled:        true,
			}
			if id, err := h.store.AddMonitor(m); err == nil {
				m.ID = id
				added++
				go func(mc db.Monitor) {
					importSem <- struct{}{}
					defer func() {
						if r := recover(); r != nil {
							log.Printf("[monitor] import probe panic on %s: %v", mc.Name, recStr(r))
						}
						<-importSem
					}()
					if !h.acquireMonitorFlight(mc.ID) {
						return
					}
					defer h.releaseMonitorFlight(mc.ID)
					h.executeMonitorCheck(&mc)
				}(*m)
			}
		}
	}
	if added > 0 {
		h.invalidateMonitorListCache()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "added": added, "message": fmt.Sprintf("Imported %d monitor(s).", added)})
}

func (h *Handler) handleMonitorIncidents(w http.ResponseWriter, r *http.Request) {
	list, err := h.store.ListIncidents(40)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "incidents": list})
}

func (h *Handler) handleMonitorIncidentsClear(w http.ResponseWriter, r *http.Request) {
	if err := h.store.ClearIncidents(); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.invalidateMonitorListCache()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "All events cleared."})
}

func (h *Handler) handleMonitorConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		cfg := h.loadUptimeCfg()
		masked := cfg
		hasTok := cfg.BotToken != ""
		if len(masked.BotToken) > 12 {
			masked.BotToken = masked.BotToken[:6] + "••••••" + masked.BotToken[len(masked.BotToken)-4:]
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": masked, "has_token": hasTok})
		return
	}
	var req UptimeNotifyConfig
	if !readJSON(w, r, &req) {
		return
	}
	cur := h.loadUptimeCfg()
	if strings.Contains(req.BotToken, "••••") || strings.TrimSpace(req.BotToken) == "" {
		req.BotToken = cur.BotToken
	}
	if err := h.saveUptimeCfg(req); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.invalidateMonitorListCache()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Dedicated Uptime Bot & Status Page settings saved!"})
}

func (h *Handler) handleMonitorTestNotify(w http.ResponseWriter, r *http.Request) {
	var req UptimeNotifyConfig
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req)
	cfg := h.loadUptimeCfg()
	if strings.TrimSpace(req.BotToken) != "" && !strings.Contains(req.BotToken, "••••") {
		cfg.BotToken = strings.TrimSpace(req.BotToken)
	}
	if strings.TrimSpace(req.ChatID) != "" {
		cfg.ChatID = strings.TrimSpace(req.ChatID)
	}
	if req.TopicID > 0 {
		cfg.TopicID = req.TopicID
	}
	err := h.sendUptimeTelegramWithCfg(cfg, "✅ <b>MControl Uptime Monitor — Test Notification</b>\nYour dedicated notification bot is connected and ready!")
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Test notification sent to Telegram!"})
}

// ── Public Status Page (/status & /api/public/status) ────────────────────────

func recStr(r any) string {
	return fmt.Sprintf("%v", r)
}

func (h *Handler) ServePublicStatus(w http.ResponseWriter, r *http.Request) {
	cfg := h.loadUptimeCfg()
	if !cfg.PublicStatusEnabled {
		http.NotFound(w, r)
		return
	}
	if r.URL.Path == "/api/public/status" || strings.HasPrefix(r.URL.Path, "/api/public/status/") {
		cacheKey := h.store.DataDir()
		pubStatusCacheMu.RLock()
		if ent, ok := pubStatusCache[cacheKey]; ok && len(ent.data) > 0 && time.Since(ent.at) < 10*time.Second {
			pubStatusCacheMu.RUnlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(ent.data)
			return
		}
		pubStatusCacheMu.RUnlock()

		list, _ := h.store.ListMonitors()
		beatsMap := h.store.ListAllRecentMonitorBeatsBulk(30)
		statsMap := h.store.GetAllMonitorStatsBulk()
		type pubBeat struct {
			Status    string `json:"status"`
			LatencyMs int    `json:"latency_ms"`
			CreatedAt int64  `json:"created_at"`
		}
		type pubItem struct {
			Name          string    `json:"name"`
			Status        string    `json:"status"`
			LastLatencyMs int       `json:"last_latency_ms"`
			Uptime24      float64   `json:"uptime_24h"`
			Uptime30      float64   `json:"uptime_30d"`
			Beats         []pubBeat `json:"beats"`
		}
		items := []pubItem{}
		allUp := true
		for _, m := range list {
			if !m.IsPublic || !m.Enabled {
				continue
			}
			if m.Status == "down" {
				allUp = false
			}
			dn := strings.TrimSpace(m.PublicName)
			if dn == "" {
				dn = m.Name
			}
			beats := beatsMap[m.ID]
			pb := make([]pubBeat, 0, len(beats))
			for _, b := range beats {
				pb = append(pb, pubBeat{Status: b.Status, LatencyMs: b.LatencyMs, CreatedAt: b.CreatedAt})
			}
			u24, u30 := 100.0, 100.0
			if st, okSt := statsMap[m.ID]; okSt {
				u24, u30 = st.Uptime24, st.Uptime30
			}
			items = append(items, pubItem{
				Name:          dn,
				Status:        m.Status,
				LastLatencyMs: m.LastLatencyMs,
				Uptime24:      u24,
				Uptime30:      u30,
				Beats:         pb,
			})
		}
		var customTheme map[string]any
		if rawCT := strings.TrimSpace(h.store.GetSetting("ui_public_theme_json")); rawCT != "" {
			_ = json.Unmarshal([]byte(rawCT), &customTheme)
		}
		var brandCfg struct {
			BrandName string `json:"brand_name"`
			BrandLogo string `json:"brand_logo"`
		}
		if rawBr := strings.TrimSpace(h.store.GetSetting("ui_brand_json")); rawBr != "" {
			_ = json.Unmarshal([]byte(rawBr), &brandCfg)
		}
		payload, _ := json.Marshal(map[string]any{
			"ok":           true,
			"title":        cfg.PublicStatusTitle,
			"theme":        cfg.PublicStatusTheme,
			"custom_theme": customTheme,
			"brand_name":   brandCfg.BrandName,
			"brand_logo":   brandCfg.BrandLogo,
			"all_up":       allUp,
			"updated_at":   time.Now().Unix(),
			"monitors":     items,
		})
		pubStatusCacheMu.Lock()
		pubStatusCache[cacheKey] = pubStatusCacheEntry{data: payload, at: time.Now()}
		pubStatusCacheMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(publicStatusHTML))
}

const publicStatusHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Service Status — MControl</title>
<style>
  :root { --bg1:#162040; --bg2:#090f1d; --card:rgba(19,27,46,.86); --bdr:rgba(148,163,184,.18); --txt:#e2e8f0; --mut:#94a3b8; --g:#22c55e; --y:#eab308; --r:#ef4444; --acc:#6366f1; --bar-r:6px; --glow:none; }
  body[data-pt="kuma-emerald"] { --bg1:#0c2b22; --bg2:#071410; --card:rgba(13,34,27,.88); --bdr:rgba(52,211,153,.22); --txt:#ecfdf5; --mut:#86efac; --g:#10b981; --acc:#10b981; }
  body[data-pt="prism-light"] { --bg1:#eef2ff; --bg2:#f8fafc; --card:rgba(255,255,255,.92); --bdr:rgba(99,102,241,.18); --txt:#0f172a; --mut:#64748b; --g:#059669; --y:#d97706; --r:#dc2626; --acc:#6366f1; }
  body[data-pt="neon-cyber"] { --bg1:#1e0b36; --bg2:#07040f; --card:rgba(20,10,38,.86); --bdr:rgba(192,132,252,.32); --txt:#f5f3ff; --mut:#c4b5fd; --g:#22d3ee; --y:#facc15; --r:#f43f5e; --acc:#e879f9; --glow:0 0 12px currentColor; }
  body[data-pt="obsidian-gold"] { --bg1:#241c0d; --bg2:#0c0a07; --card:rgba(24,20,14,.92); --bdr:rgba(245,158,11,.28); --txt:#fef3c7; --mut:#d6b87c; --g:#34d399; --y:#f59e0b; --r:#f87171; --acc:#f59e0b; }
  body[data-pt="minimal-slate"] { --bg1:#1e293b; --bg2:#0f172a; --card:rgba(30,41,59,.78); --bdr:rgba(148,163,184,.16); --txt:#f1f5f9; --mut:#94a3b8; --g:#4ade80; --acc:#38bdf8; --bar-r:3px; }
  * { box-sizing:border-box; margin:0; padding:0; }
  body { font-family:system-ui,-apple-system,sans-serif; background:radial-gradient(circle at top,var(--bg1),var(--bg2)); color:var(--txt); min-height:100vh; padding:28px 16px; transition:background .25s,color .25s; }
  .wrap { max-width:860px; margin:0 auto; }
  .hdr { display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap; margin-bottom:20px; }
  .hdr-r { display:flex; align-items:center; gap:10px; flex-wrap:wrap; }
  .th-sel { background:var(--card); color:var(--txt); border:1px solid var(--bdr); border-radius:999px; padding:6px 12px; font-size:.76rem; font-weight:700; cursor:pointer; outline:none; }
  .banner { padding:16px 20px; border-radius:20px; background:var(--card); border:1.5px solid var(--bdr); display:flex; align-items:center; gap:12px; margin-bottom:18px; backdrop-filter:blur(14px); }
  .banner.ok { border-color:var(--g); }
  .banner.deg { border-color:var(--r); }
  .dot { width:12px; height:12px; border-radius:50%; flex-shrink:0; }
  .dot.up { background:var(--g); box-shadow:0 0 12px var(--g); }
  .dot.down { background:var(--r); box-shadow:0 0 12px var(--r); }
  .card { background:var(--card); border:1px solid var(--bdr); border-radius:20px; padding:16px 18px; margin-bottom:12px; backdrop-filter:blur(14px); }
  .top { display:flex; justify-content:space-between; align-items:center; gap:10px; margin-bottom:10px; flex-wrap:wrap; }
  .pill { font-size:.74rem; font-weight:800; padding:3px 10px; border-radius:999px; }
  .pill.up { background:rgba(34,197,94,.16); color:var(--g); }
  .pill.down { background:rgba(239,68,68,.18); color:var(--r); }
  .bars { display:flex; gap:4px; align-items:center; height:26px; }
  .bar { flex:1; height:100%; border-radius:var(--bar-r); background:rgba(148,163,184,.16); transition:transform .15s; }
  .bar:hover { transform:scaleY(1.16); }
  .bar.up { background:var(--g); color:var(--g); box-shadow:var(--glow); }
  .bar.warn { background:var(--y); color:var(--y); box-shadow:var(--glow); }
  .bar.down { background:var(--r); color:var(--r); box-shadow:var(--glow); }
  .foot { display:flex; justify-content:space-between; font-size:.74rem; color:var(--mut); margin-top:8px; }
</style>
</head>
<body data-pt="mdesign-dark">
<div class="wrap">
  <div class="hdr">
    <div style="display:flex;align-items:center;gap:10px;"><img id="st-logo" alt="" style="display:none;height:30px;width:30px;object-fit:contain;border-radius:8px;"><h2 id="st-title">Service Status</h2></div>
    <div class="hdr-r">
      <select class="th-sel" id="pt-sel" onchange="setPT(this.value)" title="Switch Theme">
        <option value="mdesign-dark">🎨 MDesign Dark</option>
        <option value="kuma-emerald">💚 Kuma Emerald</option>
        <option value="prism-light">☀️ Prism Light</option>
        <option value="neon-cyber">⚡ Neon Cyber</option>
        <option value="obsidian-gold">✨ Obsidian Gold</option>
        <option value="minimal-slate">🧊 Minimal Slate</option>
      </select>
      <span id="st-upd" style="font-size:.76rem;color:var(--mut);">Loading...</span>
    </div>
  </div>
  <div class="banner" id="st-banner"><span class="dot up" id="st-bdot"></span><strong id="st-btxt">Checking services...</strong></div>
  <div id="st-list"></div>
</div>
<script>
let userPickedPT = localStorage.getItem('mc_pub_theme') || '';
function setPT(t){ userPickedPT = t; localStorage.setItem('mc_pub_theme', t); document.body.dataset.pt = t; document.getElementById('pt-sel').value = t; }
async function load(){
  const _sp = location.pathname.replace(/\/+$/, ''); const _api = (_sp.startsWith('/status/') && _sp.length > 8) ? ('/api/public' + _sp) : '/api/public/status'; const r = await fetch(_api).then(x=>x.json()).catch(()=>null);
  if(!r||!r.ok) return;
  const th = userPickedPT || r.theme || 'mdesign-dark';
  document.body.dataset.pt = th;
  document.getElementById('pt-sel').value = th;
  if (r.custom_theme && !userPickedPT) {
    const ct = r.custom_theme, rs = document.documentElement.style;
    if (ct.bg) { rs.setProperty('--bg1', ct.surface || ct.bg); rs.setProperty('--bg2', ct.bg); }
    if (ct.surface) rs.setProperty('--card', ct.surface);
    if (ct.border) rs.setProperty('--bdr', ct.border);
    if (ct.text) rs.setProperty('--txt', ct.text);
    if (ct.muted) rs.setProperty('--mut', ct.muted);
    if (ct.accent) rs.setProperty('--acc', ct.accent);
    if (ct.green) rs.setProperty('--g', ct.green);
    if (ct.yellow) rs.setProperty('--y', ct.yellow);
    if (ct.red) rs.setProperty('--r', ct.red);
  }
  const finalTitle = (r.title && r.title !== 'MControl Service Status') ? r.title : (r.brand_name ? (r.brand_name + ' — Status') : (r.title || 'Service Status'));
  document.getElementById('st-title').textContent = finalTitle;
  document.title = finalTitle;
  const escH = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const lg = document.getElementById('st-logo');
  if (lg) {
    const logoUrl = String(r.brand_logo || '').trim();
    if (/^(https?:\/\/|data:image\/)/i.test(logoUrl)) { lg.src = logoUrl; lg.style.display = 'block'; } else { lg.style.display = 'none'; }
  }
  document.getElementById('st-upd').textContent = 'Updated: ' + new Date(r.updated_at*1000).toLocaleTimeString();
  const b = document.getElementById('st-banner'), d = document.getElementById('st-bdot'), t = document.getElementById('st-btxt');
  b.className = 'banner ' + (r.all_up ? 'ok' : 'deg');
  d.className = 'dot ' + (r.all_up ? 'up' : 'down');
  t.textContent = r.all_up ? 'All Systems Operational' : 'Partial Service Disruption Detected';
  document.getElementById('st-list').innerHTML = (r.monitors||[]).map(m => {
    const beats = m.beats || [];
    const pad = Math.max(0, 30 - beats.length);
    const bars = '<div class="bar"></div>'.repeat(pad) + beats.map(x => {
      const bst = (x.status === 'up' || x.status === 'warn' || x.status === 'down') ? x.status : '';
      return '<div class="bar '+bst+'" title="'+escH(new Date(x.created_at*1000).toLocaleString()+' · '+(+x.latency_ms||0)+'ms')+'"></div>';
    }).join('');
    const isDn = m.status === 'down';
    return '<div class="card"><div class="top"><div style="display:flex;align-items:center;gap:8px;"><span class="dot '+(isDn?'down':'up')+'"></span><strong>'+escH(m.name)+'</strong></div><div style="display:flex;gap:8px;align-items:center;"><span style="font-size:.78rem;color:var(--mut);">'+(+m.last_latency_ms||0)+' ms</span><span class="pill '+(isDn?'down':'up')+'">'+escH(m.uptime_24h)+'% (24h)</span></div></div><div class="bars">'+bars+'</div><div class="foot"><span>30-check heartbeat</span><span>30d Uptime: '+escH(m.uptime_30d)+'%</span></div></div>';
  }).join('') || '<div class="card" style="color:var(--mut);">No public monitors published yet.</div>';
}
load(); setInterval(load, 30000);
</script>
</body>
</html>`
