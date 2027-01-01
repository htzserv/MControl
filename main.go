package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"embed"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/htzserv/MControl/internal/api"
	"github.com/htzserv/MControl/internal/db"
	"github.com/htzserv/MControl/internal/saas"
	"github.com/htzserv/MControl/internal/updater"
	"github.com/htzserv/MControl/internal/version"
)

//go:embed web/*
var webFS embed.FS

const csp = "default-src 'self'; script-src 'self' 'unsafe-inline' https://telegram.org; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; " +
	"img-src 'self' data: blob: https:; font-src 'self' data: https://cdn.jsdelivr.net https://fonts.gstatic.com; connect-src 'self' ws: wss:; manifest-src 'self'; worker-src 'self'; " +
	"frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'self'"

const cspMiniApp = "default-src 'self'; script-src 'self' 'unsafe-inline' https://telegram.org; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; " +
	"img-src 'self' data: blob: https:; font-src 'self' data: https://cdn.jsdelivr.net https://fonts.gstatic.com; connect-src 'self' ws: wss:; manifest-src 'self'; worker-src 'self'; " +
	"frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'self' https://web.telegram.org https://*.telegram.org"

func isMiniAppPath(p string) bool {
	trimmed := strings.TrimRight(p, "/")
	return trimmed == "/miniapp" || strings.HasSuffix(trimmed, "/miniapp") || trimmed == "/app" || strings.HasSuffix(trimmed, "/app")
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		if isMiniAppPath(r.URL.Path) {
			h.Set("Content-Security-Policy", cspMiniApp)
		} else {
			h.Set("X-Frame-Options", "SAMEORIGIN")
			h.Set("Content-Security-Policy", csp)
		}
		h.Set("Referrer-Policy", "no-referrer")
		if strings.HasSuffix(r.URL.Path, "/sw.js") || r.URL.Path == "/sw.js" {
			h.Set("Content-Type", "application/javascript; charset=utf-8")
			h.Set("Service-Worker-Allowed", "/")
			h.Set("Cache-Control", "no-cache")
		} else if strings.HasSuffix(r.URL.Path, "/manifest.json") || r.URL.Path == "/manifest.json" {
			h.Set("Content-Type", "application/manifest+json; charset=utf-8")
			h.Set("Cache-Control", "no-cache")
		} else if strings.HasPrefix(r.URL.Path, "/api/") || strings.Contains(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		} else if strings.HasSuffix(r.URL.Path, ".png") || strings.HasSuffix(r.URL.Path, ".svg") {
			h.Set("Cache-Control", "public, max-age=86400")
		} else {
			h.Set("Cache-Control", "no-cache")
		}
		h.Set("X-Robots-Tag", "noindex, nofollow")
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("[http] recovered panic on %s %s: %v", r.Method, r.URL.Path, rec)
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}


// gzipEmbeddedFileServer serves embedded text/HTML/JS/CSS/SVG files with
// pre-cached gzip compression (~77% smaller wire transfer) and resolves clean
// root URL `/` dynamically to the active UI interface (cookie -> DB setting)
// without exposing any `.html` filename in the browser address bar.
func gzipEmbeddedFileServer(subFS fs.FS, resolveRoot func(*http.Request) string) http.Handler {
	fallback := http.FileServer(http.FS(subFS))
	var cache sync.Map // relPath -> []byte (gzipped)
	compressible := func(name string) bool {
		switch strings.ToLower(filepath.Ext(name)) {
		case ".html", ".js", ".css", ".svg", ".json":
			return true
		}
		return false
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleanP := strings.TrimRight(r.URL.Path, "/")
		isRoot := cleanP == "" || cleanP == "/miniapp" || cleanP == "/app"
		var rel string
		if isRoot {
			if resolveRoot != nil {
				rel = resolveRoot(r)
			}
			if rel == "" {
				rel = "index.html"
			}
			w.Header().Add("Vary", "Cookie, User-Agent, Sec-CH-UA-Mobile")
			w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		} else {
			rel = strings.TrimPrefix(r.URL.Path, "/")
			if strings.HasPrefix(rel, "miniapp/") {
				rel = strings.TrimPrefix(rel, "miniapp/")
			} else if strings.HasPrefix(rel, "app/") {
				rel = strings.TrimPrefix(rel, "app/")
			}
			if strings.HasSuffix(rel, "/") {
				rel += "index.html"
			}
		}

		serveFallback := func() {
			if !isRoot && rel != "" && !strings.Contains(rel, "..") && r.URL.Path != "/"+rel {
				r2 := r.Clone(r.Context())
				u2 := *r.URL
				u2.Path = "/" + rel
				r2.URL = &u2
				fallback.ServeHTTP(w, r2)
				return
			}
			fallback.ServeHTTP(w, r)
		}

		if strings.Contains(rel, "..") || !compressible(rel) {
			serveFallback()
			return
		}

		if r.Method == http.MethodHead {
			if isRoot {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				return
			}
			serveFallback()
			return
		}

		if r.Method != http.MethodGet || r.Header.Get("Range") != "" || !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			if isRoot {
				raw, err := fs.ReadFile(subFS, rel)
				if err != nil {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(raw)
				return
			}
			serveFallback()
			return
		}

		var gzBytes []byte
		if v, ok := cache.Load(rel); ok {
			gzBytes = v.([]byte)
		} else {
			raw, err := fs.ReadFile(subFS, rel)
			if err != nil {
				fallback.ServeHTTP(w, r)
				return
			}
			var buf bytes.Buffer
			gw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
			if err != nil {
				fallback.ServeHTTP(w, r)
				return
			}
			_, _ = gw.Write(raw)
			_ = gw.Close()
			gzBytes = buf.Bytes()
			cache.Store(rel, gzBytes)
		}
		if ct := mime.TypeByExtension(filepath.Ext(rel)); ct != "" {
			if strings.HasPrefix(ct, "text/") && !strings.Contains(ct, "charset") {
				ct += "; charset=utf-8"
			}
			w.Header().Set("Content-Type", ct)
		}
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Add("Vary", "Accept-Encoding")
		w.Header().Set("Content-Length", strconv.Itoa(len(gzBytes)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(gzBytes)
	})
}

func main() {
	defaultPort := flag.String("port", "2053", "Initial HTTP listen port (overridden by saved setup port)")
	dataDir := flag.String("data", "/var/lib/mcontrol", "Data directory for SQLite & encryption key")
	cliGet := flag.String("cli-get", "", "Print a setting value from SQLite and exit")
	cliSet := flag.String("cli-set", "", "Set a key=value setting in SQLite and exit")
	cliResetSettings := flag.Bool("cli-reset-settings", false, "Reset panel domain, web path, and 2FA in SQLite and exit")
	cliResetCreds := flag.Bool("cli-reset-creds", false, "Reset panel credentials using built-in bcrypt (reads password from MC_NEW_PASS or stdin) and exit")
	cliUser := flag.String("cli-user", "", "Optional new username for -cli-reset-creds")
	cliBackup := flag.String("cli-backup", "", "Write a WAL-safe panel-restorable full backup archive to the given path and exit")
	cliRestore := flag.String("cli-restore", "", "Restore a full backup archive (.zip or .mcbak) into the data directory and exit")
	cliPass := flag.String("cli-pass", "", "Optional passphrase for encrypted .mcbak backups in -cli-restore (or use MC_BACKUP_PASS)")
	flag.Parse()
	updater.SetDataDir(*dataDir)
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(75)
	}
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(256 << 20)
	}

	if *cliGet != "" {
		ro, err := db.OpenReadOnly(*dataDir)
		if err != nil {
			if os.IsNotExist(err) {
				fmt.Println("")
				return
			}
			log.Fatalf("failed to open database: %v", err)
		}
		defer ro.Close()
		fmt.Println(ro.GetSetting(*cliGet))
		return
	}

	store, err := db.Open(*dataDir)
	if err != nil {
		log.Fatalf("failed to open database: %v", err)
	}
	defer store.Close()

	if *cliSet != "" {
		k, v, ok := strings.Cut(*cliSet, "=")
		if !ok || strings.TrimSpace(k) == "" {
			log.Fatalf("invalid -cli-set format (expected key=value)")
		}
		if err := store.SetSetting(strings.TrimSpace(k), v); err != nil {
			log.Fatalf("failed to save setting: %v", err)
		}
		return
	}
	if *cliResetSettings {
		if err := store.ResetWebSettings(); err != nil {
			log.Fatalf("failed to reset panel settings: %v", err)
		}
		return
	}
	if *cliResetCreds {
		pass := os.Getenv("MC_NEW_PASS")
		if pass == "" {
			line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			pass = strings.TrimRight(line, "\r\n")
		}
		if err := store.ResetCredentials(*cliUser, pass); err != nil {
			log.Fatalf("failed to reset credentials: %v", err)
		}
		return
	}
	if *cliBackup != "" {
		saved, berr := api.New(store, *defaultPort).WriteCLIBackup(*cliBackup)
		if berr != nil {
			log.Fatalf("failed to create backup: %v", berr)
		}
		fmt.Println(saved)
		return
	}
	if *cliRestore != "" {
		pass := *cliPass
		if pass == "" {
			pass = os.Getenv("MC_BACKUP_PASS")
		}
		msg, rerr := api.New(store, *defaultPort).ApplyCLIRestore(*cliRestore, pass)
		if rerr != nil {
			log.Fatalf("failed to restore backup: %v", rerr)
		}
		fmt.Println(msg)
		return
	}

	// Sync CLI channel/beta markers (.channel / .beta_build) into SQLite on startup
	// so beta installs done via install.sh or mcontrol CLI are reflected accurately in the UI.
	if chRaw, cerr := os.ReadFile(filepath.Join(*dataDir, ".channel")); cerr == nil {
		ch := strings.TrimSpace(string(chRaw))
		if ch == "beta" {
			if store.GetSetting("beta_builds") != "1" {
				_ = store.SetSetting("beta_builds", "1")
			}
			if bRaw, berr := os.ReadFile(filepath.Join(*dataDir, ".beta_build")); berr == nil {
				if bNum, perr := strconv.Atoi(strings.TrimSpace(string(bRaw))); perr == nil && bNum > 0 {
					if curB, _ := strconv.Atoi(store.GetSetting("installed_beta_build")); curB != bNum {
						_ = store.SetInstalledBetaBuild(bNum)
					}
				}
			}
		} else if ch == "stable" {
			if curB, _ := strconv.Atoi(store.GetSetting("installed_beta_build")); curB != 0 {
				_ = store.SetInstalledBetaBuild(0)
				_ = store.SetSetting("beta_builds", "0")
			}
		}
	}

	setupDone, webPath, activePort := store.GetPanelConfig(*defaultPort)
	listenDomain, strictDomain := store.GetDomainConfig()

	innerMux := http.NewServeMux()
	apiHandler := api.New(store, activePort)
	apiHandler.Register(innerMux)
	apiHandler.StartOutboundAutoRestore()
	apiHandler.StartAutoProbe()
	apiHandler.StartTelegramBot()
	apiHandler.StartCloudflareAutoSync()
	apiHandler.StartTunnelWatchdog()
	apiHandler.StartTunnelLiveChecker()
	apiHandler.StartOpsDaemon()
	apiHandler.StartMonitorDaemon()
	apiHandler.StartProMetricsDaemon()
	apiHandler.StartLicenseDaemon()
	apiHandler.StartPostRestoreAgentSync()

	subFS, err := fs.Sub(webFS, "web")
	if err != nil {
		log.Fatalf("failed to load embedded UI: %v", err)
	}
	baseScope := "/"
	if setupDone && webPath != "" {
		baseScope = "/" + strings.Trim(webPath, "/") + "/"
	}
	// Feature flag: Ground-up MDesign Web App (PWA manifest + Mobile Web App UI) enabled
	const enableWebAppPWA = true

	innerMux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) {
		if !enableWebAppPWA {
			http.NotFound(w, r)
			return
		}
		raw, err := fs.ReadFile(subFS, "manifest.json")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		out := strings.ReplaceAll(string(raw), `"./"`, `"`+baseScope+`"`)
		out = strings.ReplaceAll(out, `"./?`, `"`+baseScope+`?`)
		out = strings.ReplaceAll(out, `"icon-`, `"`+baseScope+`icon-`)
		w.Header().Set("Content-Type", "application/manifest+json; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write([]byte(out))
	})
	redirectCleanMode := func(modeVal string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !enableWebAppPWA && modeVal == "simple" {
				modeVal = "advanced"
			}
			if modeVal != "" {
				http.SetCookie(w, &http.Cookie{
					Name:     "mc_ui_mode",
					Value:    modeVal,
					Path:     "/",
					MaxAge:   31536000,
					SameSite: http.SameSiteLaxMode,
				})
				http.SetCookie(w, &http.Cookie{
					Name:     "mc_ui_explicit",
					Value:    "1",
					Path:     "/",
					MaxAge:   31536000,
					SameSite: http.SameSiteLaxMode,
				})
			}
			http.Redirect(w, r, baseScope, http.StatusFound)
		}
	}
	innerMux.HandleFunc("/advanced-2.html", redirectCleanMode("advanced"))
	innerMux.HandleFunc("/advanced-v2.html", redirectCleanMode("advanced"))
	innerMux.HandleFunc("/simple.html", redirectCleanMode("simple"))
	innerMux.HandleFunc("/test.html", redirectCleanMode("test"))
	innerMux.HandleFunc("/index.html", redirectCleanMode("advanced"))

	isMobileBrowserRequest := func(r *http.Request) bool {
		if strings.TrimSpace(r.Header.Get("Sec-CH-UA-Mobile")) == "?1" {
			return true
		}
		ua := strings.ToLower(r.Header.Get("User-Agent"))
		if ua == "" {
			return false
		}
		if strings.Contains(ua, "iphone") || strings.Contains(ua, "ipod") ||
			strings.Contains(ua, "windows phone") || strings.Contains(ua, "iemobile") ||
			strings.Contains(ua, "opera mini") || strings.Contains(ua, "blackberry") ||
			strings.Contains(ua, "mobile safari") || strings.Contains(ua, "mobile/") {
			return true
		}
		return strings.Contains(ua, "android") && strings.Contains(ua, "mobile")
	}

	resolveRootFile := func(r *http.Request) string {
		cleanP := strings.TrimRight(r.URL.Path, "/")
		if cleanP == "/miniapp" || cleanP == "/app" {
			return "simple.html"
		}
		if !store.IsSetupDone() {
			return "index.html"
		}
		if enableWebAppPWA && r.URL.Query().Get("pwa") == "1" {
			return "simple.html"
		}
		isMob := isMobileBrowserRequest(r)
		explicitMobChoice := false
		if ec, err := r.Cookie("mc_ui_explicit"); err == nil && strings.TrimSpace(ec.Value) == "1" {
			explicitMobChoice = true
		}
		mode := ""
		if qm := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("mode"))); qm != "" {
			mode = qm
			explicitMobChoice = true
		} else if c, err := r.Cookie("mc_ui_mode"); err == nil {
			mode = strings.ToLower(strings.TrimSpace(c.Value))
		}
		// On mobile web browsers, default automatically to the Mobile WebApp (simple.html)
		// unless the user explicitly opted into Desktop/Test mode via switcher or ?mode=.
		if enableWebAppPWA && isMob && !explicitMobChoice {
			return "simple.html"
		}
		if mode == "" {
			mode = strings.ToLower(strings.TrimSpace(store.GetSetting("ui_mode")))
		}
		if mode == "test" {
			return "test.html"
		}
		if enableWebAppPWA && mode == "simple" {
			return "simple.html"
		}
		return "index.html"
	}
	innerMux.Handle("/", gzipEmbeddedFileServer(subFS, resolveRootFile))

	saasMgr, err := saas.NewManager(*dataDir, activePort, apiHandler)
	if err != nil {
		log.Fatalf("failed to initialize multi-tenant SaaS engine: %v", err)
	}
	defer saasMgr.Close()
	apiHandler.SetBeforeRestoreFunc(func() {
		_ = saasMgr.Close()
	})

	wrappedMux := saasMgr.Wrap(innerMux)
	var rootHandler http.Handler = wrappedMux
	if setupDone && webPath != "" {
		prefix := "/" + webPath
		rootHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == prefix {
				http.Redirect(w, r, prefix+"/", http.StatusMovedPermanently)
				return
			}
			if !strings.HasPrefix(r.URL.Path, prefix+"/") {
				http.NotFound(w, r)
				return
			}
			http.StripPrefix(prefix, wrappedMux).ServeHTTP(w, r)
		})
	}

	// Optional HTTPS: drop tls.crt + tls.key into the data directory and restart.
	certPath := filepath.Join(*dataDir, "tls.crt")
	keyPath := filepath.Join(*dataDir, "tls.key")
	useTLS := false
	if _, err1 := os.Stat(certPath); err1 == nil {
		if _, err2 := os.Stat(keyPath); err2 == nil {
			useTLS = true
		}
	}
	scheme := "http"
	if useTLS {
		scheme = "https"
	}

	if setupDone && listenDomain != "" && strictDomain {
		prev := rootHandler
		rootHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host := strings.ToLower(r.Host)
			if i := strings.LastIndex(host, ":"); i > 0 && !strings.HasSuffix(host, "]") {
				host = host[:i]
			}
			if host != listenDomain {
				http.NotFound(w, r)
				return
			}
			prev.ServeHTTP(w, r)
		})
	}

	finalHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/_mc_dist/") {
			saasMgr.ServeDist(w, r)
			return
		}
		if r.URL.Path == "/_mc_agent/heartbeat" {
			apiHandler.ServeAgentHeartbeat(w, r)
			return
		}
		if r.URL.Path == "/status" || strings.HasPrefix(r.URL.Path, "/status/") || r.URL.Path == "/api/public/status" || strings.HasPrefix(r.URL.Path, "/api/public/status/") {
			saasMgr.ServePublicStatus(w, r)
			return
		}
		rootHandler.ServeHTTP(w, r)
	})

	addr := ":" + activePort
	if setupDone && webPath != "" {
		log.Printf("MControl v%s listening on %s://0.0.0.0%s/%s/", version.Current, scheme, addr, webPath)
	} else {
		log.Printf("MControl v%s (First-Time Setup) listening on %s://0.0.0.0%s/", version.Current, scheme, addr)
		if tok := apiHandler.SetupToken(); tok != "" {
			log.Printf("Setup token (required once, to claim this panel): %s", tok)
		}
	}

	// Confirm healthy startup after 5s and clear pending auto-rollback marker
	time.AfterFunc(5*time.Second, func() {
		_ = os.Remove(filepath.Join(*dataDir, ".update_pending"))
	})

	srv := &http.Server{
		Addr:              addr,
		Handler:           securityHeaders(finalHandler),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Minute, // large update uploads
		IdleTimeout:       2 * time.Minute,
	}

	shutdownCh := make(chan struct{})
	var shutdownOnce sync.Once
	triggerShutdown := func() {
		shutdownOnce.Do(func() { close(shutdownCh) })
	}
	apiHandler.SetShutdownFunc(triggerShutdown)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	go func() {
		select {
		case <-sigCh:
			triggerShutdown()
		case <-shutdownCh:
		}
	}()

	srvErrCh := make(chan error, 1)
	go func() {
		var lerr error
		if useTLS {
			lerr = srv.ListenAndServeTLS(certPath, keyPath)
		} else {
			log.Printf("WARNING: serving plain HTTP. Put tls.crt/tls.key in %s (or use a reverse proxy) to protect passwords in transit.", *dataDir)
			lerr = srv.ListenAndServe()
		}
		if lerr != nil && !errors.Is(lerr, http.ErrServerClosed) {
			srvErrCh <- lerr
		}
		close(srvErrCh)
	}()

	select {
	case lerr := <-srvErrCh:
		if lerr != nil {
			log.Fatalf("server stopped: %v", lerr)
		}
	case <-shutdownCh:
		log.Printf("shutting down MControl cleanly...")
		apiHandler.Stop()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if serr := srv.Shutdown(ctx); serr != nil {
			_ = srv.Close()
		}
		cancel()
	}
}
