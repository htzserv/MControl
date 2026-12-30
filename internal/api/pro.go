package api

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/htzserv/MControl/internal/db"
	"github.com/htzserv/MControl/internal/sshclient"
	"github.com/htzserv/MControl/internal/sysinfo"
)

// ── 1. Replace Server / Disaster Recovery Wizard ─────────────────────────────

func (h *Handler) handleReplaceServer(w http.ResponseWriter, r *http.Request) {
	oldID, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		NewServerID    int64 `json:"new_server_id"`
		MigrateTunnels bool  `json:"migrate_tunnels"`
		MigrateDNS     bool  `json:"migrate_dns"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.NewServerID <= 0 || req.NewServerID == oldID {
		fail(w, http.StatusBadRequest, "select a different destination server")
		return
	}
	oldSrv, err := h.store.GetServerWithSecret(oldID)
	if err != nil {
		fail(w, http.StatusNotFound, "old server not found")
		return
	}
	newSrv, err := h.store.GetServerWithSecret(req.NewServerID)
	if err != nil {
		fail(w, http.StatusNotFound, "new server not found")
		return
	}

	var logs []string
	tunnelsMigrated := 0
	dnsUpdated := 0

	if req.MigrateTunnels {
		allTuns, _ := h.store.ListTunnels()
		var affected []int64
		for _, t := range allTuns {
			if (t.IranServerID == oldID && t.ForeignServerID == req.NewServerID) ||
				(t.ForeignServerID == oldID && t.IranServerID == req.NewServerID) {
				fail(w, http.StatusConflict, fmt.Sprintf("cannot replace %s with %s because tunnel %q connects them directly", oldSrv.Name, newSrv.Name, t.Name))
				return
			}
			if t.IranServerID == oldID || t.ForeignServerID == oldID {
				affected = append(affected, t.ID)
			}
		}
		if len(affected) > 0 {
			n, err := h.store.ReplaceTunnelServerID(oldID, req.NewServerID)
			if err != nil {
				fail(w, http.StatusInternalServerError, err.Error())
				return
			}
			logs = append(logs, fmt.Sprintf("Reassigned %d tunnel reference(s) from %s -> %s", n, oldSrv.Name, newSrv.Name))
			for _, tid := range affected {
				tun, err := h.store.GetTunnel(tid)
				if err != nil {
					continue
				}
				irS, e1 := h.store.GetServerWithSecret(tun.IranServerID)
				frS, e2 := h.store.GetServerWithSecret(tun.ForeignServerID)
				if e1 != nil || e2 != nil {
					continue
				}
				ports := parseOpsPorts(tun.Ports)
				if len(ports) == 0 {
					ports = []int{443}
				}
				h.cleanupTunnelOnServers(tid, 12*time.Second, oldSrv, irS, frS)
				irCmd, frCmd := buildTunnelDeployScripts(tun, irS, frS, ports, h.panelInstanceID())
				var r1, r2 sshclient.Result
				if tun.Engine == "gost" || tun.Engine == "paqet" || (tun.Engine == "mpulse" && mpulseIsDirect(tun)) || (tun.Engine == "wattun" && !wattunIsReverse(tun)) {
					r2 = h.runOnServer(frS, frCmd, 45*time.Second)
					if r2.Err == nil {
						r1 = h.runOnServer(irS, irCmd, 45*time.Second)
					}
				} else if tun.Engine == "mpulse" || tun.Engine == "rathole" || tun.Engine == "backhaul" || (tun.Engine == "wattun" && wattunIsReverse(tun)) {
					r1 = h.runOnServer(irS, irCmd, 45*time.Second)
					if r1.Err == nil {
						r2 = h.runOnServer(frS, frCmd, 45*time.Second)
					}
				} else {
					var wg sync.WaitGroup
					wg.Add(2)
					go func() { defer wg.Done(); r1 = h.runOnServer(irS, irCmd, 45*time.Second) }()
					go func() { defer wg.Done(); r2 = h.runOnServer(frS, frCmd, 45*time.Second) }()
					wg.Wait()
				}
				if r1.Err == nil && r2.Err == nil {
					_ = h.store.UpdateTunnelStatus(tid, "active", "")
					h.clearTunnelRuntimeState(tid, false)
					h.resetSmartFailoverStreak(tid, irS.ID, frS.ID, tun.Name)
					tunnelsMigrated++
					logs = append(logs, fmt.Sprintf("✔ Redeployed tunnel %s on %s ⇄ %s", tun.Name, irS.Name, frS.Name))
				} else {
					errMsg := fmt.Sprintf("redeploy error: iran=%v foreign=%v", r1.Err, r2.Err)
					_ = h.store.UpdateTunnelStatus(tid, "error", errMsg)
					logs = append(logs, fmt.Sprintf("⚠ Tunnel %s redeploy partial error", tun.Name))
				}
			}
		} else {
			logs = append(logs, "No tunnels linked to old server.")
		}
	}

	if req.MigrateDNS {
		cache := h.loadCFCache()
		for _, rec := range cache.Records {
			if !strings.EqualFold(strings.TrimSpace(rec.Type), "A") {
				continue
			}
			matchV4 := false
			for _, part := range strings.Split(rec.Content, ",") {
				ip := strings.TrimSpace(part)
				if ip == oldSrv.Host || (oldSrv.IPv4 != "" && ip == oldSrv.IPv4) {
					matchV4 = true
					break
				}
			}
			if !matchV4 {
				continue
			}
			newIP := replaceIPInCSV(rec.Content, oldSrv.Host, oldSrv.IPv4, effectiveServerIPv4(newSrv))
			if err := h.switchDNSRecordIP(rec.ZoneID, rec.ID, rec.Type, rec.Name, newIP); err == nil {
				dnsUpdated++
				logs = append(logs, fmt.Sprintf("✔ Updated DNS %s (%s) -> %s", rec.Name, rec.Type, newIP))
			} else {
				logs = append(logs, fmt.Sprintf("✖ DNS %s update failed: %v", rec.Name, err))
			}
		}
	}

	summary := fmt.Sprintf("Replaced %s -> %s (%d tunnels, %d DNS records)", oldSrv.Name, newSrv.Name, tunnelsMigrated, dnsUpdated)
	_ = h.store.AddIncident(0, oldSrv.Name+" → "+newSrv.Name, "replace", summary, 0)
	h.sendOpsAlert("🔄 <b>Disaster Recovery Complete</b>\n" + summary)

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"tunnels_migrated": tunnelsMigrated,
		"dns_updated":      dnsUpdated,
		"message":          summary,
		"logs":             logs,
	})
}

// ── 2. Live Network Topology Map ─────────────────────────────────────────────

func (h *Handler) handleTopology(w http.ResponseWriter, r *http.Request) {
	srvs, _ := h.store.ListServers()
	tuns, _ := h.store.ListTunnels()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"servers": srvs,
		"tunnels": tuns,
	})
}

// ── 3. Multi-Node Reachability Matrix (IPv4 & IPv6) ──────────────────────────

func (h *Handler) handleReachabilityMatrix(w http.ResponseWriter, r *http.Request) {
	srvs, _ := h.store.ListServers()
	var entries, exits []db.Server
	for _, s := range srvs {
		if s.Role == "iran" {
			entries = append(entries, s)
		} else {
			exits = append(exits, s)
		}
	}
	if len(entries) == 0 || len(exits) == 0 {
		// Fallback: test all pairs among existing servers (max 6)
		entries = srvs
		exits = srvs
	}
	if len(entries) > 6 {
		entries = entries[:6]
	}
	if len(exits) > 6 {
		exits = exits[:6]
	}

	type cell struct {
		SrcID   int64  `json:"src_id"`
		SrcName string `json:"src_name"`
		DstID   int64  `json:"dst_id"`
		DstName string `json:"dst_name"`
		V4      string `json:"v4"`
		V6      string `json:"v6"`
	}
	var mu sync.Mutex
	cells := []cell{}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)

	for _, src := range entries {
		srcFull, err := h.store.GetServerWithSecret(src.ID)
		if err != nil {
			continue
		}
		for _, dst := range exits {
			if src.ID == dst.ID {
				continue
			}
			wg.Add(1)
			go func(s *db.Server, d db.Server) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				v6Target := ""
				if d.IPv6 != "" && d.IPv6 != "N/A" {
					v6Target = d.IPv6
				}
				cmd := fmt.Sprintf(`P4=$(ping -4 -c 2 -W 2 %s 2>/dev/null | awk -F'/' 'END{print ($5==""?"FILTERED":$5"ms")}')
P6="N/A"
if [ -n %s ]; then P6=$(ping -6 -c 2 -W 2 %s 2>/dev/null | awk -F'/' 'END{print ($5==""?"FILTERED":$5"ms")}'); fi
echo "P4=$P4"
echo "P6=$P6"`, sshclient.ShQuote(d.Host), sshclient.ShQuote(v6Target), sshclient.ShQuote(v6Target))
				res := h.runOnServer(s, cmd, 16*time.Second)
				kv := parseKV(res.Output)
				v4 := kv["P4"]
				if v4 == "" {
					v4 = "ERR"
				}
				v6 := kv["P6"]
				if v6 == "" {
					v6 = "N/A"
				}
				mu.Lock()
				cells = append(cells, cell{
					SrcID: s.ID, SrcName: s.Name,
					DstID: d.ID, DstName: d.Name,
					V4: v4, V6: v6,
				})
				mu.Unlock()
			}(srcFull, dst)
		}
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cells": cells})
}

// ── 4. Web File Manager (List / Read / Write / Delete) ───────────────────────

func (h *Handler) handleServerFiles(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Action  string `json:"action"` // list | read | write | mkdir | rename | copy | delete
		Path    string `json:"path"`
		NewPath string `json:"new_path"`
		Content string `json:"content"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	p := strings.TrimSpace(req.Path)
	if p == "" {
		p = "/root"
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}

	switch req.Action {
	case "read":
		cmd := fmt.Sprintf(`head -c 200000 -- %s 2>&1`, sshclient.ShQuote(p))
		res := h.runOnServer(srv, cmd, 15*time.Second)
		writeJSON(w, http.StatusOK, map[string]any{"ok": res.Err == nil, "content": res.Output, "path": p})
	case "write":
		b64 := base64.StdEncoding.EncodeToString([]byte(req.Content))
		cmd := fmt.Sprintf(`printf '%%s' %s | base64 -d > %s && printf '%%s\n' %s`, sshclient.ShQuote(b64), sshclient.ShQuote(p), sshclient.ShQuote("Saved "+p))
		res := h.runOnServer(srv, cmd, 15*time.Second)
		writeJSON(w, http.StatusOK, map[string]any{"ok": res.Err == nil, "message": strings.TrimSpace(res.Output)})
	case "mkdir":
		cmd := fmt.Sprintf(`mkdir -p -- %s 2>&1 && echo "Created folder"`, sshclient.ShQuote(p))
		res := h.runOnServer(srv, cmd, 15*time.Second)
		writeJSON(w, http.StatusOK, map[string]any{"ok": res.Err == nil, "message": strings.TrimSpace(res.Output)})
	case "rename":
		np := strings.TrimSpace(req.NewPath)
		if np == "" {
			fail(w, http.StatusBadRequest, "new_path is required")
			return
		}
		cmd := fmt.Sprintf(`mv -- %s %s 2>&1 && echo "Renamed"`, sshclient.ShQuote(p), sshclient.ShQuote(np))
		res := h.runOnServer(srv, cmd, 15*time.Second)
		writeJSON(w, http.StatusOK, map[string]any{"ok": res.Err == nil, "message": strings.TrimSpace(res.Output)})
	case "copy":
		np := strings.TrimSpace(req.NewPath)
		if np == "" {
			fail(w, http.StatusBadRequest, "new_path is required")
			return
		}
		cmd := fmt.Sprintf(`cp -a -- %s %s 2>&1 && echo "Copied"`, sshclient.ShQuote(p), sshclient.ShQuote(np))
		res := h.runOnServer(srv, cmd, 25*time.Second)
		writeJSON(w, http.StatusOK, map[string]any{"ok": res.Err == nil, "message": strings.TrimSpace(res.Output)})
	case "delete":
		if isProtectedRemotePath(p) {
			fail(w, http.StatusBadRequest, "refusing to delete protected path")
			return
		}
		cmd := fmt.Sprintf(`rm -rf -- %s 2>&1 && echo "Deleted"`, sshclient.ShQuote(cleanRemotePath(p)))
		res := h.runOnServer(srv, cmd, 20*time.Second)
		writeJSON(w, http.StatusOK, map[string]any{"ok": res.Err == nil, "message": strings.TrimSpace(res.Output)})
	default: // list
		cmd := fmt.Sprintf(`if [ ! -d %s ]; then echo "DIR_NOT_FOUND" >&2; exit 1; fi
find %s -mindepth 1 -maxdepth 1 -printf '%%y\t%%Y\t%%s\t%%f\n' 2>/dev/null | awk -F'\t' '{t=(($1=="d"||$2=="d")?"dir":"file"); print (t=="dir"?"0":"1")"\t"t"\t"$3"\t"$4}' | sort -t$'\t' -k1,1 -k4,4f | cut -f2-4 | head -n 300`, sshclient.ShQuote(p), sshclient.ShQuote(p))
		res := h.runOnServer(srv, cmd, 15*time.Second)
		if res.Err != nil && strings.TrimSpace(res.Output) == "" {
			fail(w, http.StatusBadRequest, "failed to list directory "+p+": "+res.Err.Error())
			return
		}
		if strings.Contains(res.Output, "DIR_NOT_FOUND") {
			fail(w, http.StatusNotFound, "directory not found: "+p)
			return
		}
		type entry struct {
			Type string `json:"type"`
			Size string `json:"size"`
			Name string `json:"name"`
		}
		items := []entry{}
		for _, ln := range strings.Split(res.Output, "\n") {
			parts := strings.SplitN(strings.TrimSpace(ln), "\t", 3)
			if len(parts) == 3 {
				items = append(items, entry{Type: parts[0], Size: parts[1], Name: parts[2]})
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": p, "items": items})
	}
}

func (h *Handler) handleServerFileDownload(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	p := strings.TrimSpace(r.URL.Query().Get("path"))
	if p == "" {
		fail(w, http.StatusBadRequest, "path is required")
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	wantDir := r.URL.Query().Get("dir") == "1"
	// Prefer native streaming SFTP/SSH transfer (fixes 256KB truncation & 25MB RAM cap!)
	if strings.TrimSpace(srv.Password) != "" {
		if rt, code, msg := h.resolveSFTPTarget(r, strconv.FormatInt(id, 10), nil); code == 0 {
			h.serveSFTPDownload(w, r, rt, p, wantDir)
			return
		} else {
			fail(w, code, msg)
			return
		}
	}
	var cmd, fname string
	if wantDir {
		cleanP := strings.TrimRight(filepath.Clean(p), "/")
		if cleanP == "" || cleanP == "/" {
			fail(w, http.StatusBadRequest, "cannot archive root filesystem")
			return
		}
		parent := filepath.Dir(cleanP)
		base := filepath.Base(cleanP)
		fname = base + ".tar.gz"
		cmd = fmt.Sprintf(`if [ ! -d %[1]s ]; then echo "ERR:NOT_DIR"; exit 1; fi
TMPF=$(mktemp /tmp/mctar.XXXXXX.tar.gz)
trap 'rm -f "$TMPF"' EXIT
tar -czf "$TMPF" -C %[2]s %[3]s 2>/dev/null || { echo "ERR:TAR_FAIL"; exit 1; }
SZ=$(stat -c %%s "$TMPF" 2>/dev/null || wc -c < "$TMPF")
if [ "${SZ:-0}" -gt 26214400 ]; then echo "ERR:TOO_LARGE"; exit 1; fi
base64 "$TMPF"`, sshclient.ShQuote(cleanP), sshclient.ShQuote(parent), sshclient.ShQuote(base))
	} else {
		fname = filepath.Base(p)
		cmd = fmt.Sprintf(`if [ ! -f %s ]; then echo "ERR:NOT_FILE"; exit 1; fi
SZ=$(stat -c %%s %s 2>/dev/null || wc -c < %s)
if [ "$SZ" -gt 20971520 ]; then echo "ERR:TOO_LARGE"; exit 1; fi
base64 %s`, sshclient.ShQuote(p), sshclient.ShQuote(p), sshclient.ShQuote(p), sshclient.ShQuote(p))
	}
	res := h.runOnServer(srv, cmd, 60*time.Second)
	if res.Err != nil {
		out := strings.TrimSpace(res.Output)
		if strings.Contains(out, "ERR:NOT_DIR") {
			fail(w, http.StatusBadRequest, "path is not a directory")
			return
		}
		if strings.Contains(out, "ERR:NOT_FILE") {
			fail(w, http.StatusBadRequest, "path is not a downloadable file")
			return
		}
		if strings.Contains(out, "ERR:TOO_LARGE") {
			fail(w, http.StatusRequestEntityTooLarge, "archive/file exceeds web download size limit (25MB)")
			return
		}
		fail(w, http.StatusBadGateway, "download failed: "+res.Err.Error())
		return
	}
	cleanB64 := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, res.Output)
	raw, err := base64.StdEncoding.DecodeString(cleanB64)
	if err != nil {
		fail(w, http.StatusInternalServerError, "failed to decode remote file: "+err.Error())
		return
	}
	if fname == "" || fname == "." || fname == "/" {
		fname = "download.bin"
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, strings.ReplaceAll(fname, `"`, "")))
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	_, _ = w.Write(raw)
}

func sanitizeUploadRelPath(raw string) string {
	s := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	s = strings.TrimLeft(s, "/")
	if s == "" {
		return ""
	}
	parts := strings.Split(s, "/")
	clean := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || p == "." {
			continue
		}
		if p == ".." {
			return ""
		}
		clean = append(clean, p)
	}
	return strings.Join(clean, "/")
}

func (h *Handler) handleServerFileUpload(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 68<<20)
	if err := r.ParseMultipartForm(4 << 20); err != nil {
		fail(w, http.StatusBadRequest, "failed to parse upload (max 64MB): "+err.Error())
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}()
	dir := strings.TrimSpace(r.FormValue("path"))
	if dir == "" {
		dir = "/root"
	}
	baseDir := strings.TrimRight(dir, "/")
	if baseDir == "" {
		baseDir = "/"
	}
	files := r.MultipartForm.File["file"]
	relPaths := r.MultipartForm.Value["relpath"]
	emptyDirs := r.MultipartForm.Value["empty_dir"]
	if len(files) == 0 && len(emptyDirs) == 0 {
		fail(w, http.StatusBadRequest, "no file or folder provided")
		return
	}
	// Fast streaming SFTP upload when SSH credentials are saved (single connection, atomic write)
	if strings.TrimSpace(srv.Password) != "" {
		rt, code, msg := h.resolveSFTPTarget(r, strconv.FormatInt(id, 10), nil)
		if code != 0 {
			fail(w, code, msg)
			return
		}
		cli, cleanup, derr := rt.dialSSH(r.Context())
		if derr == nil {
			defer cleanup()
			sc, scErr := openSFTP(cli)
			if sc != nil {
				defer sc.Close()
			}
			for _, ed := range emptyDirs {
				if rel := sanitizeUploadRelPath(ed); rel != "" {
					full := cleanRemotePath(baseDir + "/" + rel)
					if sc != nil && scErr == nil {
						_ = sc.MkdirAll(full)
					} else {
						_ = sshStreamCmd(cli, fmt.Sprintf("mkdir -p -- %s", sshclient.ShQuote(full)), nil, nil)
					}
				}
			}
			uploaded := make([]string, 0, len(files))
			for idx, fh := range files {
				rel := ""
				if idx < len(relPaths) {
					rel = sanitizeUploadRelPath(relPaths[idx])
				}
				if rel == "" {
					rel = sanitizeUploadRelPath(filepath.Base(fh.Filename))
				}
				if rel == "" {
					continue
				}
				f, ferr := fh.Open()
				if ferr != nil {
					fail(w, http.StatusBadRequest, "cannot read uploaded file: "+ferr.Error())
					return
				}
				dest := cleanRemotePath(baseDir + "/" + rel)
				var werr error
				if sc != nil && scErr == nil {
					if mkErr := sc.MkdirAll(filepath.ToSlash(filepath.Dir(dest))); mkErr != nil {
						_ = f.Close()
						fail(w, http.StatusBadGateway, "mkdir failed for "+rel+": "+mkErr.Error())
						return
					}
					_, werr = sc.WriteFileFrom(dest, f, sftpMaxUploadBytes, 0o644)
				} else {
					cr := &countingLimitReader{r: f, max: sftpMaxUploadBytes}
					werr = sshStreamCmd(cli, fmt.Sprintf("mkdir -p -- %s && cat > %s", sshclient.ShQuote(filepath.ToSlash(filepath.Dir(dest))), sshclient.ShQuote(dest)), cr, nil)
				}
				_ = f.Close()
				if werr != nil {
					fail(w, http.StatusBadGateway, "upload failed for "+rel+": "+werr.Error())
					return
				}
				uploaded = append(uploaded, rel)
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":      true,
				"files":   uploaded,
				"message": fmt.Sprintf("Uploaded %d file(s) to %s", len(uploaded), dir),
			})
			return
		}
	}
	// Create any explicitly requested empty directories first
	if len(emptyDirs) > 0 {
		var mkParts []string
		for _, ed := range emptyDirs {
			rel := sanitizeUploadRelPath(ed)
			if rel == "" {
				continue
			}
			full := baseDir + "/" + rel
			if baseDir == "/" {
				full = "/" + rel
			}
			mkParts = append(mkParts, sshclient.ShQuote(full))
		}
		if len(mkParts) > 0 {
			_ = h.runOnServer(srv, "mkdir -p "+strings.Join(mkParts, " "), 15*time.Second)
		}
	}
	uploaded := []string{}
	for idx, fh := range files {
		f, err := fh.Open()
		if err != nil {
			fail(w, http.StatusBadRequest, "cannot read uploaded file: "+err.Error())
			return
		}
		data, rerr := io.ReadAll(io.LimitReader(f, 25<<20))
		_ = f.Close()
		if rerr != nil {
			fail(w, http.StatusBadRequest, "read error: "+rerr.Error())
			return
		}
		rel := ""
		if idx < len(relPaths) {
			rel = sanitizeUploadRelPath(relPaths[idx])
		}
		if rel == "" {
			rel = sanitizeUploadRelPath(filepath.Base(fh.Filename))
		}
		if rel == "" {
			continue
		}
		dest := baseDir + "/" + rel
		if baseDir == "/" {
			dest = "/" + rel
		}
		destDir := filepath.Dir(dest)
		// Chunked base64 upload (<= 36KB raw per chunk -> ~48KB base64) to avoid ARG_MAX & Agent 64KB exec body limit
		const chunkRaw = 36 * 1024
		initCmd := fmt.Sprintf("mkdir -p %s && : > %s", sshclient.ShQuote(destDir), sshclient.ShQuote(dest))
		if r0 := h.runOnServer(srv, initCmd, 15*time.Second); r0.Err != nil {
			fail(w, http.StatusBadGateway, "upload init failed for "+rel+": "+r0.Err.Error())
			return
		}
		for off := 0; off < len(data); off += chunkRaw {
			end := off + chunkRaw
			if end > len(data) {
				end = len(data)
			}
			b64 := base64.StdEncoding.EncodeToString(data[off:end])
			cmd := fmt.Sprintf("base64 -d << 'MC_UPLOAD_EOF' >> %s\n%s\nMC_UPLOAD_EOF", sshclient.ShQuote(dest), b64)
			res := h.runOnServer(srv, cmd, 30*time.Second)
			if res.Err != nil {
				fail(w, http.StatusBadGateway, "upload failed for "+rel+": "+res.Err.Error())
				return
			}
		}
		uploaded = append(uploaded, rel)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"files":   uploaded,
		"message": fmt.Sprintf("Uploaded %d file(s) to %s", len(uploaded), dir),
	})
}

func isProtectedFMPath(p string) bool {
	cleanP := strings.TrimRight(filepath.Clean(p), "/")
	switch cleanP {
	case "", "/", "/etc", "/root", "/usr", "/var", "/home", "/bin", "/sbin", "/lib", "/boot", "/opt", "/tmp":
		return true
	}
	return false
}

func copyLocalRecursive(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		link, err := os.Readlink(src)
		if err != nil {
			return err
		}
		return os.Symlink(link, dst)
	}
	if info.IsDir() {
		if err := os.MkdirAll(dst, info.Mode().Perm()); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := copyLocalRecursive(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
				return err
			}
		}
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
	if err != nil {
		return err
	}
	_, cerr := io.Copy(out, in)
	_ = out.Close()
	return cerr
}

func (h *Handler) handleLocalFiles(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action  string `json:"action"` // list | read | write | mkdir | rename | copy | delete
		Path    string `json:"path"`
		NewPath string `json:"new_path"`
		Content string `json:"content"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	p := strings.TrimSpace(req.Path)
	if p == "" {
		p = "/root"
	}
	p = filepath.Clean(p)

	switch req.Action {
	case "read":
		f, err := os.Open(p)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, 200000))
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "content": string(data), "path": p})
	case "write":
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := os.WriteFile(p, []byte(req.Content), 0o644); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Saved " + p})
	case "mkdir":
		if err := os.MkdirAll(p, 0o755); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Created folder"})
	case "rename":
		np := strings.TrimSpace(req.NewPath)
		if np == "" {
			fail(w, http.StatusBadRequest, "new_path is required")
			return
		}
		if err := os.Rename(p, filepath.Clean(np)); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Renamed"})
	case "copy":
		np := strings.TrimSpace(req.NewPath)
		if np == "" {
			fail(w, http.StatusBadRequest, "new_path is required")
			return
		}
		if err := copyLocalRecursive(p, filepath.Clean(np)); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Copied"})
	case "delete":
		if isProtectedFMPath(p) {
			fail(w, http.StatusBadRequest, "refusing to delete protected path")
			return
		}
		if err := os.RemoveAll(p); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Deleted"})
	default: // list
		entries, err := os.ReadDir(p)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		type entry struct {
			Type string `json:"type"`
			Size string `json:"size"`
			Name string `json:"name"`
		}
		items := make([]entry, 0, len(entries))
		for _, e := range entries {
			typ := "file"
			sz := int64(0)
			if e.IsDir() {
				typ = "dir"
			} else if e.Type()&os.ModeSymlink != 0 {
				if st, serr := os.Stat(filepath.Join(p, e.Name())); serr == nil {
					if st.IsDir() {
						typ = "dir"
					} else {
						sz = st.Size()
					}
				}
			} else if info, err := e.Info(); err == nil {
				sz = info.Size()
			}
			items = append(items, entry{Type: typ, Size: strconv.FormatInt(sz, 10), Name: e.Name()})
		}
		sort.Slice(items, func(i, j int) bool {
			if items[i].Type != items[j].Type {
				return items[i].Type == "dir"
			}
			return strings.ToLower(items[i].Name) < strings.ToLower(items[j].Name)
		})
		if len(items) > 200 {
			items = items[:200]
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": p, "items": items})
	}
}

func tarGzDirBytes(dirPath string, maxBytes int64) ([]byte, error) {
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	rootName := filepath.Base(dirPath)
	err := filepath.Walk(dirPath, func(path string, info os.FileInfo, werr error) error {
		if werr != nil {
			return nil
		}
		if int64(buf.Len()) > maxBytes {
			return fmt.Errorf("TOO_LARGE")
		}
		rel, rerr := filepath.Rel(dirPath, path)
		if rerr != nil {
			return nil
		}
		tarName := rootName
		if rel != "." {
			tarName = filepath.ToSlash(filepath.Join(rootName, rel))
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		hdr, herr := tar.FileInfoHeader(info, "")
		if herr != nil {
			return nil
		}
		hdr.Name = tarName
		if info.IsDir() && !strings.HasSuffix(hdr.Name, "/") {
			hdr.Name += "/"
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			f, ferr := os.Open(path)
			if ferr != nil {
				return nil
			}
			_, cerr := io.Copy(tw, io.LimitReader(f, maxBytes))
			_ = f.Close()
			if cerr != nil {
				return cerr
			}
			if int64(buf.Len()) > maxBytes {
				return fmt.Errorf("TOO_LARGE")
			}
		}
		return nil
	})
	_ = tw.Close()
	_ = gzw.Close()
	if err != nil {
		return nil, err
	}
	if int64(buf.Len()) > maxBytes {
		return nil, fmt.Errorf("TOO_LARGE")
	}
	return buf.Bytes(), nil
}

func (h *Handler) handleLocalFileDownload(w http.ResponseWriter, r *http.Request) {
	p := strings.TrimSpace(r.URL.Query().Get("path"))
	if p == "" {
		fail(w, http.StatusBadRequest, "path is required")
		return
	}
	p = filepath.Clean(p)
	info, err := os.Stat(p)
	if err != nil {
		fail(w, http.StatusNotFound, "path not found")
		return
	}
	if info.IsDir() || r.URL.Query().Get("dir") == "1" {
		if !info.IsDir() || p == "/" {
			fail(w, http.StatusBadRequest, "invalid directory path")
			return
		}
		raw, terr := tarGzDirBytes(p, 25<<20)
		if terr != nil {
			if strings.Contains(terr.Error(), "TOO_LARGE") {
				fail(w, http.StatusRequestEntityTooLarge, "folder archive exceeds 25MB limit")
				return
			}
			fail(w, http.StatusInternalServerError, terr.Error())
			return
		}
		fname := filepath.Base(p) + ".tar.gz"
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, strings.ReplaceAll(fname, `"`, "")))
		w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
		_, _ = w.Write(raw)
		return
	}
	if info.Size() > 20<<20 {
		fail(w, http.StatusRequestEntityTooLarge, "file exceeds 20MB web download limit")
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	fname := filepath.Base(p)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, strings.ReplaceAll(fname, `"`, "")))
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	_, _ = w.Write(raw)
}

func (h *Handler) handleLocalFileUpload(w http.ResponseWriter, r *http.Request) {
	if h.tenantMode || strings.HasPrefix(r.Header.Get("X-MC-User"), "tenant:") {
		fail(w, http.StatusForbidden, "tenants cannot access Master host filesystem")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 68<<20)
	if err := r.ParseMultipartForm(4 << 20); err != nil {
		fail(w, http.StatusBadRequest, "failed to parse upload (max 64MB): "+err.Error())
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}()
	dir := strings.TrimSpace(r.FormValue("path"))
	if dir == "" {
		dir = "/root"
	}
	dir = filepath.Clean(dir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	files := r.MultipartForm.File["file"]
	relPaths := r.MultipartForm.Value["relpath"]
	emptyDirs := r.MultipartForm.Value["empty_dir"]
	if len(files) == 0 && len(emptyDirs) == 0 {
		fail(w, http.StatusBadRequest, "no file or folder provided")
		return
	}
	for _, ed := range emptyDirs {
		if rel := sanitizeUploadRelPath(ed); rel != "" {
			_ = os.MkdirAll(filepath.Join(dir, filepath.FromSlash(rel)), 0o755)
		}
	}
	uploaded := []string{}
	for idx, fh := range files {
		f, err := fh.Open()
		if err != nil {
			fail(w, http.StatusBadRequest, "cannot read uploaded file: "+err.Error())
			return
		}
		data, rerr := io.ReadAll(io.LimitReader(f, 25<<20))
		_ = f.Close()
		if rerr != nil {
			fail(w, http.StatusBadRequest, "read error: "+rerr.Error())
			return
		}
		rel := ""
		if idx < len(relPaths) {
			rel = sanitizeUploadRelPath(relPaths[idx])
		}
		if rel == "" {
			rel = sanitizeUploadRelPath(filepath.Base(fh.Filename))
		}
		if rel == "" {
			continue
		}
		dest := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			fail(w, http.StatusInternalServerError, "mkdir failed for "+rel+": "+err.Error())
			return
		}
		if err := os.WriteFile(dest, data, 0o644); err != nil {
			fail(w, http.StatusInternalServerError, "write failed for "+rel+": "+err.Error())
			return
		}
		uploaded = append(uploaded, rel)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"files":   uploaded,
		"message": fmt.Sprintf("Uploaded %d file(s) to %s", len(uploaded), dir),
	})
}

// ── 5. Script Vault ──────────────────────────────────────────────────────────

type VaultScript struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Command     string `json:"command"`
}

func (h *Handler) handleScriptVault(w http.ResponseWriter, r *http.Request) {
	opsMu.Lock()
	defer opsMu.Unlock()
	raw := h.getSettingDef("script_vault_json", "[]")
	var list []VaultScript
	_ = json.Unmarshal([]byte(raw), &list)
	if list == nil {
		list = []VaultScript{}
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "scripts": list})
		return
	}
	if r.Method == http.MethodDelete {
		id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		kept := []VaultScript{}
		for _, s := range list {
			if s.ID != id {
				kept = append(kept, s)
			}
		}
		b, _ := json.Marshal(kept)
		_ = h.store.SetSetting("script_vault_json", string(b))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "scripts": kept})
		return
	}
	var req VaultScript
	if !readJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.Command) == "" {
		fail(w, http.StatusBadRequest, "script name and command are required")
		return
	}
	req.ID = time.Now().UnixNano() / 1e6
	list = append(list, req)
	b, _ := json.Marshal(list)
	_ = h.store.SetSetting("script_vault_json", string(b))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "scripts": list})
}

// ── 6. Server Tags / Groups ──────────────────────────────────────────────────

func (h *Handler) handleServerTags(w http.ResponseWriter, r *http.Request) {
	opsMu.Lock()
	defer opsMu.Unlock()
	raw := h.getSettingDef("server_tags_json", "{}")
	m := map[string][]string{}
	_ = json.Unmarshal([]byte(raw), &m)
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "tags": m})
		return
	}
	var req struct {
		ServerID int64    `json:"server_id"`
		Tags     []string `json:"tags"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	clean := []string{}
	for _, t := range req.Tags {
		t = strings.TrimSpace(t)
		if t != "" {
			clean = append(clean, t)
		}
	}
	key := strconv.FormatInt(req.ServerID, 10)
	if len(clean) == 0 {
		delete(m, key)
	} else {
		m[key] = clean
	}
	b, _ := json.Marshal(m)
	_ = h.store.SetSetting("server_tags_json", string(b))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "tags": m})
}

// ── 7. Bandwidth Quota Guard ─────────────────────────────────────────────────

type ServerQuota struct {
	ServerID      int64   `json:"server_id"`
	Provider      string  `json:"provider"`
	ExpiryDate    string  `json:"expiry_date"` // YYYY-MM-DD
	WarnDays      int     `json:"warn_days"`
	LimitGB       float64 `json:"limit_gb"`
	UsedGB        float64 `json:"used_gb"`
	ResetDay      int     `json:"reset_day"`
	LastMonth     int     `json:"last_month"`
	Alerted80     bool    `json:"alerted_80"`
	Alerted95     bool    `json:"alerted_95"`
	AlertedExpiry bool    `json:"alerted_expiry"`
}

func (h *Handler) loadQuotas() map[string]ServerQuota {
	raw := h.getSettingDef("server_quotas_json", "{}")
	m := map[string]ServerQuota{}
	_ = json.Unmarshal([]byte(raw), &m)
	return m
}

func (h *Handler) saveQuotas(m map[string]ServerQuota) {
	b, _ := json.Marshal(m)
	_ = h.store.SetSetting("server_quotas_json", string(b))
}

func (h *Handler) handleQuotas(w http.ResponseWriter, r *http.Request) {
	opsMu.Lock()
	defer opsMu.Unlock()
	m := h.loadQuotas()
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "quotas": m})
		return
	}
	var req ServerQuota
	if !readJSON(w, r, &req) {
		return
	}
	key := strconv.FormatInt(req.ServerID, 10)
	req.Provider = strings.TrimSpace(req.Provider)
	req.ExpiryDate = strings.TrimSpace(req.ExpiryDate)
	if req.LimitGB <= 0 && req.ExpiryDate == "" && req.Provider == "" {
		delete(m, key)
	} else {
		if req.ResetDay < 1 || req.ResetDay > 28 {
			req.ResetDay = 1
		}
		if req.WarnDays <= 0 {
			req.WarnDays = 3
		}
		if cur, ok := m[key]; ok {
			if req.UsedGB <= 0 && cur.UsedGB > 0 && req.LimitGB > 0 {
				req.UsedGB = cur.UsedGB
			}
			req.LastMonth = cur.LastMonth
			if cur.ExpiryDate == req.ExpiryDate {
				req.AlertedExpiry = cur.AlertedExpiry
			}
		} else if time.Now().Day() >= req.ResetDay {
			req.LastMonth = int(time.Now().Month())
		}
		m[key] = req
	}
	h.saveQuotas(m)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "quotas": m})
}

// ── 8. DNS Auto-Failover Test Switch ─────────────────────────────────────────

func (h *Handler) handleFailoverTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RuleID int64 `json:"rule_id"`
		ToBack bool  `json:"to_backup"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	opsMu.Lock()
	auto := h.loadOpsAuto()
	opsMu.Unlock()
	for i := range auto.FailoverRules {
		rule := &auto.FailoverRules[i]
		if rule.ID != req.RuleID {
			continue
		}
		targetSrvID := rule.PrimaryServerID
		if req.ToBack {
			targetSrvID = rule.BackupServerID
		}
		srv, err := h.store.GetServerWithSecret(targetSrvID)
		if err != nil {
			fail(w, http.StatusNotFound, "target server not found")
			return
		}
		newIP := srv.Host
		if rule.RecordType == "AAAA" && srv.IPv6 != "" && srv.IPv6 != "N/A" {
			newIP = srv.IPv6
		}
		if err := h.switchDNSRecordIP(rule.ZoneID, rule.RecordID, rule.RecordType, rule.RecordName, newIP); err != nil {
			fail(w, http.StatusBadGateway, err.Error())
			return
		}
		opsMu.Lock()
		freshAuto := h.loadOpsAuto()
		for j := range freshAuto.FailoverRules {
			if freshAuto.FailoverRules[j].ID == req.RuleID {
				freshAuto.FailoverRules[j].ActiveOnBackup = req.ToBack
				break
			}
		}
		h.saveOpsAuto(freshAuto)
		opsMu.Unlock()
		_ = h.store.AddIncident(0, rule.RecordName, "failover", fmt.Sprintf("Manual DNS switch -> %s (%s)", newIP, srv.Name), 0)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": fmt.Sprintf("Switched %s -> %s (%s)", rule.RecordName, newIP, srv.Name)})
		return
	}
	fail(w, http.StatusNotFound, "failover rule not found")
}

// ── 9. Auto SSL Cert Sync ────────────────────────────────────────────────────

func (h *Handler) handleSSLSync(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ServerIDs []int64 `json:"server_ids"`
		CertPEM   string  `json:"cert_pem"`
		KeyPEM    string  `json:"key_pem"`
		DestDir   string  `json:"dest_dir"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if len(req.ServerIDs) == 0 {
		fail(w, http.StatusBadRequest, "select at least one server")
		return
	}
	cert := strings.TrimSpace(req.CertPEM)
	key := strings.TrimSpace(req.KeyPEM)
	if cert == "" || key == "" {
		b1, e1 := os.ReadFile(filepath.Join(h.store.DataDir(), "tls.crt"))
		b2, e2 := os.ReadFile(filepath.Join(h.store.DataDir(), "tls.key"))
		if e1 != nil || e2 != nil {
			fail(w, http.StatusBadRequest, "Master TLS cert not found; paste Cert & Key PEM manually")
			return
		}
		cert = string(b1)
		key = string(b2)
	}
	dest := strings.TrimSpace(req.DestDir)
	if dest == "" {
		dest = "/etc/mcontrol/ssl"
	}
	cB64 := base64.StdEncoding.EncodeToString([]byte(cert))
	kB64 := base64.StdEncoding.EncodeToString([]byte(key))
	cmd := fmt.Sprintf(`mkdir -p %s && printf '%%s' %s | base64 -d > %s/fullchain.pem && printf '%%s' %s | base64 -d > %s/privkey.pem && chmod 600 %s/privkey.pem && printf '%%s\n' %s`,
		sshclient.ShQuote(dest), sshclient.ShQuote(cB64), sshclient.ShQuote(dest), sshclient.ShQuote(kB64), sshclient.ShQuote(dest), sshclient.ShQuote(dest), sshclient.ShQuote("SSL synced to "+dest))

	var logs []string
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, sid := range req.ServerIDs {
		wg.Add(1)
		go func(id int64) {
			defer wg.Done()
			srv, err := h.store.GetServerWithSecret(id)
			if err != nil {
				return
			}
			res := h.runOnServer(srv, cmd, 20*time.Second)
			mu.Lock()
			if res.Err == nil {
				logs = append(logs, "✔ "+srv.Name+": "+strings.TrimSpace(res.Output))
			} else {
				logs = append(logs, "✖ "+srv.Name+": "+res.Err.Error())
			}
			mu.Unlock()
		}(sid)
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "logs": logs, "message": fmt.Sprintf("Synced SSL to %d server(s).", len(logs))})
}

// ── 10. 3x-ui / Marzban Active Inbound Port Sync ─────────────────────────────

func (h *Handler) handlePanelPortSync(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PanelType string `json:"panel_type"` // 3x-ui | marzban
		BaseURL   string `json:"base_url"`
		Username  string `json:"username"`
		Password  string `json:"password"`
		Insecure  bool   `json:"allow_insecure"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	base := strings.TrimRight(strings.TrimSpace(req.BaseURL), "/")
	if base == "" || req.Username == "" || req.Password == "" {
		fail(w, http.StatusBadRequest, "panel URL, username, and password are required")
		return
	}
	jar, _ := cookiejar.New(nil)
	tr := &http.Transport{}
	if h.tenantMode {
		tr = publicOnlyTransport()
	}
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: req.Insecure}
	if !req.Insecure && strings.HasPrefix(strings.ToLower(base), "https://") {
		// Verify the certificate before any password leaves this machine.
		probe := &http.Client{Timeout: 10 * time.Second, Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := probe.Get(base)
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "bad_certificate": true, "error": "TLS certificate is not trusted: " + certErr.Error()})
			return
		}
		if err == nil {
			_ = resp.Body.Close()
		}
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Timeout:   15 * time.Second,
		Jar:       jar,
		Transport: tr,
	}

	portsSet := map[int]bool{}
	ports := []int{}
	addPort := func(p int) {
		if p > 0 && p <= 65535 && !portsSet[p] {
			portsSet[p] = true
			ports = append(ports, p)
		}
	}

	if req.PanelType == "marzban" {
		form := url.Values{"username": {req.Username}, "password": {req.Password}}
		resp, err := client.PostForm(base+"/api/admin/token", form)
		if err != nil {
			fail(w, http.StatusBadGateway, "Marzban login failed: "+err.Error())
			return
		}
		defer resp.Body.Close()
		var tokRes struct {
			AccessToken string `json:"access_token"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&tokRes)
		if tokRes.AccessToken == "" {
			fail(w, http.StatusBadGateway, "Marzban authentication failed (check username/password)")
			return
		}
		ireq, _ := http.NewRequest(http.MethodGet, base+"/api/inbounds", nil)
		ireq.Header.Set("Authorization", "Bearer "+tokRes.AccessToken)
		iresp, err := client.Do(ireq)
		if err != nil {
			fail(w, http.StatusBadGateway, err.Error())
			return
		}
		defer iresp.Body.Close()
		var raw map[string][]struct {
			Port int `json:"port"`
		}
		_ = json.NewDecoder(io.LimitReader(iresp.Body, 4<<20)).Decode(&raw)
		for _, arr := range raw {
			for _, inb := range arr {
				addPort(inb.Port)
			}
		}
	} else {
		// 3x-ui
		body, _ := json.Marshal(map[string]string{"username": req.Username, "password": req.Password})
		resp, err := client.Post(base+"/login", "application/json", bytes.NewReader(body))
		if err != nil {
			fail(w, http.StatusBadGateway, "3x-ui login failed: "+err.Error())
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()

		iresp, err := client.Get(base + "/panel/api/inbounds/list")
		if err != nil {
			fail(w, http.StatusBadGateway, "3x-ui list failed: "+err.Error())
			return
		}
		defer iresp.Body.Close()
		var listRes struct {
			Success bool `json:"success"`
			Obj     []struct {
				Port   int  `json:"port"`
				Enable bool `json:"enable"`
			} `json:"obj"`
		}
		if err := json.NewDecoder(io.LimitReader(iresp.Body, 4<<20)).Decode(&listRes); err != nil || !listRes.Success {
			fail(w, http.StatusBadGateway, "3x-ui authentication or API response failed (check username/password)")
			return
		}
		for _, inb := range listRes.Obj {
			if inb.Enable {
				addPort(inb.Port)
			}
		}
	}

	strs := make([]string, 0, len(ports))
	for _, p := range ports {
		strs = append(strs, strconv.Itoa(p))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"ports":     ports,
		"ports_csv": strings.Join(strs, ","),
		"count":     len(ports),
	})
}

// ── 11. 24h / 7d Metrics History + Sampler Daemon ────────────────────────────

func parsePct(s string) float64 {
	s = strings.TrimSpace(strings.TrimSuffix(s, "%"))
	v, _ := strconv.ParseFloat(s, 64)
	return v
}

func parseMs(s string) float64 {
	s = strings.TrimSpace(strings.TrimSuffix(strings.ToLower(s), "ms"))
	v, _ := strconv.ParseFloat(strings.TrimSpace(s), 64)
	return v
}

func (h *Handler) handleMetricsHistory(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	if target == "" {
		target = "master"
	}
	rng := r.URL.Query().Get("range")
	dur := int64(86400)
	switch rng {
	case "1h":
		dur = 3600
	case "6h":
		dur = 6 * 3600
	case "12h":
		dur = 12 * 3600
	case "7d":
		dur = 7 * 86400
	}
	pts, err := h.store.ListMetricPoints(target, time.Now().Unix()-dur)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "target": target, "points": pts})
}

func (h *Handler) StartProMetricsDaemon() {
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				fmt.Printf("[pro-metrics] recovered panic: %v\n", rec)
			}
		}()
		lastPrune := time.Now()
		for {
			if h.isStopped() {
				return
			}
			// Sample Master
			st := sysinfo.Collect()
			_ = h.store.AddMetricPoint("master", st.CPUPercent, st.RAMPercent, 0, int64(st.NetRxTotal), int64(st.NetTxTotal))

			// Sample Servers + check Bandwidth Quota Guard
			srvs, _ := h.store.ListServers()
			nowT := time.Now()
			curMonth := int(nowT.Month())
			daysInMonth := time.Date(nowT.Year(), nowT.Month()+1, 0, 0, 0, 0, 0, nowT.Location()).Day()
			var pendingAlerts []string
			opsMu.Lock()
			quotas := h.loadQuotas()
			qChanged := false
			for _, s := range srvs {
				_ = h.store.AddMetricPoint(fmt.Sprintf("srv:%d", s.ID), parsePct(s.CPU), parsePct(s.RAM), parseMs(s.PingMs), 0, 0)
				key := strconv.FormatInt(s.ID, 10)
				if q, ok := quotas[key]; ok {
					if q.LimitGB > 0 {
						resetDay := q.ResetDay
						if resetDay < 1 {
							resetDay = 1
						}
						if resetDay > daysInMonth {
							resetDay = daysInMonth
						}
						if q.LastMonth != curMonth && nowT.Day() >= resetDay {
							q.UsedGB = 0
							q.LastMonth = curMonth
							q.Alerted80 = false
							q.Alerted95 = false
							qChanged = true
						}
						pct := (q.UsedGB / q.LimitGB) * 100.0
						if pct >= 95 && !q.Alerted95 {
							q.Alerted95 = true
							qChanged = true
							msg := fmt.Sprintf("🚨 Bandwidth Quota 95%% reached on %s (%.1f / %.1f GB)", s.Name, q.UsedGB, q.LimitGB)
							_ = h.store.AddIncident(0, s.Name, "quota", msg, 0)
							pendingAlerts = append(pendingAlerts, msg)
						} else if pct >= 80 && !q.Alerted80 {
							q.Alerted80 = true
							qChanged = true
							msg := fmt.Sprintf("⚠️ Bandwidth Quota 80%% reached on %s (%.1f / %.1f GB)", s.Name, q.UsedGB, q.LimitGB)
							_ = h.store.AddIncident(0, s.Name, "quota", msg, 0)
							pendingAlerts = append(pendingAlerts, msg)
						}
					}
					if q.ExpiryDate != "" && !q.AlertedExpiry {
						if expT, err := time.Parse("2006-01-02", q.ExpiryDate); err == nil {
							daysLeft := int(time.Until(expT).Hours() / 24)
							warn := q.WarnDays
							if warn <= 0 {
								warn = 3
							}
							if daysLeft <= warn {
								q.AlertedExpiry = true
								qChanged = true
								msg := fmt.Sprintf("📅 VPS Expiry Alert: %s (%s) expires on %s (%d days left)", s.Name, q.Provider, q.ExpiryDate, daysLeft)
								_ = h.store.AddIncident(0, s.Name, "expiry", msg, 0)
								pendingAlerts = append(pendingAlerts, msg)
							}
						}
					}
					quotas[key] = q
				}
			}
			if qChanged {
				h.saveQuotas(quotas)
			}
			opsMu.Unlock()
			for _, msg := range pendingAlerts {
				h.sendOpsAlert(msg)
			}

			if time.Since(lastPrune) > 6*time.Hour {
				lastPrune = time.Now()
				h.store.PruneMetricPoints(7)
			}
			select {
			case <-h.stopCh:
				return
			case <-time.After(2 * time.Minute):
			}
		}
	}()
}

// ── 12. MikroTik RouterOS GRE / IP6GRE Config Generator ──────────────────────

func (h *Handler) handleTunnelMikrotik(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	tun, err := h.store.GetTunnel(id)
	if err != nil {
		fail(w, http.StatusNotFound, "tunnel not found")
		return
	}
	iranSrv, _ := h.store.GetServerWithSecret(tun.IranServerID)
	forSrv, _ := h.store.GetServerWithSecret(tun.ForeignServerID)
	localIP := "YOUR_MIKROTIK_PUBLIC_IP"
	remoteIP := "FOREIGN_SERVER_IP"
	if iranSrv != nil {
		localIP = iranSrv.Host
		if tun.Engine == "ip6gre" && iranSrv.IPv6 != "" && iranSrv.IPv6 != "N/A" {
			localIP = iranSrv.IPv6
		}
	}
	if forSrv != nil {
		remoteIP = forSrv.Host
		if tun.Engine == "ip6gre" && forSrv.IPv6 != "" && forSrv.IPv6 != "N/A" {
			remoteIP = forSrv.IPv6
		}
	}
	sub := tun.Subnet
	if sub == "" {
		sub = "10.10.10"
	}
	ifName := "mcontrol-" + tun.Name
	var script string
	switch tun.Engine {
	case "ip6gre":
		script = fmt.Sprintf(`# MikroTik RouterOS v7 — IPv6 GRE Tunnel (%s)
/interface gre6 add name=%s local-address=%s remote-address=%s mtu=1420 clamp-tcp-mss=yes disabled=no
/ip address add address=%s.1/30 interface=%s
/ip firewall mangle add chain=forward out-interface=%s protocol=tcp tcp-flags=syn action=change-mss new-mss=clamp-to-pmtu
/ip firewall mangle add chain=forward in-interface=%s protocol=tcp tcp-flags=syn action=change-mss new-mss=clamp-to-pmtu
# Test peer: /ping %s.2`, tun.Name, ifName, localIP, remoteIP, sub, ifName, ifName, ifName, sub)
	case "ipip":
		script = fmt.Sprintf(`# MikroTik RouterOS v7 — IPIP Tunnel (%s)
/interface ipip add name=%s local-address=%s remote-address=%s mtu=1420 clamp-tcp-mss=yes disabled=no
/ip address add address=%s.1/30 interface=%s
/ip firewall mangle add chain=forward out-interface=%s protocol=tcp tcp-flags=syn action=change-mss new-mss=clamp-to-pmtu
# Test peer: /ping %s.2`, tun.Name, ifName, localIP, remoteIP, sub, ifName, ifName, sub)
	case "vxlan":
		vni := 100 + tun.ID
		script = fmt.Sprintf(`# MikroTik RouterOS v7 — VXLAN Tunnel (%s)
/interface vxlan add name=%s vni=%d port=%d local-address=%s mtu=1420
/interface vxlan vteps add interface=%s remote-ip=%s
/ip address add address=%s.1/30 interface=%s
# Test peer: /ping %s.2`, tun.Name, ifName, vni, tun.TunnelPort, localIP, ifName, remoteIP, sub, ifName, sub)
	default:
		script = fmt.Sprintf(`# MikroTik RouterOS v7 — GRE Tunnel (%s)
/interface gre add name=%s local-address=%s remote-address=%s mtu=1420 clamp-tcp-mss=yes keepalive=10s,5 disabled=no
/ip address add address=%s.1/30 interface=%s
/ip firewall mangle add chain=forward out-interface=%s protocol=tcp tcp-flags=syn action=change-mss new-mss=clamp-to-pmtu
/ip firewall mangle add chain=forward in-interface=%s protocol=tcp tcp-flags=syn action=change-mss new-mss=clamp-to-pmtu
# Test peer: /ping %s.2`, tun.Name, ifName, localIP, remoteIP, sub, ifName, ifName, ifName, sub)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "script": script})
}


// handleEdgeIPScan tests candidate Cloudflare/ArvanCloud edge IPs from a chosen Iran server (or Master)
// and returns the fastest clean IPs sorted by TCP/TLS connect latency.
func (h *Handler) handleEdgeIPScan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ServerID int64  `json:"server_id"` // 0 = run on Master
		Provider string `json:"provider"`  // "cloudflare" | "arvan" | "custom"
		Custom   string `json:"custom"`    // optional comma/newline-separated IPs
		Port     int    `json:"port"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.Port <= 0 || req.Port > 65535 {
		req.Port = 443
	}
	var ips []string
	if strings.TrimSpace(req.Custom) != "" {
		for _, tok := range strings.FieldsFunc(req.Custom, func(c rune) bool { return c == ',' || c == '\n' || c == ' ' || c == '\t' }) {
			tok = strings.TrimSpace(tok)
			if net.ParseIP(tok) != nil {
				ips = append(ips, tok)
			}
		}
	}
	if len(ips) == 0 {
		if req.Provider == "arvan" {
			ips = []string{
				"185.143.232.1", "185.143.233.1", "185.143.234.1", "185.143.235.1",
				"185.143.232.10", "185.143.233.10", "185.143.234.10", "185.143.235.10",
				"94.101.182.1", "94.101.182.10", "2.144.3.128", "89.45.48.64",
			}
		} else {
			ips = []string{
				"104.16.132.229", "104.16.133.229", "104.17.147.22", "104.17.148.22",
				"104.18.2.161", "104.18.3.161", "104.19.193.29", "104.21.12.1",
				"162.159.135.42", "162.159.136.42", "162.159.137.85", "162.159.138.85",
				"172.64.150.1", "172.64.155.1", "172.67.1.1", "172.67.70.1",
				"188.114.96.3", "188.114.97.3", "188.114.98.3", "188.114.99.3",
			}
		}
	}
	if len(ips) > 32 {
		ips = ips[:32]
	}

	type scanItem struct {
		IP        string  `json:"ip"`
		LatencyMs float64 `json:"latency_ms"`
		OK        bool    `json:"ok"`
	}

	var results []scanItem
	if req.ServerID > 0 {
		srv, err := h.store.GetServerWithSecret(req.ServerID)
		if err != nil {
			fail(w, http.StatusNotFound, "server not found")
			return
		}
		pyList := strings.Join(ips, ",")
		cmd := fmt.Sprintf(`python3 -c '
import concurrent.futures, socket, time
ips=%q.split(",")
port=%d
def test(ip):
 t0=time.time()
 try:
  s=socket.create_connection((ip, port), timeout=1.8)
  ms=round((time.time()-t0)*1000, 1)
  s.close()
  return (ip, ms, 1)
 except Exception:
  return (ip, 9999.0, 0)
with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
 res=sorted(ex.map(test, ips), key=lambda x: (0 if x[2] else 1, x[1]))
for ip, ms, ok in res:
 print(f"{ip}|{ms}|{ok}")
'`, pyList, req.Port)
		out := h.runOnServer(srv, cmd, 25*time.Second)
		if out.Err != nil && strings.TrimSpace(out.Output) == "" {
			fail(w, http.StatusBadGateway, "edge scan failed on server: "+out.Err.Error())
			return
		}
		for _, ln := range strings.Split(strings.TrimSpace(out.Output), "\n") {
			p := strings.Split(strings.TrimSpace(ln), "|")
			if len(p) == 3 {
				ms, _ := strconv.ParseFloat(p[1], 64)
				results = append(results, scanItem{IP: p[0], LatencyMs: ms, OK: p[2] == "1"})
			}
		}
	} else {
		var mu sync.Mutex
		var wg sync.WaitGroup
		for _, ip := range ips {
			ip := ip
			wg.Add(1)
			go func() {
				defer wg.Done()
				t0 := time.Now()
				c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(req.Port)), 1800*time.Millisecond)
				item := scanItem{IP: ip, LatencyMs: 9999, OK: false}
				if err == nil {
					item.OK = true
					item.LatencyMs = float64(int(time.Since(t0).Microseconds()/100)) / 10.0
					_ = c.Close()
				}
				mu.Lock()
				results = append(results, item)
				mu.Unlock()
			}()
		}
		wg.Wait()
		sort.Slice(results, func(i, j int) bool {
			if results[i].OK != results[j].OK {
				return results[i].OK
			}
			return results[i].LatencyMs < results[j].LatencyMs
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "results": results})
}

// ── Server-to-Server File Copy (SFTP) ────────────────────────────────────────

func (h *Handler) handleCopyFileBetweenServers(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SrcServer string `json:"src_server"` // "local" or server ID string
		SrcPath   string `json:"src_path"`
		DstServer string `json:"dst_server"` // "local" or server ID string
		DstPath   string `json:"dst_path"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	req.SrcServer = strings.TrimSpace(req.SrcServer)
	req.DstServer = strings.TrimSpace(req.DstServer)
	req.SrcPath = strings.TrimSpace(req.SrcPath)
	req.DstPath = strings.TrimSpace(req.DstPath)
	if req.SrcPath == "" || req.DstPath == "" {
		fail(w, http.StatusBadRequest, "source path and destination path are required")
		return
	}
	if strings.HasSuffix(req.DstPath, "/") {
		req.DstPath = strings.TrimRight(req.DstPath, "/") + "/" + filepath.Base(req.SrcPath)
	}
	if req.SrcServer == "" {
		req.SrcServer = "local"
	}
	if req.DstServer == "" {
		req.DstServer = "local"
	}
	if strings.HasPrefix(r.Header.Get("X-MC-User"), "tenant:") && (req.SrcServer == "local" || req.DstServer == "local") {
		fail(w, http.StatusForbidden, "tenants cannot access Master host filesystem")
		return
	}
	if req.SrcServer == req.DstServer && req.SrcPath == req.DstPath {
		fail(w, http.StatusBadRequest, "source and destination cannot be identical")
		return
	}
	if isProtectedFMPath(req.DstPath) {
		fail(w, http.StatusBadRequest, "cannot overwrite protected system directory")
		return
	}

	// Prefer native streaming SFTP/SSH transfer (supports up to 256MB without 256KB base64 truncation!)
	if srcRT, sCode, _ := h.resolveSFTPTarget(r, req.SrcServer, nil); sCode == 0 {
		if dstRT, dCode, _ := h.resolveSFTPTarget(r, req.DstServer, nil); dCode == 0 {
			if (srcRT.IsLocal || srcRT.HasSSH) && (dstRT.IsLocal || dstRT.HasSSH) {
				sp := cleanRemotePath(req.SrcPath)
				dp := cleanRemotePath(req.DstPath)
				n, terr := h.transferOneItem(r.Context(), srcRT, sp, dstRT, dp, false)
				if terr != nil {
					fail(w, http.StatusBadGateway, "transfer failed: "+terr.Error())
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{
					"ok":      true,
					"bytes":   n,
					"message": fmt.Sprintf("Copied %s (%s) to %s", filepath.Base(sp), fmtTunBytes(uint64(n)), dp),
				})
				return
			}
		}
	}

	// 1. Read source file or directory (as tar.gz) bytes (max 25MB)
	var data []byte
	isDir := false
	const maxCopyBytes = 25 << 20
	cleanSrc := strings.TrimRight(filepath.Clean(req.SrcPath), "/")
	cleanDst := strings.TrimRight(filepath.Clean(req.DstPath), "/")
	if cleanSrc == "" {
		cleanSrc = "/"
	}
	if cleanDst == "" {
		cleanDst = "/"
	}

	if req.SrcServer == "local" {
		info, err := os.Stat(cleanSrc)
		if err != nil {
			fail(w, http.StatusBadRequest, "source path not found on Master")
			return
		}
		if info.IsDir() {
			if cleanSrc == "/" {
				fail(w, http.StatusBadRequest, "cannot copy root filesystem")
				return
			}
			isDir = true
			if req.DstServer == "local" {
				if cleanDst == cleanSrc || strings.HasPrefix(cleanDst, cleanSrc+"/") {
					fail(w, http.StatusBadRequest, "cannot copy a folder into itself")
					return
				}
				if err := copyLocalRecursive(cleanSrc, cleanDst); err != nil {
					fail(w, http.StatusInternalServerError, "local folder copy failed: "+err.Error())
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{
					"ok":      true,
					"is_dir":  true,
					"message": fmt.Sprintf("Copied folder %s to %s", filepath.Base(cleanSrc), cleanDst),
				})
				return
			}
			raw, terr := tarGzDirBytes(cleanSrc, maxCopyBytes)
			if terr != nil {
				if strings.Contains(terr.Error(), "TOO_LARGE") {
					fail(w, http.StatusRequestEntityTooLarge, "source folder archive exceeds 25MB copy limit")
					return
				}
				fail(w, http.StatusInternalServerError, "failed to archive folder: "+terr.Error())
				return
			}
			data = raw
		} else {
			if info.Size() > maxCopyBytes {
				fail(w, http.StatusRequestEntityTooLarge, "source file exceeds 25MB copy limit")
				return
			}
			b, err := os.ReadFile(cleanSrc)
			if err != nil {
				fail(w, http.StatusInternalServerError, "failed to read local file: "+err.Error())
				return
			}
			data = b
		}
	} else {
		sid, err := strconv.ParseInt(req.SrcServer, 10, 64)
		if err != nil || sid <= 0 {
			fail(w, http.StatusBadRequest, "invalid source server id")
			return
		}
		srv, err := h.store.GetServerWithSecret(sid)
		if err != nil {
			fail(w, http.StatusNotFound, "source server not found")
			return
		}
		parent := filepath.Dir(cleanSrc)
		base := filepath.Base(cleanSrc)
		cmd := fmt.Sprintf(`if [ -d %[1]s ]; then
  if [ %[1]s = "/" ]; then echo "ERR:ROOT_DIR"; exit 1; fi
  TMPF=$(mktemp /tmp/mcs2s.XXXXXX.tar.gz)
  trap 'rm -f "$TMPF"' EXIT
  tar -czf "$TMPF" -C %[2]s %[3]s 2>/dev/null || { echo "ERR:TAR_FAIL"; exit 1; }
  SZ=$(stat -c %%s "$TMPF" 2>/dev/null || wc -c < "$TMPF")
  if [ "${SZ:-0}" -gt %[4]d ]; then echo "ERR:TOO_LARGE"; exit 1; fi
  echo "MC_S2S_TYPE:DIR"
  base64 "$TMPF"
elif [ -f %[1]s ]; then
  SZ=$(stat -c %%s %[1]s 2>/dev/null || wc -c < %[1]s)
  if [ "${SZ:-0}" -gt %[4]d ]; then echo "ERR:TOO_LARGE"; exit 1; fi
  echo "MC_S2S_TYPE:FILE"
  base64 %[1]s
else
  echo "ERR:NOT_FOUND"; exit 1
fi`, sshclient.ShQuote(cleanSrc), sshclient.ShQuote(parent), sshclient.ShQuote(base), maxCopyBytes)
		res := h.runOnServer(srv, cmd, 60*time.Second)
		if res.Err != nil {
			out := strings.TrimSpace(res.Output)
			if strings.Contains(out, "ERR:NOT_FOUND") {
				fail(w, http.StatusNotFound, "source path not found on source server")
				return
			}
			if strings.Contains(out, "ERR:TOO_LARGE") {
				fail(w, http.StatusRequestEntityTooLarge, "source exceeds 25MB copy limit")
				return
			}
			fail(w, http.StatusBadGateway, "failed to read from source server: "+res.Err.Error())
			return
		}
		payloadOut := res.Output
		if idx := strings.Index(payloadOut, "MC_S2S_TYPE:DIR"); idx >= 0 {
			isDir = true
			payloadOut = payloadOut[idx+len("MC_S2S_TYPE:DIR"):]
		} else if idx := strings.Index(payloadOut, "MC_S2S_TYPE:FILE"); idx >= 0 {
			payloadOut = payloadOut[idx+len("MC_S2S_TYPE:FILE"):]
		}
		cleanB64 := strings.Map(func(r rune) rune {
			if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, payloadOut)
		raw, err := base64.StdEncoding.DecodeString(cleanB64)
		if err != nil {
			fail(w, http.StatusInternalServerError, "failed to decode source payload: "+err.Error())
			return
		}
		data = raw
	}

	// 2. Write file or extract folder archive on destination server
	if req.DstServer == "local" {
		if isDir {
			dstParent := filepath.Dir(cleanDst)
			if err := extractTarGzSafe(data, dstParent, 80<<20); err != nil {
				fail(w, http.StatusInternalServerError, "extract folder on Master failed: "+err.Error())
				return
			}
		} else {
			if err := os.MkdirAll(filepath.Dir(cleanDst), 0755); err != nil {
				fail(w, http.StatusInternalServerError, "mkdir failed: "+err.Error())
				return
			}
			if err := os.WriteFile(cleanDst, data, 0644); err != nil {
				fail(w, http.StatusInternalServerError, "write local file failed: "+err.Error())
				return
			}
		}
	} else {
		did, err := strconv.ParseInt(req.DstServer, 10, 64)
		if err != nil || did <= 0 {
			fail(w, http.StatusBadRequest, "invalid destination server id")
			return
		}
		dstSrv, err := h.store.GetServerWithSecret(did)
		if err != nil {
			fail(w, http.StatusNotFound, "destination server not found")
			return
		}
		dstDir := filepath.Dir(cleanDst)
		remoteTarget := cleanDst
		if isDir {
			remoteTarget = fmt.Sprintf("/tmp/mc-s2s-dir-%d.tar.gz", time.Now().UnixNano())
		}
		initCmd := fmt.Sprintf("mkdir -p %s && : > %s", sshclient.ShQuote(dstDir), sshclient.ShQuote(remoteTarget))
		if r0 := h.runOnServer(dstSrv, initCmd, 15*time.Second); r0.Err != nil {
			fail(w, http.StatusBadGateway, "destination init failed: "+r0.Err.Error())
			return
		}
		const chunkRaw = 36 * 1024
		for off := 0; off < len(data); off += chunkRaw {
			end := off + chunkRaw
			if end > len(data) {
				end = len(data)
			}
			b64 := base64.StdEncoding.EncodeToString(data[off:end])
			cmd := fmt.Sprintf("base64 -d << 'MC_S2S_EOF' >> %s\n%s\nMC_S2S_EOF", sshclient.ShQuote(remoteTarget), b64)
			if res := h.runOnServer(dstSrv, cmd, 30*time.Second); res.Err != nil {
				if isDir {
					_ = h.runOnServer(dstSrv, fmt.Sprintf("rm -f %s", sshclient.ShQuote(remoteTarget)), 8*time.Second)
				}
				fail(w, http.StatusBadGateway, "transfer failed: "+res.Err.Error())
				return
			}
		}
		if isDir {
			extCmd := fmt.Sprintf("tar -xzf %s -C %s && rm -f %s", sshclient.ShQuote(remoteTarget), sshclient.ShQuote(dstDir), sshclient.ShQuote(remoteTarget))
			if rext := h.runOnServer(dstSrv, extCmd, 45*time.Second); rext.Err != nil {
				_ = h.runOnServer(dstSrv, fmt.Sprintf("rm -f %s", sshclient.ShQuote(remoteTarget)), 8*time.Second)
				fail(w, http.StatusBadGateway, "extract folder on destination failed: "+rext.Err.Error())
				return
			}
		}
	}

	kindLbl := "bytes"
	msg := fmt.Sprintf("Copied %d %s to %s", len(data), kindLbl, cleanDst)
	if isDir {
		msg = fmt.Sprintf("Copied folder %s (%d bytes archive) to %s", filepath.Base(cleanSrc), len(data), cleanDst)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"is_dir":  isDir,
		"bytes":   len(data),
		"message": msg,
	})
}

func extractTarGzSafe(gzBytes []byte, destParent string, maxBytes int64) error {
	if err := os.MkdirAll(destParent, 0755); err != nil {
		return err
	}
	baseAbs, err := filepath.Abs(destParent)
	if err != nil {
		return err
	}
	gzr, err := gzip.NewReader(bytes.NewReader(gzBytes))
	if err != nil {
		return err
	}
	defer gzr.Close()
	tr := tar.NewReader(gzr)
	var total int64
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		cleanRel := filepath.Clean(strings.TrimLeft(filepath.ToSlash(hdr.Name), "/"))
		if cleanRel == "." || cleanRel == "" || strings.HasPrefix(cleanRel, "..") || strings.Contains(cleanRel, "../") {
			continue
		}
		target := filepath.Join(destParent, filepath.FromSlash(cleanRel))
		absT, aerr := filepath.Abs(target)
		if aerr != nil || (!strings.HasPrefix(absT, baseAbs+string(filepath.Separator)) && absT != baseAbs) {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0755); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
				return err
			}
			perm := os.FileMode(hdr.Mode) & 0777
			if perm == 0 {
				perm = 0644
			}
			f, ferr := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
			if ferr != nil {
				return ferr
			}
			n, cerr := io.Copy(f, io.LimitReader(tr, maxBytes-total+1))
			_ = f.Close()
			if cerr != nil {
				return cerr
			}
			total += n
			if total > maxBytes {
				return fmt.Errorf("extracted folder exceeds size limit")
			}
		}
	}
	return nil
}
