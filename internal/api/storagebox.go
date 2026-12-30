package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/htzserv/MControl/internal/sshclient"
)

type storageBoxFile struct {
	Name      string `json:"name"`
	Path      string `json:"path,omitempty"`
	Size      int64  `json:"size"`
	ModTime   int64  `json:"mod_time"`
	Ext       string `json:"ext"`
	IsDir     bool   `json:"is_dir,omitempty"`
	FileCount int    `json:"file_count,omitempty"`
}

// exportCertToStorageBox mirrors an issued SSL certificate into the Master Storage Box
// as an uncompressed folder: <storageBoxDir>/cert/<domain>/
func (h *Handler) exportCertToStorageBox(domain string, certPEM, keyPEM []byte) (string, error) {
	if h == nil || len(certPEM) == 0 || len(keyPEM) == 0 {
		return "", nil
	}
	dom := sanitizeCertDomain(domain)
	if dom == "" || strings.Contains(dom, "..") || strings.ContainsAny(dom, `/\ `) {
		dom = "default"
	}
	relDir := "cert/" + dom
	dstDir := filepath.Join(h.storageBoxDir(), "cert", dom)
	if err := os.MkdirAll(dstDir, 0750); err != nil {
		return "", err
	}
	files := []struct {
		name string
		data []byte
		perm os.FileMode
	}{
		{"fullchain.pem", certPEM, 0640},
		{"cert.pem", certPEM, 0640},
		{"privkey.pem", keyPEM, 0600},
		{"fullchain.key", certPEM, 0640},
		{"pem.key", keyPEM, 0600},
	}
	for _, f := range files {
		p := filepath.Join(dstDir, f.name)
		tmp := p + ".tmp"
		if err := os.WriteFile(tmp, f.data, f.perm); err != nil {
			_ = os.Remove(tmp)
			return "", err
		}
		if err := os.Rename(tmp, p); err != nil {
			_ = os.Remove(tmp)
			return "", err
		}
	}
	return relDir, nil
}

func (h *Handler) exportCertFilesToStorageBox(domain, certPath, keyPath string) {
	if h == nil {
		return
	}
	c, err1 := os.ReadFile(certPath)
	k, err2 := os.ReadFile(keyPath)
	if err1 == nil && err2 == nil && len(c) > 0 && len(k) > 0 {
		_, _ = h.exportCertToStorageBox(domain, c, k)
	}
}

func (h *Handler) storageBoxDir() string {
	return filepath.Join(h.cacheDir(), "storage-box")
}

// sanitizeStorageBoxPath validates a single filename or nested relative path (e.g. "certs/site/fullchain.pem")
// while strictly preventing path traversal, absolute paths, or NUL bytes.
func sanitizeStorageBoxPath(raw string) (string, error) {
	s := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("invalid control character in path")
		}
	}
	s = strings.TrimLeft(s, "/")
	if s == "" || len(s) > 420 {
		return "", fmt.Errorf("invalid path")
	}
	parts := strings.Split(s, "/")
	cleanParts := make([]string, 0, len(parts))
	for _, seg := range parts {
		seg = strings.TrimSpace(seg)
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." || len(seg) > 180 {
			return "", fmt.Errorf("invalid path segment")
		}
		cleanParts = append(cleanParts, seg)
	}
	if len(cleanParts) == 0 || len(cleanParts) > 16 {
		return "", fmt.Errorf("invalid path")
	}
	return strings.Join(cleanParts, "/"), nil
}

func storageBoxDirStats(dirPath string) (int64, int, int64) {
	var total int64
	var cnt int
	var latest int64
	_ = filepath.Walk(dirPath, func(p string, info os.FileInfo, err error) error {
		if err != nil || info == nil {
			return nil
		}
		if info.ModTime().Unix() > latest {
			latest = info.ModTime().Unix()
		}
		if !info.IsDir() && !strings.HasSuffix(info.Name(), ".tmp") {
			total += info.Size()
			cnt++
		}
		return nil
	})
	return total, cnt, latest
}

func (h *Handler) handleStorageBoxList(w http.ResponseWriter, r *http.Request) {
	rootDir := h.storageBoxDir()
	_ = os.MkdirAll(rootDir, 0750)
	targetDir := rootDir
	cleanSub := ""
	parentSub := ""
	if rawSub := strings.TrimSpace(r.URL.Query().Get("path")); rawSub != "" {
		c, err := sanitizeStorageBoxPath(rawSub)
		if err != nil {
			fail(w, http.StatusBadRequest, "invalid folder path")
			return
		}
		baseAbs, _ := filepath.Abs(rootDir)
		cand := filepath.Join(rootDir, filepath.FromSlash(c))
		candAbs, aerr := filepath.Abs(cand)
		if aerr != nil || !strings.HasPrefix(candAbs, baseAbs+string(filepath.Separator)) {
			fail(w, http.StatusBadRequest, "invalid folder path")
			return
		}
		info, serr := os.Stat(cand)
		if serr != nil || !info.IsDir() {
			fail(w, http.StatusNotFound, "folder not found")
			return
		}
		targetDir = cand
		cleanSub = c
		if idx := strings.LastIndex(cleanSub, "/"); idx > 0 {
			parentSub = cleanSub[:idx]
		}
	}
	entries, err := os.ReadDir(targetDir)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	files := make([]storageBoxFile, 0, len(entries))
	var totalBytes int64
	for _, e := range entries {
		nm := e.Name()
		if strings.HasPrefix(nm, ".") || strings.HasSuffix(nm, ".tmp") {
			continue
		}
		info, ierr := e.Info()
		if ierr != nil {
			continue
		}
		itemPath := nm
		if cleanSub != "" {
			itemPath = cleanSub + "/" + nm
		}
		if e.IsDir() {
			sz, cnt, latest := storageBoxDirStats(filepath.Join(targetDir, nm))
			if latest == 0 {
				latest = info.ModTime().Unix()
			}
			totalBytes += sz
			files = append(files, storageBoxFile{
				Name:      nm,
				Path:      itemPath,
				Size:      sz,
				ModTime:   latest,
				Ext:       "dir",
				IsDir:     true,
				FileCount: cnt,
			})
			continue
		}
		totalBytes += info.Size()
		files = append(files, storageBoxFile{
			Name:    nm,
			Path:    itemPath,
			Size:    info.Size(),
			ModTime: info.ModTime().Unix(),
			Ext:     strings.ToLower(strings.TrimPrefix(filepath.Ext(nm), ".")),
		})
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].IsDir != files[j].IsDir {
			return files[i].IsDir
		}
		return files[i].ModTime > files[j].ModTime
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"dir":         targetDir,
		"path":        cleanSub,
		"parent":      parentSub,
		"total_bytes": totalBytes,
		"files":       files,
	})
}

func (h *Handler) handleStorageBoxUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 132<<20)
	if err := r.ParseMultipartForm(128 << 20); err != nil {
		fail(w, http.StatusBadRequest, "failed to parse upload (max 128MB per batch): "+err.Error())
		return
	}
	dir := h.storageBoxDir()
	if err := os.MkdirAll(dir, 0750); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	fhs := r.MultipartForm.File["files"]
	if len(fhs) == 0 {
		fhs = r.MultipartForm.File["file"]
	}
	relPaths := r.MultipartForm.Value["rel_paths"]
	emptyDirs := r.MultipartForm.Value["empty_dirs"]

	if len(fhs) == 0 && len(emptyDirs) == 0 {
		fail(w, http.StatusBadRequest, "no files or folders provided")
		return
	}

	baseAbs, _ := filepath.Abs(dir)
	for _, ed := range emptyDirs {
		cleanDir, err := sanitizeStorageBoxPath(ed)
		if err != nil {
			continue
		}
		destDir := filepath.Join(dir, filepath.FromSlash(cleanDir))
		if absD, aerr := filepath.Abs(destDir); aerr == nil && strings.HasPrefix(absD, baseAbs+string(filepath.Separator)) {
			_ = os.MkdirAll(destDir, 0750)
		}
	}

	uploaded := []string{}
	for i, fh := range fhs {
		if fh.Size > 100<<20 {
			fail(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("file %q exceeds 100MB Storage Box limit", fh.Filename))
			return
		}
		rawRel := fh.Filename
		if i < len(relPaths) && strings.TrimSpace(relPaths[i]) != "" {
			rawRel = relPaths[i]
		}
		clean, err := sanitizeStorageBoxPath(rawRel)
		if err != nil {
			fail(w, http.StatusBadRequest, "invalid path: "+rawRel)
			return
		}
		dest := filepath.Join(dir, filepath.FromSlash(clean))
		absDest, aerr := filepath.Abs(dest)
		if aerr != nil || !strings.HasPrefix(absDest, baseAbs+string(filepath.Separator)) {
			fail(w, http.StatusBadRequest, "unsafe destination path")
			return
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0750); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		src, err := fh.Open()
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		tmp := dest + ".tmp"
		dst, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0640)
		if err != nil {
			src.Close()
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		_, copyErr := io.Copy(dst, io.LimitReader(src, 100<<20))
		dst.Close()
		src.Close()
		if copyErr != nil {
			_ = os.Remove(tmp)
			fail(w, http.StatusInternalServerError, copyErr.Error())
			return
		}
		if err := os.Rename(tmp, dest); err != nil {
			_ = os.Remove(tmp)
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		uploaded = append(uploaded, clean)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"uploaded": uploaded,
		"message":  fmt.Sprintf("Uploaded %d item(s) to Storage Box", len(uploaded)+len(emptyDirs)),
	})
}

func (h *Handler) handleStorageBoxDownload(w http.ResponseWriter, r *http.Request) {
	clean, err := sanitizeStorageBoxPath(r.URL.Query().Get("name"))
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	dir := h.storageBoxDir()
	p := filepath.Join(dir, filepath.FromSlash(clean))
	info, err := os.Stat(p)
	if err != nil {
		fail(w, http.StatusNotFound, "file or folder not found")
		return
	}
	if info.IsDir() {
		raw, err := tarGzDirBytes(p, 100<<20)
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		dlName := strings.ReplaceAll(filepath.Base(clean), `"`, "") + ".tar.gz"
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": dlName}))
		w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
		_, _ = w.Write(raw)
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		fail(w, http.StatusNotFound, "file not found")
		return
	}
	dlName := strings.ReplaceAll(filepath.Base(clean), `"`, "")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, dlName))
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	_, _ = w.Write(raw)
}

func (h *Handler) handleStorageBoxDelete(w http.ResponseWriter, r *http.Request) {
	clean, err := sanitizeStorageBoxPath(r.URL.Query().Get("name"))
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	dir := h.storageBoxDir()
	baseAbs, _ := filepath.Abs(dir)
	p := filepath.Join(dir, filepath.FromSlash(clean))
	absP, aerr := filepath.Abs(p)
	if aerr != nil || !strings.HasPrefix(absP, baseAbs+string(filepath.Separator)) {
		fail(w, http.StatusBadRequest, "invalid path")
		return
	}
	if _, err := os.Stat(p); err != nil {
		fail(w, http.StatusNotFound, "item not found")
		return
	}
	if err := os.RemoveAll(p); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": clean})
}

func (h *Handler) handleStorageBoxPush(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Files     []string `json:"files"`
		ServerIDs []int64  `json:"server_ids"`
		DestDir   string   `json:"dest_dir"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if len(req.Files) == 0 {
		fail(w, http.StatusBadRequest, "select at least one file or folder")
		return
	}
	if len(req.ServerIDs) == 0 {
		fail(w, http.StatusBadRequest, "select at least one target server")
		return
	}
	if strings.HasPrefix(r.Header.Get("X-MC-User"), "tenant:") {
		for _, sid := range req.ServerIDs {
			if sid == 0 {
				fail(w, http.StatusForbidden, "tenants cannot push files to Master host")
				return
			}
		}
	}
	results, nFiles, destDir, status, perr := h.storageBoxPush(req.Files, req.ServerIDs, req.DestDir)
	if perr != nil {
		fail(w, status, perr.Error())
		return
	}
	okSrvs := 0
	for _, x := range results {
		if x.OK {
			okSrvs++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       okSrvs > 0,
		"dest_dir": destDir,
		"ok_count": okSrvs,
		"total":    len(results),
		"results":  results,
		"message":  fmt.Sprintf("Copied %d file(s) to %d/%d server(s) (%s)", nFiles, okSrvs, len(results), destDir),
	})
}

type sbPushResult struct {
	ServerID   int64  `json:"server_id"`
	ServerName string `json:"server_name"`
	OK         bool   `json:"ok"`
	Copied     int    `json:"copied"`
	Error      string `json:"error,omitempty"`
}

func (h *Handler) storageBoxPush(files []string, serverIDs []int64, rawDest string) ([]sbPushResult, int, string, int, error) {
	destDir := strings.TrimSpace(rawDest)
	if destDir == "" {
		destDir = "/root"
	}
	if !strings.HasPrefix(destDir, "/") {
		destDir = "/" + destDir
	}
	destDir = filepath.ToSlash(filepath.Clean(destDir))

	type loadedFile struct {
		RelPath string
		Data    []byte
		Mode    string
	}
	dir := h.storageBoxDir()
	loaded := make([]loadedFile, 0, len(files))
	emptyDirs := []string{}
	seenRel := map[string]bool{}

	addOneFile := func(relPath, absPath string) error {
		if seenRel[relPath] {
			return nil
		}
		raw, err := os.ReadFile(absPath)
		if err != nil {
			return fmt.Errorf("file not found in Storage Box: %s", relPath)
		}
		if len(raw) > 25<<20 {
			return fmt.Errorf("file %q exceeds 25MB direct push limit", relPath)
		}
		mode := "0644"
		ext := strings.ToLower(filepath.Ext(relPath))
		if ext == ".key" || ext == ".pem" || strings.Contains(strings.ToLower(relPath), "privkey") {
			mode = "0600"
		}
		seenRel[relPath] = true
		loaded = append(loaded, loadedFile{RelPath: relPath, Data: raw, Mode: mode})
		return nil
	}

	for _, fn := range files {
		clean, err := sanitizeStorageBoxPath(fn)
		if err != nil {
			return nil, 0, destDir, http.StatusBadRequest, fmt.Errorf("invalid item: %s", fn)
		}
		fullP := filepath.Join(dir, filepath.FromSlash(clean))
		info, serr := os.Stat(fullP)
		if serr != nil {
			return nil, 0, destDir, http.StatusNotFound, fmt.Errorf("item not found in Storage Box: %s", clean)
		}
		if info.IsDir() {
			emptyDirs = append(emptyDirs, clean)
			var walkErr error
			_ = filepath.Walk(fullP, func(cur string, fi os.FileInfo, werr error) error {
				if werr != nil || fi == nil || walkErr != nil {
					return nil
				}
				rel, rerr := filepath.Rel(dir, cur)
				if rerr != nil {
					return nil
				}
				relSlash := filepath.ToSlash(rel)
				if fi.IsDir() {
					emptyDirs = append(emptyDirs, relSlash)
					return nil
				}
				if strings.HasSuffix(fi.Name(), ".tmp") {
					return nil
				}
				if aerr := addOneFile(relSlash, cur); aerr != nil {
					walkErr = aerr
				}
				return nil
			})
			if walkErr != nil {
				return nil, 0, destDir, http.StatusRequestEntityTooLarge, walkErr
			}
		} else {
			if aerr := addOneFile(clean, fullP); aerr != nil {
				return nil, 0, destDir, http.StatusRequestEntityTooLarge, aerr
			}
		}
	}

	type pushResult = sbPushResult

	results := make([]pushResult, len(serverIDs))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for i, sid := range serverIDs {
		idx, serverID := i, sid
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if serverID == 0 {
				if h.tenantMode {
					results[idx] = pushResult{ServerID: 0, ServerName: "Master Server (Local)", OK: false, Error: "tenants cannot push files to the Master host"}
					return
				}
				resOut := pushResult{ServerID: 0, ServerName: "Master Server (Local)", OK: true}
				if err := os.MkdirAll(destDir, 0755); err != nil {
					resOut.OK = false
					resOut.Error = "mkdir failed: " + err.Error()
					results[idx] = resOut
					return
				}
				for _, ed := range emptyDirs {
					_ = os.MkdirAll(filepath.Join(destDir, filepath.FromSlash(ed)), 0755)
				}
				for _, lf := range loaded {
					perm := os.FileMode(0644)
					if lf.Mode == "0600" {
						perm = 0600
					}
					dstPath := filepath.Join(destDir, filepath.FromSlash(lf.RelPath))
					_ = os.MkdirAll(filepath.Dir(dstPath), 0755)
					tmpPath := dstPath + ".mcpush.tmp"
					if err := os.WriteFile(tmpPath, lf.Data, perm); err != nil {
						resOut.OK = false
						resOut.Error = lf.RelPath + ": " + err.Error()
						break
					}
					if err := os.Rename(tmpPath, dstPath); err != nil {
						_ = os.Remove(tmpPath)
						resOut.OK = false
						resOut.Error = lf.RelPath + ": " + err.Error()
						break
					}
					resOut.Copied++
				}
				results[idx] = resOut
				return
			}
			srv, err := h.store.GetServerWithSecret(serverID)
			if err != nil || srv == nil {
				results[idx] = pushResult{ServerID: serverID, ServerName: fmt.Sprintf("#%d", serverID), OK: false, Error: "server not found"}
				return
			}
			resOut := pushResult{ServerID: srv.ID, ServerName: srv.Name, OK: true}
			var mkCmd strings.Builder
			fmt.Fprintf(&mkCmd, "mkdir -p %s", sshclient.ShQuote(destDir))
			dirSeen := map[string]bool{}
			for _, ed := range emptyDirs {
				dp := strings.TrimRight(destDir, "/") + "/" + ed
				if !dirSeen[dp] {
					dirSeen[dp] = true
					fmt.Fprintf(&mkCmd, " %s", sshclient.ShQuote(dp))
				}
			}
			for _, lf := range loaded {
				sub := filepath.ToSlash(filepath.Dir(lf.RelPath))
				if sub != "." && sub != "" {
					dp := strings.TrimRight(destDir, "/") + "/" + sub
					if !dirSeen[dp] {
						dirSeen[dp] = true
						fmt.Fprintf(&mkCmd, " %s", sshclient.ShQuote(dp))
					}
				}
			}
			if r0 := h.runOnServer(srv, mkCmd.String(), 20*time.Second); r0.Err != nil {
				resOut.OK = false
				resOut.Error = "mkdir failed: " + r0.Err.Error()
				results[idx] = resOut
				return
			}
			const chunkRaw = 36 * 1024
			for _, lf := range loaded {
				remotePath := strings.TrimRight(destDir, "/") + "/" + lf.RelPath
				tmpPath := remotePath + ".mcpush.tmp"
				if len(lf.Data) == 0 {
					rEmpty := h.runOnServer(srv, fmt.Sprintf(": > %s && chmod %s %s", sshclient.ShQuote(remotePath), lf.Mode, sshclient.ShQuote(remotePath)), 15*time.Second)
					if rEmpty.Err != nil {
						resOut.OK = false
						resOut.Error = lf.RelPath + ": " + rEmpty.Err.Error()
						break
					}
					resOut.Copied++
					continue
				}
				if rInit := h.runOnServer(srv, fmt.Sprintf(": > %s", sshclient.ShQuote(tmpPath)), 15*time.Second); rInit.Err != nil {
					resOut.OK = false
					resOut.Error = lf.RelPath + ": " + rInit.Err.Error()
					break
				}
				failed := false
				for off := 0; off < len(lf.Data); off += chunkRaw {
					end := off + chunkRaw
					if end > len(lf.Data) {
						end = len(lf.Data)
					}
					b64 := base64.StdEncoding.EncodeToString(lf.Data[off:end])
					cmd := fmt.Sprintf("base64 -d << 'MC_SB_EOF' >> %s\n%s\nMC_SB_EOF", sshclient.ShQuote(tmpPath), b64)
					if rc := h.runOnServer(srv, cmd, 30*time.Second); rc.Err != nil {
						_ = h.runOnServer(srv, fmt.Sprintf("rm -f %s", sshclient.ShQuote(tmpPath)), 8*time.Second)
						resOut.OK = false
						resOut.Error = lf.RelPath + ": " + rc.Err.Error()
						failed = true
						break
					}
				}
				if failed {
					break
				}
				finCmd := fmt.Sprintf("chmod %s %s && mv -f %s %s", lf.Mode, sshclient.ShQuote(tmpPath), sshclient.ShQuote(tmpPath), sshclient.ShQuote(remotePath))
				if rFin := h.runOnServer(srv, finCmd, 15*time.Second); rFin.Err != nil {
					_ = h.runOnServer(srv, fmt.Sprintf("rm -f %s", sshclient.ShQuote(tmpPath)), 8*time.Second)
					resOut.OK = false
					resOut.Error = lf.RelPath + ": " + rFin.Err.Error()
					break
				}
				resOut.Copied++
			}
			results[idx] = resOut
		}()
	}
	wg.Wait()

	for _, x := range results {
		if x.OK && x.ServerID != 0 {
			h.recordStorageBoxPush(x.ServerID, destDir, files)
		}
	}
	return results, len(loaded), destDir, http.StatusOK, nil
}

type sbPushRecord struct {
	DestDir string   `json:"dest_dir"`
	Files   []string `json:"files"`
}

var sbHistoryMu sync.Mutex

func sbHistoryKey(serverID int64) string { return "sb_push_" + strconv.FormatInt(serverID, 10) }

func (h *Handler) loadStorageBoxPushes(serverID int64) []sbPushRecord {
	var recs []sbPushRecord
	if raw := h.store.GetSetting(sbHistoryKey(serverID)); raw != "" {
		_ = json.Unmarshal([]byte(raw), &recs)
	}
	return recs
}

func (h *Handler) recordStorageBoxPush(serverID int64, destDir string, files []string) {
	sbHistoryMu.Lock()
	defer sbHistoryMu.Unlock()
	recs := h.loadStorageBoxPushes(serverID)
	idx := -1
	for i := range recs {
		if recs[i].DestDir == destDir {
			idx = i
			break
		}
	}
	if idx < 0 {
		recs = append(recs, sbPushRecord{DestDir: destDir})
		idx = len(recs) - 1
	}
	have := map[string]bool{}
	for _, f := range recs[idx].Files {
		have[f] = true
	}
	for _, f := range files {
		clean, err := sanitizeStorageBoxPath(f)
		if err != nil || have[clean] {
			continue
		}
		have[clean] = true
		recs[idx].Files = append(recs[idx].Files, clean)
	}
	if b, err := json.Marshal(recs); err == nil {
		_ = h.store.SetSetting(sbHistoryKey(serverID), string(b))
	}
}

// existingStorageBoxPushes returns the recorded pushes for a server, dropping items that no longer exist in the Storage Box.
func (h *Handler) existingStorageBoxPushes(serverID int64) []sbPushRecord {
	dir := h.storageBoxDir()
	var out []sbPushRecord
	for _, rec := range h.loadStorageBoxPushes(serverID) {
		kept := sbPushRecord{DestDir: rec.DestDir}
		for _, f := range rec.Files {
			if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(f))); err == nil {
				kept.Files = append(kept.Files, f)
			}
		}
		if len(kept.Files) > 0 {
			out = append(out, kept)
		}
	}
	return out
}
