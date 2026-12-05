package api

import (
	"encoding/base64"
	"fmt"
	"io"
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
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	ModTime int64  `json:"mod_time"`
	Ext     string `json:"ext"`
}

func (h *Handler) storageBoxDir() string {
	return filepath.Join(h.cacheDir(), "storage-box")
}

func sanitizeStorageBoxName(raw string) (string, error) {
	base := filepath.Base(strings.TrimSpace(raw))
	base = strings.ReplaceAll(base, "\x00", "")
	if base == "" || base == "." || base == ".." || strings.ContainsAny(base, `/\`) {
		return "", fmt.Errorf("invalid file name")
	}
	if len(base) > 180 {
		return "", fmt.Errorf("file name too long")
	}
	return base, nil
}

func (h *Handler) handleStorageBoxList(w http.ResponseWriter, r *http.Request) {
	dir := h.storageBoxDir()
	_ = os.MkdirAll(dir, 0750)
	entries, err := os.ReadDir(dir)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	files := make([]storageBoxFile, 0, len(entries))
	var totalBytes int64
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") || strings.HasSuffix(e.Name(), ".tmp") {
			continue
		}
		info, ierr := e.Info()
		if ierr != nil {
			continue
		}
		totalBytes += info.Size()
		files = append(files, storageBoxFile{
			Name:    e.Name(),
			Size:    info.Size(),
			ModTime: info.ModTime().Unix(),
			Ext:     strings.ToLower(strings.TrimPrefix(filepath.Ext(e.Name()), ".")),
		})
	}
	sort.Slice(files, func(i, j int) bool {
		return files[i].ModTime > files[j].ModTime
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"dir":         dir,
		"total_bytes": totalBytes,
		"files":       files,
	})
}

func (h *Handler) handleStorageBoxUpload(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(64 << 20); err != nil {
		fail(w, http.StatusBadRequest, "failed to parse upload (max 64MB): "+err.Error())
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
	if len(fhs) == 0 {
		fail(w, http.StatusBadRequest, "no files provided")
		return
	}
	uploaded := []string{}
	for _, fh := range fhs {
		if fh.Size > 50<<20 {
			fail(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("file %q exceeds 50MB Storage Box limit", fh.Filename))
			return
		}
		clean, err := sanitizeStorageBoxName(fh.Filename)
		if err != nil {
			fail(w, http.StatusBadRequest, "invalid filename: "+fh.Filename)
			return
		}
		src, err := fh.Open()
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		dest := filepath.Join(dir, clean)
		tmp := dest + ".tmp"
		dst, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0640)
		if err != nil {
			src.Close()
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		_, copyErr := io.Copy(dst, io.LimitReader(src, 50<<20))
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
		"message":  fmt.Sprintf("Uploaded %d file(s) to Storage Box", len(uploaded)),
	})
}

func (h *Handler) handleStorageBoxDownload(w http.ResponseWriter, r *http.Request) {
	clean, err := sanitizeStorageBoxName(r.URL.Query().Get("name"))
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	p := filepath.Join(h.storageBoxDir(), clean)
	raw, err := os.ReadFile(p)
	if err != nil {
		fail(w, http.StatusNotFound, "file not found")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, strings.ReplaceAll(clean, `"`, "")))
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	_, _ = w.Write(raw)
}

func (h *Handler) handleStorageBoxDelete(w http.ResponseWriter, r *http.Request) {
	clean, err := sanitizeStorageBoxName(r.URL.Query().Get("name"))
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	p := filepath.Join(h.storageBoxDir(), clean)
	if err := os.Remove(p); err != nil {
		fail(w, http.StatusNotFound, "file not found")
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
		fail(w, http.StatusBadRequest, "select at least one file")
		return
	}
	if len(req.ServerIDs) == 0 {
		fail(w, http.StatusBadRequest, "select at least one target server")
		return
	}
	destDir := strings.TrimSpace(req.DestDir)
	if destDir == "" {
		destDir = "/root"
	}
	if !strings.HasPrefix(destDir, "/") {
		destDir = "/" + destDir
	}
	destDir = filepath.ToSlash(filepath.Clean(destDir))

	type loadedFile struct {
		Name string
		Data []byte
		Mode string
	}
	dir := h.storageBoxDir()
	loaded := make([]loadedFile, 0, len(req.Files))
	for _, fn := range req.Files {
		clean, err := sanitizeStorageBoxName(fn)
		if err != nil {
			fail(w, http.StatusBadRequest, "invalid file: "+fn)
			return
		}
		raw, err := os.ReadFile(filepath.Join(dir, clean))
		if err != nil {
			fail(w, http.StatusNotFound, "file not found in Storage Box: "+clean)
			return
		}
		if len(raw) > 25<<20 {
			fail(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("file %q exceeds 25MB direct push limit", clean))
			return
		}
		mode := "0644"
		ext := strings.ToLower(filepath.Ext(clean))
		if ext == ".key" || ext == ".pem" || strings.Contains(strings.ToLower(clean), "privkey") {
			mode = "0600"
		}
		loaded = append(loaded, loadedFile{Name: clean, Data: raw, Mode: mode})
	}

	type pushResult struct {
		ServerID   int64  `json:"server_id"`
		ServerName string `json:"server_name"`
		OK         bool   `json:"ok"`
		Copied     int    `json:"copied"`
		Error      string `json:"error,omitempty"`
	}

	results := make([]pushResult, len(req.ServerIDs))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for i, sid := range req.ServerIDs {
		idx, serverID := i, sid
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if serverID == 0 {
				resOut := pushResult{ServerID: 0, ServerName: "Master Server (Local)", OK: true}
				if err := os.MkdirAll(destDir, 0755); err != nil {
					resOut.OK = false
					resOut.Error = "mkdir failed: " + err.Error()
					results[idx] = resOut
					return
				}
				for _, lf := range loaded {
					perm := os.FileMode(0644)
					if lf.Mode == "0600" {
						perm = 0600
					}
					dstPath := filepath.Join(destDir, lf.Name)
					tmpPath := dstPath + ".mcpush.tmp"
					if err := os.WriteFile(tmpPath, lf.Data, perm); err != nil {
						resOut.OK = false
						resOut.Error = lf.Name + ": " + err.Error()
						break
					}
					if err := os.Rename(tmpPath, dstPath); err != nil {
						_ = os.Remove(tmpPath)
						resOut.OK = false
						resOut.Error = lf.Name + ": " + err.Error()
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
			if r0 := h.runOnServer(srv, fmt.Sprintf("mkdir -p %s", sshclient.ShQuote(destDir)), 15*time.Second); r0.Err != nil {
				resOut.OK = false
				resOut.Error = "mkdir failed: " + r0.Err.Error()
				results[idx] = resOut
				return
			}
			const chunkRaw = 36 * 1024
			for _, lf := range loaded {
				remotePath := strings.TrimRight(destDir, "/") + "/" + lf.Name
				tmpPath := remotePath + ".mcpush.tmp"
				if len(lf.Data) == 0 {
					rEmpty := h.runOnServer(srv, fmt.Sprintf(": > %s && chmod %s %s", sshclient.ShQuote(remotePath), lf.Mode, sshclient.ShQuote(remotePath)), 15*time.Second)
					if rEmpty.Err != nil {
						resOut.OK = false
						resOut.Error = lf.Name + ": " + rEmpty.Err.Error()
						break
					}
					resOut.Copied++
					continue
				}
				if rInit := h.runOnServer(srv, fmt.Sprintf(": > %s", sshclient.ShQuote(tmpPath)), 15*time.Second); rInit.Err != nil {
					resOut.OK = false
					resOut.Error = lf.Name + ": " + rInit.Err.Error()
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
						resOut.Error = lf.Name + ": " + rc.Err.Error()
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
					resOut.Error = lf.Name + ": " + rFin.Err.Error()
					break
				}
				resOut.Copied++
			}
			results[idx] = resOut
		}()
	}
	wg.Wait()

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
		"message":  fmt.Sprintf("Copied %d file(s) to %d/%d server(s) (%s)", len(loaded), okSrvs, len(results), destDir),
	})
}
