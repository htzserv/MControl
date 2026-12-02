package api

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/htzserv/MControl/internal/sshclient"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

type wsTicketEntry struct {
	user    string
	expires time.Time
}

var (
	wsTicketMu sync.Mutex
	wsTickets  = map[string]wsTicketEntry{}
)

func mintWSTicket(user string) (string, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(b[:])
	now := time.Now()
	wsTicketMu.Lock()
	for k, v := range wsTickets {
		if now.After(v.expires) {
			delete(wsTickets, k)
		}
	}
	wsTickets[tok] = wsTicketEntry{user: user, expires: now.Add(20 * time.Second)}
	wsTicketMu.Unlock()
	return tok, nil
}

func consumeWSTicket(tok string) (string, bool) {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return "", false
	}
	now := time.Now()
	wsTicketMu.Lock()
	defer wsTicketMu.Unlock()
	ent, ok := wsTickets[tok]
	if !ok {
		return "", false
	}
	delete(wsTickets, tok)
	if now.After(ent.expires) {
		return "", false
	}
	return ent.user, true
}

func (h *Handler) handleWSTicket(w http.ResponseWriter, r *http.Request) {
	user := r.Header.Get("X-MC-User")
	if strings.HasPrefix(user, "viewer:") || strings.HasPrefix(user, "operator:") {
		fail(w, http.StatusForbidden, "admin privileges required for interactive terminal")
		return
	}
	ticket, err := mintWSTicket(user)
	if err != nil {
		fail(w, http.StatusInternalServerError, "failed to issue terminal ticket")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ticket": ticket, "expires_in": 20})
}

func checkWSOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

type wsConn struct {
	conn net.Conn
	br   *bufio.Reader
	wmu  sync.Mutex
}

func upgradeWebSocket(w http.ResponseWriter, r *http.Request) (*wsConn, error) {
	if !checkWSOrigin(r) {
		fail(w, http.StatusForbidden, "websocket origin mismatch")
		return nil, errors.New("websocket origin mismatch")
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return nil, errors.New("not a websocket upgrade request")
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		return nil, errors.New("missing Sec-WebSocket-Key")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("response writer does not support hijacking")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	h := sha1.Sum([]byte(key + wsGUID))
	accept := base64.StdEncoding.EncodeToString(h[:])
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := conn.Write([]byte(resp)); err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return &wsConn{conn: conn, br: rw.Reader}, nil
}

func (c *wsConn) WriteFrame(opcode byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	var hdr [10]byte
	hdr[0] = 0x80 | (opcode & 0x0F)
	n := len(payload)
	var hlen int
	switch {
	case n < 126:
		hdr[1] = byte(n)
		hlen = 2
	case n < 65536:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hlen = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hlen = 10
	}
	if _, err := c.conn.Write(hdr[:hlen]); err != nil {
		return err
	}
	if n > 0 {
		if _, err := c.conn.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func (c *wsConn) WriteText(p []byte) error {
	return c.WriteFrame(0x1, p)
}

func (c *wsConn) Close() {
	_ = c.WriteFrame(0x8, nil)
	_ = c.conn.Close()
}

func (c *wsConn) ReadMessage() (byte, []byte, error) {
	var msg []byte
	var msgOp byte
	for {
		var h [2]byte
		if _, err := io.ReadFull(c.br, h[:]); err != nil {
			return 0, nil, err
		}
		fin := (h[0] & 0x80) != 0
		op := h[0] & 0x0F
		masked := (h[1] & 0x80) != 0
		plen := uint64(h[1] & 0x7F)
		switch plen {
		case 126:
			var b [2]byte
			if _, err := io.ReadFull(c.br, b[:]); err != nil {
				return 0, nil, err
			}
			plen = uint64(binary.BigEndian.Uint16(b[:]))
		case 127:
			var b [8]byte
			if _, err := io.ReadFull(c.br, b[:]); err != nil {
				return 0, nil, err
			}
			plen = binary.BigEndian.Uint64(b[:])
		}
		if plen > 2<<20 {
			return 0, nil, errors.New("websocket frame too large")
		}
		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(c.br, maskKey[:]); err != nil {
				return 0, nil, err
			}
		}
		payload := make([]byte, plen)
		if plen > 0 {
			if _, err := io.ReadFull(c.br, payload); err != nil {
				return 0, nil, err
			}
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}
		switch op {
		case 0x8:
			return 0x8, payload, io.EOF
		case 0x9:
			_ = c.WriteFrame(0xA, payload)
			continue
		case 0xA:
			continue
		}
		if op != 0x0 {
			msgOp = op
		}
		msg = append(msg, payload...)
		if fin {
			return msgOp, msg, nil
		}
	}
}

func (h *Handler) wsAuthUser(r *http.Request) (string, bool) {
	if su, has := r.Context().Value(saasUserCtxKey{}).(string); has && su != "" {
		return su, true
	}
	if ticket := strings.TrimSpace(r.URL.Query().Get("ticket")); ticket != "" {
		if u, ok := consumeWSTicket(ticket); ok {
			return u, true
		}
	}
	tok := strings.TrimPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer ")
	if tok == "" {
		tok = strings.TrimSpace(r.URL.Query().Get("token"))
	}
	return h.verifyToken(tok)
}

type termCtrlMsg struct {
	Type string `json:"type"`
	Cols int    `json:"cols"`
	Rows int    `json:"rows"`
	Data string `json:"data"`
}

func clampTermSize(cols, rows int) (int, int) {
	if cols < 20 {
		cols = 80
	}
	if cols > 300 {
		cols = 300
	}
	if rows < 10 {
		rows = 24
	}
	if rows > 120 {
		rows = 120
	}
	return cols, rows
}

func (h *Handler) handleServerWSTerm(w http.ResponseWriter, r *http.Request) {
	user, ok := h.wsAuthUser(r)
	if !ok {
		fail(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if strings.HasPrefix(user, "viewer:") || strings.HasPrefix(user, "operator:") {
		fail(w, http.StatusForbidden, "admin privileges required to open interactive terminal")
		return
	}
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	srv, err := h.store.GetServerWithSecret(id)
	if err != nil {
		fail(w, http.StatusNotFound, "server not found")
		return
	}
	if strings.TrimSpace(srv.Password) == "" {
		fail(w, http.StatusBadRequest, "SSH credentials not saved for this server")
		return
	}

	cols, _ := strconv.Atoi(r.URL.Query().Get("cols"))
	rows, _ := strconv.Atoi(r.URL.Query().Get("rows"))
	cols, rows = clampTermSize(cols, rows)

	ws, err := upgradeWebSocket(w, r)
	if err != nil {
		log.Printf("[ws-term] upgrade failed for server %d: %v", id, err)
		return
	}
	defer ws.Close()

	_ = ws.WriteText([]byte("\x1b[36mConnecting via SSH PTY to " + srv.Host + "...\x1b[0m\r\n"))

	client, fp, err := sshclient.Dial(h.targetOfSrv(srv), 12*time.Second)
	if err != nil {
		_ = ws.WriteText([]byte("\r\n\x1b[31mSSH connection failed: " + err.Error() + "\x1b[0m\r\n"))
		return
	}
	defer client.Close()
	if fp != "" && srv.HostKey == "" {
		_ = h.store.SetHostKey(srv.ID, fp)
	}

	sess, err := client.NewSession()
	if err != nil {
		_ = ws.WriteText([]byte("\r\n\x1b[31mFailed to open SSH session: " + err.Error() + "\x1b[0m\r\n"))
		return
	}
	defer sess.Close()

	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sess.RequestPty("xterm-256color", rows, cols, modes); err != nil {
		_ = ws.WriteText([]byte("\r\n\x1b[31mPTY request failed: " + err.Error() + "\x1b[0m\r\n"))
		return
	}

	stdin, err := sess.StdinPipe()
	if err != nil {
		_ = ws.WriteText([]byte("\r\n\x1b[31mStdin pipe failed: " + err.Error() + "\x1b[0m\r\n"))
		return
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = ws.WriteText([]byte("\r\n\x1b[31mStdout pipe failed: " + err.Error() + "\x1b[0m\r\n"))
		return
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		_ = ws.WriteText([]byte("\r\n\x1b[31mStderr pipe failed: " + err.Error() + "\x1b[0m\r\n"))
		return
	}

	if err := sess.Shell(); err != nil {
		_ = ws.WriteText([]byte("\r\n\x1b[31mFailed to start shell: " + err.Error() + "\x1b[0m\r\n"))
		return
	}

	log.Printf("[ws-term] interactive PTY opened on server %d (%s) by %s", id, srv.Host, user)
	done := make(chan struct{})
	var closeOnce sync.Once
	stop := func() { closeOnce.Do(func() { close(done) }) }

	go func() {
		tk := time.NewTicker(25 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-done:
				return
			case <-tk.C:
				if err := ws.WriteFrame(0x9, []byte("mc")); err != nil {
					stop()
					return
				}
			}
		}
	}()

	pumpOut := func(rd io.Reader) {
		buf := make([]byte, 8192)
		for {
			n, rerr := rd.Read(buf)
			if n > 0 {
				if werr := ws.WriteText(buf[:n]); werr != nil {
					stop()
					return
				}
			}
			if rerr != nil {
				stop()
				return
			}
		}
	}
	go pumpOut(stdout)
	go pumpOut(stderr)

	go func() {
		defer stop()
		for {
			_, data, rerr := ws.ReadMessage()
			if rerr != nil {
				return
			}
			if len(data) == 0 {
				continue
			}
			if data[0] == '{' {
				var ctrl termCtrlMsg
				if json.Unmarshal(data, &ctrl) == nil && ctrl.Type != "" {
					switch ctrl.Type {
					case "resize":
						c, rw := clampTermSize(ctrl.Cols, ctrl.Rows)
						_ = sess.WindowChange(rw, c)
						continue
					case "input":
						if ctrl.Data != "" {
							_, _ = stdin.Write([]byte(ctrl.Data))
						}
						continue
					}
				}
			}
			if _, werr := stdin.Write(data); werr != nil {
				return
			}
		}
	}()

	go func() {
		_ = sess.Wait()
		stop()
	}()

	<-done
}

const localPtyPyScript = `
import os, pty, select, fcntl, termios, struct, signal, subprocess, sys
rows = int(os.environ.get("MC_ROWS", "26"))
cols = int(os.environ.get("MC_COLS", "96"))
master, slave = pty.openpty()
def set_sz(r, c):
    try:
        fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", r, c, 0, 0))
    except Exception:
        pass
set_sz(rows, cols)
proc = subprocess.Popen(["/bin/bash", "-i"], stdin=slave, stdout=slave, stderr=slave, preexec_fn=os.setsid, close_fds=True)
os.close(slave)
ctrl_buf = b""
watch = [0, master, 3]
try:
    while proc.poll() is None:
        try:
            rlist, _, _ = select.select(watch, [], [], 0.25)
        except InterruptedError:
            continue
        if master in rlist:
            try:
                data = os.read(master, 8192)
                if not data:
                    break
                os.write(1, data)
            except OSError:
                break
        if 0 in rlist:
            data = os.read(0, 4096)
            if not data:
                break
            os.write(master, data)
        if 3 in rlist:
            chunk = os.read(3, 256)
            if not chunk:
                watch = [fd for fd in watch if fd != 3]
            else:
                ctrl_buf += chunk
                while b"\n" in ctrl_buf:
                    line, ctrl_buf = ctrl_buf.split(b"\n", 1)
                    parts = line.decode("ascii", "ignore").strip().split()
                    if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                        set_sz(int(parts[0]), int(parts[1]))
                        try:
                            os.killpg(os.getpgid(proc.pid), signal.SIGWINCH)
                        except Exception:
                            pass
finally:
    try:
        proc.terminate()
    except Exception:
        pass
    try:
        os.close(master)
    except Exception:
        pass
`

func (h *Handler) handleLocalWSTerm(w http.ResponseWriter, r *http.Request) {
	user, ok := h.wsAuthUser(r)
	if !ok {
		fail(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if strings.HasPrefix(user, "viewer:") || strings.HasPrefix(user, "operator:") || strings.HasPrefix(user, "tenant:") {
		fail(w, http.StatusForbidden, "admin privileges required for master shell")
		return
	}

	cols, _ := strconv.Atoi(r.URL.Query().Get("cols"))
	rows, _ := strconv.Atoi(r.URL.Query().Get("rows"))
	cols, rows = clampTermSize(cols, rows)

	ws, err := upgradeWebSocket(w, r)
	if err != nil {
		return
	}
	defer ws.Close()

	var (
		cmd   *exec.Cmd
		ctrlR *os.File
		ctrlW *os.File
	)
	if py, err := exec.LookPath("python3"); err == nil {
		if rPipe, wPipe, perr := os.Pipe(); perr == nil {
			ctrlR, ctrlW = rPipe, wPipe
			cmd = exec.Command(py, "-c", localPtyPyScript)
			cmd.ExtraFiles = []*os.File{ctrlR}
		} else {
			cmd = exec.Command(py, "-c", `import pty, os; os.environ["TERM"]="xterm-256color"; pty.spawn("/bin/bash")`)
		}
	} else if sc, err := exec.LookPath("script"); err == nil {
		cmd = exec.Command(sc, "-qfec", "/bin/bash", "/dev/null")
	} else {
		cmd = exec.Command("/bin/bash", "-i")
	}
	cmd.Env = append(cmd.Environ(),
		"TERM=xterm-256color",
		"COLORTERM=truecolor",
		fmt.Sprintf("MC_COLS=%d", cols),
		fmt.Sprintf("MC_ROWS=%d", rows),
	)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		if ctrlR != nil {
			_ = ctrlR.Close()
		}
		if ctrlW != nil {
			_ = ctrlW.Close()
		}
		_ = ws.WriteText([]byte("\x1b[31mLocal PTY stdin error: " + err.Error() + "\x1b[0m\r\n"))
		return
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		if ctrlR != nil {
			_ = ctrlR.Close()
		}
		if ctrlW != nil {
			_ = ctrlW.Close()
		}
		_ = ws.WriteText([]byte("\x1b[31mLocal PTY stdout error: " + err.Error() + "\x1b[0m\r\n"))
		return
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		if ctrlR != nil {
			_ = ctrlR.Close()
		}
		if ctrlW != nil {
			_ = ctrlW.Close()
		}
		_ = ws.WriteText([]byte("\x1b[31mLocal PTY stderr error: " + err.Error() + "\x1b[0m\r\n"))
		return
	}
	if err := cmd.Start(); err != nil {
		if ctrlR != nil {
			_ = ctrlR.Close()
		}
		if ctrlW != nil {
			_ = ctrlW.Close()
		}
		_ = ws.WriteText([]byte("\x1b[31mFailed to start local PTY: " + err.Error() + "\x1b[0m\r\n"))
		return
	}
	if ctrlR != nil {
		_ = ctrlR.Close()
	}
	defer func() {
		if ctrlW != nil {
			_ = ctrlW.Close()
		}
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	log.Printf("[ws-term] interactive local PTY opened by %s (%dx%d)", user, cols, rows)
	done := make(chan struct{})
	var closeOnce sync.Once
	stop := func() { closeOnce.Do(func() { close(done) }) }

	go func() {
		tk := time.NewTicker(25 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-done:
				return
			case <-tk.C:
				if err := ws.WriteFrame(0x9, []byte("mc")); err != nil {
					stop()
					return
				}
			}
		}
	}()

	pumpOut := func(rd io.Reader) {
		buf := make([]byte, 8192)
		for {
			n, rerr := rd.Read(buf)
			if n > 0 {
				if werr := ws.WriteText(buf[:n]); werr != nil {
					stop()
					return
				}
			}
			if rerr != nil {
				stop()
				return
			}
		}
	}
	go pumpOut(stdout)
	go pumpOut(stderr)

	go func() {
		defer stop()
		for {
			_, data, rerr := ws.ReadMessage()
			if rerr != nil {
				return
			}
			if len(data) == 0 {
				continue
			}
			if data[0] == '{' {
				var ctrl termCtrlMsg
				if json.Unmarshal(data, &ctrl) == nil && ctrl.Type != "" {
					if ctrl.Type == "resize" {
						if ctrlW != nil {
							c, rw := clampTermSize(ctrl.Cols, ctrl.Rows)
							_, _ = fmt.Fprintf(ctrlW, "%d %d\n", rw, c)
						}
						continue
					}
					if ctrl.Type == "input" && ctrl.Data != "" {
						_, _ = stdin.Write([]byte(ctrl.Data))
						continue
					}
				}
			}
			if _, werr := stdin.Write(data); werr != nil {
				return
			}
		}
	}()

	go func() {
		_ = cmd.Wait()
		stop()
	}()

	<-done
}

// ── Ad-hoc Custom IP Interactive SSH PTY (one-time ticket, secret never in URL) ──

type wsCustomTicketEntry struct {
	user    string
	target  sshclient.Target
	expires time.Time
}

var (
	wsCustomMu      sync.Mutex
	wsCustomTickets = map[string]wsCustomTicketEntry{}
)

func (h *Handler) handleWSCustomTicket(w http.ResponseWriter, r *http.Request) {
	user := r.Header.Get("X-MC-User")
	if strings.HasPrefix(user, "viewer:") || strings.HasPrefix(user, "operator:") {
		fail(w, http.StatusForbidden, "admin privileges required for interactive terminal")
		return
	}
	var req struct {
		Host         string `json:"host"`
		Port         int    `json:"port"`
		Username     string `json:"username"`
		Password     string `json:"password"`
		SSHProfileID int64  `json:"ssh_profile_id"`
		UseOutbound  bool   `json:"use_outbound"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	req.Host = strings.TrimSpace(req.Host)
	if req.Host == "" {
		fail(w, http.StatusBadRequest, "host/IP is required")
		return
	}
	if req.Port <= 0 || req.Port > 65535 {
		req.Port = 22
	}
	if req.Username == "" {
		req.Username = "root"
	}
	if req.SSHProfileID > 0 {
		if prof, err := h.store.GetSSHProfileWithSecret(req.SSHProfileID); err == nil {
			req.Username = prof.Username
			if prof.Port > 0 {
				req.Port = prof.Port
			}
			req.Password = prof.Password
		}
	}
	if strings.TrimSpace(req.Password) == "" {
		fail(w, http.StatusBadRequest, "SSH password or saved profile is required")
		return
	}
	proxyAddr := ""
	if req.UseOutbound && isOutboundActive() {
		proxyAddr = fmt.Sprintf("127.0.0.1:%d", outboundSocksPort)
	}
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		fail(w, http.StatusInternalServerError, "failed to mint ticket")
		return
	}
	tok := hex.EncodeToString(b[:])
	now := time.Now()
	wsCustomMu.Lock()
	for k, v := range wsCustomTickets {
		if now.After(v.expires) {
			delete(wsCustomTickets, k)
		}
	}
	wsCustomTickets[tok] = wsCustomTicketEntry{
		user: user,
		target: sshclient.Target{
			Host:       req.Host,
			Port:       req.Port,
			User:       req.Username,
			Secret:     req.Password,
			AuthType:   "password",
			SocksProxy: proxyAddr,
		},
		expires: now.Add(25 * time.Second),
	}
	wsCustomMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ticket": tok})
}

func (h *Handler) handleCustomWSTerm(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimSpace(r.URL.Query().Get("ticket"))
	if tok == "" {
		fail(w, http.StatusUnauthorized, "missing ticket")
		return
	}
	now := time.Now()
	wsCustomMu.Lock()
	ent, ok := wsCustomTickets[tok]
	if ok {
		delete(wsCustomTickets, tok)
	}
	wsCustomMu.Unlock()
	if !ok || now.After(ent.expires) {
		fail(w, http.StatusUnauthorized, "invalid or expired ticket")
		return
	}

	cols, _ := strconv.Atoi(r.URL.Query().Get("cols"))
	rows, _ := strconv.Atoi(r.URL.Query().Get("rows"))
	cols, rows = clampTermSize(cols, rows)

	ws, err := upgradeWebSocket(w, r)
	if err != nil {
		return
	}
	defer ws.Close()

	_ = ws.WriteText([]byte("\x1b[36mConnecting via SSH PTY to " + ent.target.Host + "...\x1b[0m\r\n"))

	client, _, err := sshclient.Dial(ent.target, 12*time.Second)
	if err != nil {
		_ = ws.WriteText([]byte("\r\n\x1b[31mSSH connection failed: " + err.Error() + "\x1b[0m\r\n"))
		return
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		_ = ws.WriteText([]byte("\r\n\x1b[31mFailed to open SSH session: " + err.Error() + "\x1b[0m\r\n"))
		return
	}
	defer sess.Close()

	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sess.RequestPty("xterm-256color", rows, cols, modes); err != nil {
		_ = ws.WriteText([]byte("\r\n\x1b[31mPTY request failed: " + err.Error() + "\x1b[0m\r\n"))
		return
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		return
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		return
	}
	if err := sess.Shell(); err != nil {
		_ = ws.WriteText([]byte("\r\n\x1b[31mFailed to start shell: " + err.Error() + "\x1b[0m\r\n"))
		return
	}

	log.Printf("[ws-term] ad-hoc PTY opened to %s:%d by %s", ent.target.Host, ent.target.Port, ent.user)
	done := make(chan struct{})
	var closeOnce sync.Once
	stop := func() { closeOnce.Do(func() { close(done) }) }

	go func() {
		tk := time.NewTicker(25 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-done:
				return
			case <-tk.C:
				if err := ws.WriteFrame(0x9, []byte("mc")); err != nil {
					stop()
					return
				}
			}
		}
	}()

	pumpOut := func(rd io.Reader) {
		buf := make([]byte, 8192)
		for {
			n, rerr := rd.Read(buf)
			if n > 0 {
				if werr := ws.WriteText(buf[:n]); werr != nil {
					stop()
					return
				}
			}
			if rerr != nil {
				stop()
				return
			}
		}
	}
	go pumpOut(stdout)
	go pumpOut(stderr)

	go func() {
		defer stop()
		for {
			op, payload, rerr := ws.ReadFrame()
			if rerr != nil {
				return
			}
			if op == 0x8 {
				return
			}
			if op == 0x9 {
				_ = ws.WriteFrame(0xA, payload)
				continue
			}
			if op != 0x1 && op != 0x2 {
				continue
			}
			var msg struct {
				Type string `json:"type"`
				Data string `json:"data"`
				Cols int    `json:"cols"`
				Rows int    `json:"rows"`
			}
			if err := json.Unmarshal(payload, &msg); err != nil {
				continue
			}
			switch msg.Type {
			case "input":
				if msg.Data != "" {
					_, _ = stdin.Write([]byte(msg.Data))
				}
			case "resize":
				c, rr := clampTermSize(msg.Cols, msg.Rows)
				_ = sess.WindowChange(rr, c)
			}
		}
	}()

	<-done
	_ = sess.Close()
}
