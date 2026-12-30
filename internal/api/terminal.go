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
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/htzserv/MControl/internal/sshclient"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

const (
	ptyReplayCap    = 128 * 1024      // 128 KB scrollback buffer kept on Master while client is offline
	ptyIdleTimeout  = 5 * time.Minute // Auto-close any terminal after 5 minutes with no typed input
	ptyDetachMaxAge = 5 * time.Minute // Also cap detached retention to the 5-minute idle timeout
)

type wsTicketEntry struct {
	handler *Handler
	user    string
	expires time.Time
}

var (
	wsTicketMu sync.Mutex
	wsTickets  = map[string]wsTicketEntry{}
)

func mintWSTicket(h *Handler, user string) (string, error) {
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
	wsTickets[tok] = wsTicketEntry{handler: h, user: user, expires: now.Add(25 * time.Second)}
	wsTicketMu.Unlock()
	return tok, nil
}

func consumeWSTicket(h *Handler, tok string) (string, bool) {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return "", false
	}
	now := time.Now()
	wsTicketMu.Lock()
	defer wsTicketMu.Unlock()
	ent, ok := wsTickets[tok]
	if !ok || ent.handler != h {
		return "", false
	}
	delete(wsTickets, tok)
	if now.After(ent.expires) {
		return "", false
	}
	return ent.user, true
}

// HasWSTicket reports whether tok is a valid, unexpired WebSocket ticket owned by this Handler.
func (h *Handler) HasWSTicket(tok string) bool {
	tok = strings.TrimSpace(tok)
	if h == nil || tok == "" {
		return false
	}
	now := time.Now()
	wsTicketMu.Lock()
	ent, ok := wsTickets[tok]
	wsTicketMu.Unlock()
	if ok && ent.handler == h && !now.After(ent.expires) {
		return true
	}
	wsCustomMu.Lock()
	cent, cok := wsCustomTickets[tok]
	wsCustomMu.Unlock()
	return cok && cent.handler == h && !now.After(cent.expires)
}

func (h *Handler) handleWSTicket(w http.ResponseWriter, r *http.Request) {
	user := r.Header.Get("X-MC-User")
	if strings.HasPrefix(user, "viewer:") || strings.HasPrefix(user, "operator:") {
		fail(w, http.StatusForbidden, "admin privileges required for interactive terminal")
		return
	}
	ticket, err := mintWSTicket(h, user)
	if err != nil {
		fail(w, http.StatusInternalServerError, "failed to issue terminal ticket")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ticket": ticket, "expires_in": 25})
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
	_ = c.conn.SetWriteDeadline(time.Now().Add(12 * time.Second))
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
		_ = c.conn.SetReadDeadline(time.Now().Add(50 * time.Second))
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
		if op >= 0x8 && plen > 125 {
			return 0, nil, errors.New("websocket control frame too large")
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
		if len(msg)+len(payload) > 2<<20 {
			return 0, nil, errors.New("websocket message too large")
		}
		msg = append(msg, payload...)
		if fin {
			return msgOp, msg, nil
		}
	}
}

func isRestrictedWSRole(user string) bool {
	return strings.HasPrefix(user, "viewer:") || strings.HasPrefix(user, "operator:")
}

func (h *Handler) wsAuthUser(r *http.Request) (string, bool) {
	if h.lic != nil {
		if locked, _ := h.lic.IsLocked(); locked {
			return "", false
		}
	}
	if su, has := r.Context().Value(saasUserCtxKey{}).(string); has && su != "" {
		if isRestrictedWSRole(su) {
			return "", false
		}
		return su, true
	}
	if ticket := strings.TrimSpace(r.URL.Query().Get("ticket")); ticket != "" {
		if u, ok := consumeWSTicket(h, ticket); ok {
			if isRestrictedWSRole(u) {
				return "", false
			}
			return u, true
		}
	}
	tok := strings.TrimPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer ")
	u, ok := h.verifyToken(tok)
	if !ok || isRestrictedWSRole(u) {
		return "", false
	}
	return u, true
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

// ── Persistent Resumable Backend PTY Session Registry ────────────────────────
// Keeps SSH & local PTY sessions alive on the Master server even when the user's
// local internet drops, buffering recent output so reconnecting resumes seamlessly.

type persistentPTY struct {
	id          string
	user        string
	kind        string // "server" | "custom" | "local"
	serverID    int64
	label       string
	writeFn    func([]byte) error
	resizeFn   func(cols, rows int)
	killFn     func()
	doneCh     chan struct{}
	closeOnce  sync.Once
	mu         sync.Mutex
	ws         *wsConn
	buf        []byte
	closed      bool
	detachedAt  time.Time
	lastInputAt time.Time
}

var (
	ptyRegMu         sync.Mutex
	ptySessions      = map[string]*persistentPTY{}
	ptyReaperOnce    sync.Once
)

func sanitizePTYSessionID(raw string) string {
	raw = strings.TrimSpace(raw)
	if len(raw) < 6 || len(raw) > 64 {
		return ""
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
		if !ok {
			return ""
		}
	}
	return raw
}

func ensurePTYReaper() {
	ptyReaperOnce.Do(func() {
		go func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[ws-term] pty reaper panic recovered: %v", r)
				}
			}()
			tk := time.NewTicker(10 * time.Second)
			defer tk.Stop()
			for range tk.C {
				now := time.Now()
				type staleItem struct {
					s    *persistentPTY
					idle bool
				}
				var stale []staleItem
				ptyRegMu.Lock()
				for k, s := range ptySessions {
					s.mu.Lock()
					isIdle := !s.closed && !s.lastInputAt.IsZero() && now.Sub(s.lastInputAt) >= ptyIdleTimeout
					isDetachedOld := s.ws == nil && !s.detachedAt.IsZero() && now.Sub(s.detachedAt) >= ptyDetachMaxAge
					isDead := s.closed || isIdle || isDetachedOld
					s.mu.Unlock()
					if isDead {
						delete(ptySessions, k)
						stale = append(stale, staleItem{s: s, idle: isIdle})
					}
				}
				ptyRegMu.Unlock()
				for _, it := range stale {
					if it.idle {
						it.s.CloseWithNotice("\r\n\x1b[33m[Idle timeout (5m) — terminal closed automatically]\x1b[0m\r\n")
					} else {
						it.s.Terminate()
					}
				}
			}
		}()
	})
}

const (
	maxPTYPerUser = 12
	maxPTYGlobal  = 64
)

func checkPTYCapacity(user string) error {
	ptyRegMu.Lock()
	defer ptyRegMu.Unlock()
	if len(ptySessions) >= maxPTYGlobal {
		return errors.New("global interactive terminal session limit reached")
	}
	cnt := 0
	for _, s := range ptySessions {
		if s.user == user {
			cnt++
		}
	}
	if cnt >= maxPTYPerUser {
		return errors.New("per-user interactive terminal session limit reached (max 12)")
	}
	return nil
}

func newPersistentPTY(sid, user, kind string, serverID int64, label string, writeFn func([]byte) error, resizeFn func(int, int), killFn func()) *persistentPTY {
	ensurePTYReaper()
	if sid == "" {
		var b [10]byte
		_, _ = rand.Read(b[:])
		sid = "ps_" + hex.EncodeToString(b[:])
	}
	s := &persistentPTY{
		id:          sid,
		user:        user,
		kind:        kind,
		serverID:    serverID,
		label:       label,
		writeFn:     writeFn,
		resizeFn:    resizeFn,
		killFn:      killFn,
		doneCh:      make(chan struct{}),
		lastInputAt: time.Now(),
	}
	var old *persistentPTY
	ptyRegMu.Lock()
	if prev := ptySessions[sid]; prev != nil {
		if prev.user == user {
			old = prev
		} else {
			// Prevent cross-user session ID collision/hijacking by minting a fresh sid.
			var b [10]byte
			_, _ = rand.Read(b[:])
			sid = "ps_" + hex.EncodeToString(b[:])
			s.id = sid
		}
	}
	ptySessions[sid] = s
	ptyRegMu.Unlock()
	if old != nil && old != s {
		old.Terminate()
	}
	return s
}

func lookupLivePTY(sid, user, kind string, serverID int64) *persistentPTY {
	sid = sanitizePTYSessionID(sid)
	if sid == "" {
		return nil
	}
	ptyRegMu.Lock()
	s := ptySessions[sid]
	ptyRegMu.Unlock()
	if s == nil {
		return nil
	}
	if s.user != user || (kind != "" && s.kind != kind) || (kind == "server" && serverID > 0 && s.serverID != serverID) {
		return nil
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return nil
	}
	return s
}

func (s *persistentPTY) PushOutput(chunk []byte) {
	if len(chunk) == 0 {
		return
	}
	s.mu.Lock()
	s.buf = append(s.buf, chunk...)
	if len(s.buf) > ptyReplayCap {
		s.buf = append([]byte(nil), s.buf[len(s.buf)-ptyReplayCap:]...)
	}
	ws := s.ws
	s.mu.Unlock()
	if ws != nil {
		if err := ws.WriteText(chunk); err != nil {
			s.detachWS(ws)
			ws.Close()
		}
	}
}

func (s *persistentPTY) detachWS(ws *wsConn) {
	s.mu.Lock()
	if s.ws == ws {
		s.ws = nil
		s.detachedAt = time.Now()
	}
	s.mu.Unlock()
}

func (s *persistentPTY) CloseWithNotice(notice string) {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		ws := s.ws
		s.ws = nil
		s.mu.Unlock()

		ptyRegMu.Lock()
		if ptySessions[s.id] == s {
			delete(ptySessions, s.id)
		}
		ptyRegMu.Unlock()

		close(s.doneCh)
		if ws != nil {
			if notice != "" {
				_ = ws.WriteText([]byte(notice))
			}
			ws.Close()
		}
		if s.killFn != nil {
			s.killFn()
		}
	})
}

func (s *persistentPTY) Finish() {
	s.CloseWithNotice("\r\n\x1b[33m[Remote shell exited]\x1b[0m\r\n")
}

func (s *persistentPTY) TouchInput() {
	s.mu.Lock()
	s.lastInputAt = time.Now()
	s.mu.Unlock()
}

func (s *persistentPTY) Terminate() {
	s.Finish()
}

// ServeWS attaches a browser WebSocket to this persistent PTY session, replaying buffered output
// if re-attaching after an internet drop, and leaves the underlying PTY alive if the WS drops.
func (s *persistentPTY) ServeWS(ws *wsConn, cols, rows int, isReattach bool) {
	// Detach any previous socket & reset idle/detach timers first
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = ws.WriteText([]byte("\r\n\x1b[33m[Remote shell exited]\x1b[0m\r\n"))
		ws.Close()
		return
	}
	prevWS := s.ws
	s.ws = nil
	s.detachedAt = time.Time{}
	s.lastInputAt = time.Now()
	s.mu.Unlock()

	if prevWS != nil && prevWS != ws {
		prevWS.Close()
	}

	// Drain buffered scrollback in exact order BEFORE binding s.ws so live PushOutput can never interleave or duplicate
	sent := 0
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = ws.WriteText([]byte("\r\n\x1b[33m[Remote shell exited]\x1b[0m\r\n"))
			ws.Close()
			return
		}
		if sent > len(s.buf) {
			sent = len(s.buf)
		}
		if len(s.buf) == sent {
			s.ws = ws
			s.detachedAt = time.Time{}
			s.lastInputAt = time.Now()
			s.mu.Unlock()
			break
		}
		chunk := append([]byte(nil), s.buf[sent:]...)
		sent = len(s.buf)
		s.mu.Unlock()

		if err := ws.WriteText(chunk); err != nil {
			s.mu.Lock()
			if s.ws == nil {
				s.detachedAt = time.Now()
			}
			s.mu.Unlock()
			ws.Close()
			return
		}
	}
	if s.resizeFn != nil {
		s.resizeFn(cols, rows)
	}
	if isReattach {
		log.Printf("[ws-term] resumed persistent %s PTY (%s, sid=%s) for %s", s.kind, s.label, s.id, s.user)
	}

	wsDone := make(chan struct{})
	var wsDoneOnce sync.Once
	stopWS := func() { wsDoneOnce.Do(func() { close(wsDone) }) }

	// Periodic WebSocket keepalive ping (detects dropped local internet quickly)
	go func() {
		tk := time.NewTicker(15 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-wsDone:
				return
			case <-s.doneCh:
				return
			case <-tk.C:
				if err := ws.WriteFrame(0x9, []byte("mc")); err != nil {
					stopWS()
					ws.Close()
					return
				}
			}
		}
	}()

	// Forward user keyboard / resize frames to the persistent PTY
	go func() {
		defer stopWS()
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
						if s.resizeFn != nil {
							s.resizeFn(c, rw)
						}
						continue
					case "input":
						if ctrl.Data != "" && s.writeFn != nil {
							s.TouchInput()
							if err := s.writeFn([]byte(ctrl.Data)); err != nil {
								s.Finish()
								return
							}
						}
						continue
					}
				}
			}
			if s.writeFn != nil {
				s.TouchInput()
				if err := s.writeFn(data); err != nil {
					s.Finish()
					return
				}
			}
		}
	}()

	select {
	case <-wsDone:
		// Browser WS closed (e.g. internet dropped) -> detach cleanly and KEEP PTY RUNNING!
		s.detachWS(ws)
		ws.Close()
	case <-s.doneCh:
		// Remote shell exited -> already cleaned up by Finish()
		stopWS()
	}
}

func (h *Handler) handleWSTermClose(w http.ResponseWriter, r *http.Request) {
	user := r.Header.Get("X-MC-User")
	var req struct {
		SID string `json:"sid"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	sid := sanitizePTYSessionID(req.SID)
	if sid == "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	if s := lookupLivePTY(sid, user, "", 0); s != nil {
		s.Terminate()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func startSSHPersistentPTY(sid, user, kind string, serverID int64, label string, target sshclient.Target, cols, rows int, ws *wsConn, onHostKey func(string)) {
	_ = ws.WriteText([]byte("\x1b[36mConnecting via SSH PTY to " + label + "...\x1b[0m\r\n"))

	client, fp, err := sshclient.Dial(target, 12*time.Second)
	if err != nil {
		_ = ws.WriteText([]byte("\r\n\x1b[31mSSH connection failed: " + err.Error() + "\x1b[0m\r\n"))
		ws.Close()
		return
	}
	if fp != "" && onHostKey != nil {
		onHostKey(fp)
	}

	sess, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		_ = ws.WriteText([]byte("\r\n\x1b[31mFailed to open SSH session: " + err.Error() + "\x1b[0m\r\n"))
		ws.Close()
		return
	}

	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sess.RequestPty("xterm-256color", rows, cols, modes); err != nil {
		_ = sess.Close()
		_ = client.Close()
		_ = ws.WriteText([]byte("\r\n\x1b[31mPTY request failed: " + err.Error() + "\x1b[0m\r\n"))
		ws.Close()
		return
	}

	stdin, err := sess.StdinPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		_ = ws.WriteText([]byte("\r\n\x1b[31mStdin pipe failed: " + err.Error() + "\x1b[0m\r\n"))
		ws.Close()
		return
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		_ = ws.WriteText([]byte("\r\n\x1b[31mStdout pipe failed: " + err.Error() + "\x1b[0m\r\n"))
		ws.Close()
		return
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		_ = ws.WriteText([]byte("\r\n\x1b[31mStderr pipe failed: " + err.Error() + "\x1b[0m\r\n"))
		ws.Close()
		return
	}

	if err := sess.Shell(); err != nil {
		_ = sess.Close()
		_ = client.Close()
		_ = ws.WriteText([]byte("\r\n\x1b[31mFailed to start shell: " + err.Error() + "\x1b[0m\r\n"))
		ws.Close()
		return
	}

	p := newPersistentPTY(
		sid, user, kind, serverID, label,
		func(b []byte) error { _, err := stdin.Write(b); return err },
		func(c, rw int) { _ = sess.WindowChange(rw, c) },
		func() {
			_ = sess.Close()
			_ = client.Close()
		},
	)

	// Keep SSH connection alive from Master -> Target even when user's browser is offline
	go func() {
		tk := time.NewTicker(25 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-p.doneCh:
				return
			case <-tk.C:
				_, _, err := client.SendRequest("keepalive@mcontrol", true, nil)
				if err != nil {
					p.Finish()
					return
				}
			}
		}
	}()

	pump := func(rd io.Reader) {
		buf := make([]byte, 8192)
		for {
			n, rerr := rd.Read(buf)
			if n > 0 {
				p.PushOutput(append([]byte(nil), buf[:n]...))
			}
			if rerr != nil {
				return
			}
		}
	}
	go pump(stdout)
	go pump(stderr)
	go func() {
		_ = sess.Wait()
		p.Finish()
	}()

	log.Printf("[ws-term] interactive %s PTY opened to %s (sid=%s) by %s", kind, label, p.id, user)
	p.ServeWS(ws, cols, rows, false)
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
	cols, _ := strconv.Atoi(r.URL.Query().Get("cols"))
	rows, _ := strconv.Atoi(r.URL.Query().Get("rows"))
	cols, rows = clampTermSize(cols, rows)
	sid := sanitizePTYSessionID(r.URL.Query().Get("sid"))
	forceNew := r.URL.Query().Get("fresh") == "1"

	// Seamless re-attach if the backend SSH session is still alive on Master!
	if !forceNew && sid != "" {
		if existing := lookupLivePTY(sid, user, "server", id); existing != nil {
			ws, err := upgradeWebSocket(w, r)
			if err != nil {
				return
			}
			existing.ServeWS(ws, cols, rows, true)
			return
		}
	}
	if err := checkPTYCapacity(user); err != nil {
		fail(w, http.StatusTooManyRequests, err.Error())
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
	if h.tenantMode || strings.HasPrefix(user, "tenant:") {
		if _, err := resolvePublic(srv.Host, 5*time.Second); err != nil {
			fail(w, http.StatusForbidden, err.Error())
			return
		}
	}
	target := h.targetOfSrv(srv)
	if h.tenantMode {
		target.SocksProxy = ""
	}

	ws, err := upgradeWebSocket(w, r)
	if err != nil {
		log.Printf("[ws-term] upgrade failed for server %d: %v", id, err)
		return
	}
	startSSHPersistentPTY(sid, user, "server", srv.ID, srv.Host, target, cols, rows, ws, func(fp string) {
		if srv.HostKey == "" {
			_ = h.store.SetHostKey(srv.ID, fp)
		}
	})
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
def _on_term(signum, frame):
    try:
        os.killpg(proc.pid, signal.SIGHUP)
        os.killpg(proc.pid, signal.SIGTERM)
    except Exception:
        pass
    raise SystemExit(0)
signal.signal(signal.SIGTERM, _on_term)
signal.signal(signal.SIGHUP, _on_term)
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
        os.killpg(proc.pid, signal.SIGHUP)
        os.killpg(proc.pid, signal.SIGTERM)
    except Exception:
        pass
    try:
        proc.wait(timeout=0.4)
    except Exception:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except Exception:
            try:
                proc.kill()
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
	sid := sanitizePTYSessionID(r.URL.Query().Get("sid"))
	forceNew := r.URL.Query().Get("fresh") == "1"

	// Seamless re-attach to still-running Master shell!
	if !forceNew && sid != "" {
		if existing := lookupLivePTY(sid, user, "local", 0); existing != nil {
			ws, err := upgradeWebSocket(w, r)
			if err != nil {
				return
			}
			existing.ServeWS(ws, cols, rows, true)
			return
		}
	}
	if err := checkPTYCapacity(user); err != nil {
		fail(w, http.StatusTooManyRequests, err.Error())
		return
	}

	ws, err := upgradeWebSocket(w, r)
	if err != nil {
		return
	}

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
		ws.Close()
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
		ws.Close()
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
		ws.Close()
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
		ws.Close()
		return
	}
	if ctrlR != nil {
		_ = ctrlR.Close()
	}

	var cmdExited atomic.Bool
	p := newPersistentPTY(
		sid, user, "local", 0, "master",
		func(b []byte) error { _, err := stdin.Write(b); return err },
		func(c, rw int) {
			if ctrlW != nil {
				_, _ = fmt.Fprintf(ctrlW, "%d %d\n", rw, c)
			}
		},
		func() {
			_ = stdin.Close()
			if ctrlW != nil {
				_ = ctrlW.Close()
			}
			if cmd.Process != nil && !cmdExited.Load() {
				_ = cmd.Process.Signal(syscall.SIGTERM)
				time.AfterFunc(800*time.Millisecond, func() {
					if cmd.Process != nil && !cmdExited.Load() {
						_ = cmd.Process.Kill()
					}
				})
			}
		},
	)

	pump := func(rd io.Reader) {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[ws-term] local PTY pump panic recovered: %v", r)
			}
		}()
		buf := make([]byte, 8192)
		for {
			n, rerr := rd.Read(buf)
			if n > 0 {
				p.PushOutput(append([]byte(nil), buf[:n]...))
			}
			if rerr != nil {
				return
			}
		}
	}
	go pump(stdout)
	go pump(stderr)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[ws-term] local PTY wait panic recovered: %v", r)
			}
		}()
		_ = cmd.Wait()
		cmdExited.Store(true)
		p.Finish()
	}()

	log.Printf("[ws-term] interactive local PTY opened (sid=%s) by %s (%dx%d)", p.id, user, cols, rows)
	p.ServeWS(ws, cols, rows, false)
}

// ── Ad-hoc Custom IP Interactive SSH PTY (resumable by sid + one-time ticket for new session) ──

type wsCustomTicketEntry struct {
	handler *Handler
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
		SaveCred     *bool  `json:"save_cred"`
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
		// Automatically resolve saved password from Terminal Custom Host history if present
		if saved := h.findSavedTermCustomHost(req.Host, req.Port, req.Username); saved != nil {
			if saved.SSHProfileID > 0 {
				if prof, err := h.store.GetSSHProfileWithSecret(saved.SSHProfileID); err == nil && strings.TrimSpace(prof.Password) != "" {
					req.Password = prof.Password
					req.Username = prof.Username
					if req.Port == 22 && prof.Port > 0 {
						req.Port = prof.Port
					}
					req.SSHProfileID = saved.SSHProfileID
				}
			}
			if strings.TrimSpace(req.Password) == "" && strings.TrimSpace(saved.Password) != "" {
				req.Password = saved.Password
			}
		}
	}
	if strings.TrimSpace(req.Password) == "" {
		fail(w, http.StatusBadRequest, "SSH password or saved profile is required")
		return
	}
	if h.tenantMode || strings.HasPrefix(user, "tenant:") {
		if _, err := resolvePublic(req.Host, 5*time.Second); err != nil {
			fail(w, http.StatusForbidden, err.Error())
			return
		}
	}
	saveCred := true
	if req.SaveCred != nil {
		saveCred = *req.SaveCred
	}
	h.recordTermCustomHost(req.Host, req.Port, req.Username, req.Password, req.SSHProfileID, req.UseOutbound, saveCred)
	proxyAddr := ""
	if !h.tenantMode && req.UseOutbound && isOutboundActive() {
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
		handler: h,
		user:    user,
		target: sshclient.Target{
			Host:       req.Host,
			Port:       req.Port,
			User:       req.Username,
			Secret:     req.Password,
			AuthType:   "password",
			SocksProxy: proxyAddr,
		},
		expires: now.Add(30 * time.Second),
	}
	wsCustomMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ticket": tok})
}

func (h *Handler) handleCustomWSTerm(w http.ResponseWriter, r *http.Request) {
	cols, _ := strconv.Atoi(r.URL.Query().Get("cols"))
	rows, _ := strconv.Atoi(r.URL.Query().Get("rows"))
	cols, rows = clampTermSize(cols, rows)
	sid := sanitizePTYSessionID(r.URL.Query().Get("sid"))
	forceNew := r.URL.Query().Get("fresh") == "1"

	// 1. Seamless re-attach to an already-running persistent custom SSH session on Master!
	//    Works using normal panel auth (ws-ticket or token) — no expired custom ticket error!
	if !forceNew && sid != "" {
		if user, ok := h.wsAuthUser(r); ok {
			if existing := lookupLivePTY(sid, user, "custom", 0); existing != nil {
				ws, err := upgradeWebSocket(w, r)
				if err != nil {
					return
				}
				existing.ServeWS(ws, cols, rows, true)
				return
			}
		}
	}

	// 2. Otherwise start a new custom SSH PTY using the one-time ticket
	if h.lic != nil {
		if locked, lmsg := h.lic.IsLocked(); locked {
			fail(w, http.StatusLocked, lmsg)
			return
		}
	}
	tok := strings.TrimSpace(r.URL.Query().Get("ticket"))
	if tok == "" {
		fail(w, http.StatusUnauthorized, "session_not_found")
		return
	}
	now := time.Now()
	wsCustomMu.Lock()
	ent, ok := wsCustomTickets[tok]
	if ok && ent.handler == h {
		delete(wsCustomTickets, tok)
	} else {
		ok = false
	}
	wsCustomMu.Unlock()
	if !ok || now.After(ent.expires) {
		fail(w, http.StatusUnauthorized, "invalid or expired ticket")
		return
	}

	if err := checkPTYCapacity(ent.user); err != nil {
		fail(w, http.StatusTooManyRequests, err.Error())
		return
	}
	ws, err := upgradeWebSocket(w, r)
	if err != nil {
		return
	}
	addr := net.JoinHostPort(strings.ToLower(ent.target.Host), strconv.Itoa(ent.target.Port))
	ent.target.KnownKey = h.termHostKeys()[addr]
	ent.target.PublicOnly = h.tenantMode || strings.HasPrefix(ent.user, "tenant:")
	startSSHPersistentPTY(sid, ent.user, "custom", 0, ent.target.Host, ent.target, cols, rows, ws, func(fp string) {
		if ent.target.KnownKey == "" {
			h.setTermHostKey(addr, fp)
		}
	})
}

// ── Persistent Terminal Custom IP History & Saved Credentials ────────────────

type termCustomHostEntry struct {
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Username     string `json:"username"`
	Password     string `json:"password,omitempty"`
	SSHProfileID int64  `json:"ssh_profile_id,omitempty"`
	UseOutbound  bool   `json:"use_outbound,omitempty"`
	LastUsed     int64  `json:"last_used"`
}

var termCustomHostsMu sync.Mutex

func (h *Handler) loadTermCustomHostsLocked() []termCustomHostEntry {
	raw := strings.TrimSpace(h.store.GetSetting("term_custom_hosts"))
	if raw == "" {
		return []termCustomHostEntry{}
	}
	plain := raw
	if !strings.HasPrefix(raw, "[") {
		if dec, err := h.store.Decrypt(raw); err == nil {
			plain = dec
		}
	}
	var list []termCustomHostEntry
	if err := json.Unmarshal([]byte(plain), &list); err != nil {
		return []termCustomHostEntry{}
	}
	return list
}

func (h *Handler) saveTermCustomHostsLocked(list []termCustomHostEntry) {
	if len(list) > 40 {
		list = list[:40]
	}
	if b, err := json.Marshal(list); err == nil {
		if enc, eerr := h.store.Encrypt(string(b)); eerr == nil {
			_ = h.store.SetSetting("term_custom_hosts", enc)
		}
	}
}

func (h *Handler) findSavedTermCustomHost(host string, port int, username string) *termCustomHostEntry {
	host = strings.ToLower(strings.TrimSpace(host))
	username = strings.TrimSpace(username)
	termCustomHostsMu.Lock()
	defer termCustomHostsMu.Unlock()
	list := h.loadTermCustomHostsLocked()
	var fallback *termCustomHostEntry
	for i := range list {
		if strings.ToLower(strings.TrimSpace(list[i].Host)) != host {
			continue
		}
		if fallback == nil {
			cp := list[i]
			fallback = &cp
		}
		if (port <= 0 || list[i].Port == port) && (username == "" || list[i].Username == username) {
			cp := list[i]
			return &cp
		}
	}
	return fallback
}

func (h *Handler) recordTermCustomHost(host string, port int, username, password string, profID int64, useOb, saveCred bool) {
	host = strings.TrimSpace(host)
	if host == "" {
		return
	}
	if port <= 0 || port > 65535 {
		port = 22
	}
	if strings.TrimSpace(username) == "" {
		username = "root"
	}
	termCustomHostsMu.Lock()
	defer termCustomHostsMu.Unlock()
	list := h.loadTermCustomHostsLocked()
	now := time.Now().Unix()

	existingPass := ""
	existingProf := int64(0)
	filtered := make([]termCustomHostEntry, 0, len(list)+1)
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item.Host), host) && item.Port == port {
			existingPass = item.Password
			existingProf = item.SSHProfileID
			continue
		}
		filtered = append(filtered, item)
	}

	entry := termCustomHostEntry{
		Host:         host,
		Port:         port,
		Username:     username,
		SSHProfileID: profID,
		UseOutbound:  useOb,
		LastUsed:     now,
	}
	if saveCred {
		if profID > 0 {
			entry.SSHProfileID = profID
		} else if strings.TrimSpace(password) != "" {
			entry.Password = password
		} else {
			entry.Password = existingPass
			entry.SSHProfileID = existingProf
		}
	} else {
		entry.Password = existingPass
		if entry.SSHProfileID == 0 {
			entry.SSHProfileID = existingProf
		}
	}
	out := append([]termCustomHostEntry{entry}, filtered...)
	h.saveTermCustomHostsLocked(out)
}

func (h *Handler) handleListTermCustomHosts(w http.ResponseWriter, r *http.Request) {
	termCustomHostsMu.Lock()
	list := h.loadTermCustomHostsLocked()
	termCustomHostsMu.Unlock()
	type publicEntry struct {
		Host         string `json:"host"`
		Port         int    `json:"port"`
		Username     string `json:"username"`
		SSHProfileID int64  `json:"ssh_profile_id,omitempty"`
		UseOutbound  bool   `json:"use_outbound,omitempty"`
		HasPassword  bool   `json:"has_password"`
		LastUsed     int64  `json:"last_used"`
	}
	out := make([]publicEntry, 0, len(list))
	for _, it := range list {
		out = append(out, publicEntry{
			Host:         it.Host,
			Port:         it.Port,
			Username:     it.Username,
			SSHProfileID: it.SSHProfileID,
			UseOutbound:  it.UseOutbound,
			HasPassword:  strings.TrimSpace(it.Password) != "" || it.SSHProfileID > 0,
			LastUsed:     it.LastUsed,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "hosts": out})
}

func (h *Handler) handleSaveTermCustomHost(w http.ResponseWriter, r *http.Request) {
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
	if strings.TrimSpace(req.Host) == "" {
		fail(w, http.StatusBadRequest, "host is required")
		return
	}
	h.recordTermCustomHost(req.Host, req.Port, req.Username, req.Password, req.SSHProfileID, req.UseOutbound, true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) handleDeleteTermCustomHost(w http.ResponseWriter, r *http.Request) {
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	port, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("port")))
	if host == "" {
		fail(w, http.StatusBadRequest, "host is required")
		return
	}
	termCustomHostsMu.Lock()
	list := h.loadTermCustomHostsLocked()
	out := make([]termCustomHostEntry, 0, len(list))
	for _, it := range list {
		if strings.EqualFold(strings.TrimSpace(it.Host), host) && (port <= 0 || it.Port == port) {
			continue
		}
		out = append(out, it)
	}
	h.saveTermCustomHostsLocked(out)
	termCustomHostsMu.Unlock()
	// Deleting a saved host also forgets its pinned key (e.g. after a server reinstall).
	keyPort := port
	if keyPort <= 0 {
		keyPort = 22
	}
	h.setTermHostKey(net.JoinHostPort(strings.ToLower(host), strconv.Itoa(keyPort)), "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
