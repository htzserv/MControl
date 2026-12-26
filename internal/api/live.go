package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// ── Real-Time SSE Live Event Hub (Servers, Tunnels, Monitors) ───────────────
// Coalesces high-frequency probe updates (220ms window) and pushes lightweight
// invalidation notices over Server-Sent Events to all connected Web / Mini App
// / Desktop clients so offline servers, disconnected tunnels, and down monitors
// paint instantaneously without waiting for slow polling loops.

type liveTicketEntry struct {
	handler *Handler
	user    string
	expires time.Time
}

var (
	liveTicketMu sync.Mutex
	liveTickets  = map[string]liveTicketEntry{}
)

type liveHub struct {
	mu      sync.Mutex
	clients map[chan []byte]struct{}
	pending map[string]bool
	timer   *time.Timer
	stopCh  chan struct{}
}

func newLiveHub(stopCh chan struct{}) *liveHub {
	return &liveHub{
		clients: map[chan []byte]struct{}{},
		pending: map[string]bool{},
		stopCh:  stopCh,
	}
}

func (h *Handler) getLiveHub() *liveHub {
	h.liveMu.Lock()
	defer h.liveMu.Unlock()
	if h.live == nil {
		h.live = newLiveHub(h.stopCh)
	}
	return h.live
}

// broadcastLive schedules a coalesced real-time SSE update for topic ("servers" | "tunnels" | "monitors").
func (h *Handler) broadcastLive(topic string) {
	if h == nil || topic == "" || h.isStopped() {
		return
	}
	hub := h.getLiveHub()
	hub.mu.Lock()
	if len(hub.clients) == 0 {
		hub.mu.Unlock()
		return
	}
	hub.pending[topic] = true
	if hub.timer == nil {
		hub.timer = time.AfterFunc(220*time.Millisecond, hub.flush)
	}
	hub.mu.Unlock()
}

func (hub *liveHub) flush() {
	if hub.stopCh != nil {
		select {
		case <-hub.stopCh:
			return
		default:
		}
	}
	hub.mu.Lock()
	hub.timer = nil
	if len(hub.pending) == 0 || len(hub.clients) == 0 {
		hub.pending = map[string]bool{}
		hub.mu.Unlock()
		return
	}
	topics := make([]string, 0, len(hub.pending))
	for k := range hub.pending {
		topics = append(topics, k)
	}
	sort.Strings(topics)
	hub.pending = map[string]bool{}

	payload, _ := json.Marshal(map[string]any{
		"topics": topics,
		"ts":     time.Now().UnixMilli(),
	})
	frame := []byte("event: update\ndata: " + string(payload) + "\n\n")
	for ch := range hub.clients {
		select {
		case ch <- frame:
		default:
			// Slow client already has a queued update; drop duplicate frame cleanly.
		}
	}
	hub.mu.Unlock()
}

func (hub *liveHub) subscribe() chan []byte {
	ch := make(chan []byte, 8)
	hub.mu.Lock()
	hub.clients[ch] = struct{}{}
	hub.mu.Unlock()
	return ch
}

func (hub *liveHub) unsubscribe(ch chan []byte) {
	hub.mu.Lock()
	delete(hub.clients, ch)
	hub.mu.Unlock()
}

func mintLiveTicket(h *Handler, user string) (string, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(b[:])
	now := time.Now()
	liveTicketMu.Lock()
	for k, v := range liveTickets {
		if now.After(v.expires) {
			delete(liveTickets, k)
		}
	}
	liveTickets[tok] = liveTicketEntry{handler: h, user: user, expires: now.Add(30 * time.Second)}
	liveTicketMu.Unlock()
	return tok, nil
}

func consumeLiveTicket(h *Handler, tok string) (string, bool) {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return "", false
	}
	now := time.Now()
	liveTicketMu.Lock()
	defer liveTicketMu.Unlock()
	ent, ok := liveTickets[tok]
	if !ok || ent.handler != h {
		return "", false
	}
	delete(liveTickets, tok)
	if now.After(ent.expires) {
		return "", false
	}
	return ent.user, true
}

// HasLiveTicket reports whether tok is a valid, unexpired SSE live-events ticket owned by h.
func (h *Handler) HasLiveTicket(tok string) bool {
	tok = strings.TrimSpace(tok)
	if h == nil || tok == "" {
		return false
	}
	now := time.Now()
	liveTicketMu.Lock()
	ent, ok := liveTickets[tok]
	liveTicketMu.Unlock()
	return ok && ent.handler == h && !now.After(ent.expires)
}

func (h *Handler) handleLiveTicket(w http.ResponseWriter, r *http.Request) {
	user := r.Header.Get("X-MC-User")
	if user == "" {
		fail(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	tok, err := mintLiveTicket(h, user)
	if err != nil {
		fail(w, http.StatusInternalServerError, "failed to issue live ticket")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ticket": tok, "expires_in": 30})
}

func (h *Handler) liveAuthUser(r *http.Request) (string, bool) {
	if h.lic != nil {
		if locked, _ := h.lic.IsLocked(); locked {
			return "", false
		}
	}
	if su, has := r.Context().Value(saasUserCtxKey{}).(string); has && su != "" {
		return su, true
	}
	if ticket := strings.TrimSpace(r.URL.Query().Get("ticket")); ticket != "" {
		if u, ok := consumeLiveTicket(h, ticket); ok {
			return u, true
		}
	}
	tok := strings.TrimPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer ")
	if tok != "" {
		if u, ok := h.verifyToken(tok); ok {
			return u, true
		}
	}
	return "", false
}

func (h *Handler) handleLiveEvents(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.liveAuthUser(r); !ok {
		fail(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		fail(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	// Clear any server WriteTimeout for this long-lived SSE connection.
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	hdr := w.Header()
	hdr.Set("Content-Type", "text/event-stream; charset=utf-8")
	hdr.Set("Cache-Control", "no-cache, no-store, must-revalidate")
	hdr.Set("Connection", "keep-alive")
	hdr.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	_, _ = fmt.Fprintf(w, "event: ready\ndata: {\"ok\":true,\"ts\":%d}\n\n", time.Now().UnixMilli())
	flusher.Flush()

	hub := h.getLiveHub()
	ch := hub.subscribe()
	defer hub.unsubscribe(ch)

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-h.stopCh:
			return
		case msg := <-ch:
			if _, err := w.Write(msg); err != nil {
				return
			}
			flusher.Flush()
		case <-keepalive.C:
			if _, err := w.Write([]byte(": ping\n\n")); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
