package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"
)

//go:embed web/index.html
var indexHTML []byte

type Event struct {
	ReceivedAt string         `json:"receivedAt"`
	JTI        string         `json:"jti"`
	Verified   bool           `json:"verified"`
	Error      string         `json:"error,omitempty"`
	EventTypes []string       `json:"eventTypes"`
	Payload    map[string]any `json:"payload"`
}

type Status struct {
	StreamID    *string `json:"streamId"`
	LastError   *string `json:"lastError"`
	PendingAcks int     `json:"pendingAcks"`
}

type app struct {
	rcv *Receiver

	mu          sync.Mutex
	streamID    string
	lastError   string
	events      []Event // newest first, max 100
	pendingAcks []string
	clients     map[chan string]struct{}
}

func (a *app) statusLocked() Status {
	s := Status{PendingAcks: len(a.pendingAcks)}
	if a.streamID != "" {
		s.StreamID = &a.streamID
	}
	if a.lastError != "" {
		s.LastError = &a.lastError
	}
	return s
}

func (a *app) broadcast(typ string, v any) {
	b, _ := json.Marshal(v)
	msg := fmt.Sprintf("event: %s\ndata: %s\n\n", typ, b)
	a.mu.Lock()
	defer a.mu.Unlock()
	for c := range a.clients {
		select {
		case c <- msg:
		default: // slow client; drop
		}
	}
}

func (a *app) broadcastStatus() {
	a.mu.Lock()
	s := a.statusLocked()
	a.mu.Unlock()
	a.broadcast("status", s)
}

func (a *app) pollOnce() {
	a.mu.Lock()
	if a.streamID == "" {
		a.mu.Unlock()
		return
	}
	ack := a.pendingAcks
	a.pendingAcks = nil
	a.mu.Unlock()

	res, err := a.rcv.Poll(ack, 10)
	if err != nil {
		a.mu.Lock()
		a.pendingAcks = append(ack, a.pendingAcks...) // retry ack next time
		a.lastError = err.Error()
		a.mu.Unlock()
		log.Println("poll error:", err)
		a.broadcastStatus()
		return
	}

	for jti, jwt := range res.Sets {
		claims, verr := a.rcv.VerifySET(jwt)
		ev := Event{
			ReceivedAt: time.Now().UTC().Format(time.RFC3339),
			JTI:        jti,
			Verified:   verr == nil,
			Payload:    claims,
		}
		if verr != nil {
			ev.Error = verr.Error()
		}
		if evs, ok := claims["events"].(map[string]any); ok {
			for t := range evs {
				ev.EventTypes = append(ev.EventTypes, t)
			}
			sort.Strings(ev.EventTypes)
		}
		if ev.EventTypes == nil {
			ev.EventTypes = []string{}
		}
		a.mu.Lock()
		a.events = append([]Event{ev}, a.events...)
		if len(a.events) > 100 {
			a.events = a.events[:100]
		}
		a.pendingAcks = append(a.pendingAcks, jti) // ack on the next poll
		a.mu.Unlock()
		a.broadcast("set", ev)
		log.Printf("[SET] %s verified=%v %v", jti, ev.Verified, ev.EventTypes)
	}

	a.mu.Lock()
	a.lastError = ""
	a.mu.Unlock()
	a.broadcastStatus()
	if res.MoreAvailable {
		go a.pollOnce()
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, err error) {
	code := http.StatusInternalServerError
	var ae *APIError
	if errors.As(err, &ae) {
		code = ae.Status
	}
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func (a *app) routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(indexHTML)
	})

	mux.HandleFunc("GET /api/state", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		out := struct {
			Status
			Config Config  `json:"config"`
			Events []Event `json:"events"`
		}{a.statusLocked(), a.rcv.Config, append([]Event{}, a.events...)}
		a.mu.Unlock()
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) {
		fl, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		fmt.Fprint(w, ": connected\n\n")
		fl.Flush()

		ch := make(chan string, 16)
		a.mu.Lock()
		a.clients[ch] = struct{}{}
		a.mu.Unlock()
		defer func() {
			a.mu.Lock()
			delete(a.clients, ch)
			a.mu.Unlock()
		}()
		for {
			select {
			case msg := <-ch:
				fmt.Fprint(w, msg)
				fl.Flush()
			case <-r.Context().Done():
				return
			}
		}
	})

	mux.HandleFunc("POST /api/stream", func(w http.ResponseWriter, r *http.Request) {
		s, err := a.rcv.CreatePollStream("ssf-receiver-demo")
		if err != nil {
			writeErr(w, err)
			return
		}
		id, _ := s["stream_id"].(string)
		a.mu.Lock()
		a.streamID = id
		a.mu.Unlock()
		a.broadcastStatus()
		writeJSON(w, http.StatusOK, s)
	})

	mux.HandleFunc("DELETE /api/stream", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		id := a.streamID
		a.mu.Unlock()
		if id != "" {
			if err := a.rcv.DeleteStream(id); err != nil {
				writeErr(w, err)
				return
			}
		}
		a.mu.Lock()
		a.streamID = ""
		a.mu.Unlock()
		a.broadcastStatus()
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	mux.HandleFunc("POST /api/verify", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		id := a.streamID
		a.mu.Unlock()
		if id == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "No stream exists"})
			return
		}
		if err := a.rcv.Verify(id, fmt.Sprintf("demo-%d", time.Now().UnixMilli())); err != nil {
			writeErr(w, err)
			return
		}
		time.AfterFunc(500*time.Millisecond, a.pollOnce)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	return mux
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	token := os.Getenv("CAEP_ACCESS_TOKEN")
	if token == "" {
		log.Fatal("CAEP_ACCESS_TOKEN is not set. See README.md.")
	}
	port := getenv("PORT", "3000")
	interval := 5000
	if v, err := strconv.Atoi(getenv("POLL_INTERVAL_MS", "5000")); err == nil && v > 0 {
		interval = v
	}

	rcv := NewReceiver(token)
	if err := rcv.Discover(); err != nil {
		log.Fatal("discovery: ", err)
	}
	log.Println("transmitter issuer:", rcv.Config.Issuer)

	a := &app{rcv: rcv, streamID: os.Getenv("STREAM_ID"), clients: map[chan string]struct{}{}}
	if a.streamID == "" {
		streams, err := rcv.ListStreams()
		if err != nil {
			a.lastError = err.Error()
			log.Println("Failed to list streams:", err)
		} else if len(streams) > 0 {
			a.streamID = streams[0].StreamID
		}
	}
	if a.streamID == "" {
		log.Println("stream: (none yet - create one from the UI)")
	} else {
		log.Println("stream:", a.streamID)
	}

	go func() {
		t := time.NewTicker(time.Duration(interval) * time.Millisecond)
		for range t.C {
			a.pollOnce()
		}
	}()

	log.Println("http://localhost:" + port)
	log.Fatal(http.ListenAndServe(":"+port, a.routes()))
}
