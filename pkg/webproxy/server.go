package webproxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	bootstrapTTL       = 2 * time.Minute
	maxPendingSessions = 128
	maxActiveSessions  = 128
	maxBackendStreams  = 512
	maxBufferedBytes   = 128 << 20
)

// bootstrap retains the session token so creation can be retried.
type bootstrap struct {
	expires time.Time
	token   string
}

type relaySession struct {
	session *session // nil until the WebSocket is claimed
	expires time.Time
}

type server struct {
	dial       func(context.Context) (net.Conn, error)
	secret     []byte
	signer     *tokenSigner
	mu         sync.Mutex
	bootstraps map[string]*bootstrap
	sessions   map[string]*relaySession
	streams    chan struct{}
	budget     bufferBudget
}

// NewHandler creates a WEB proxy handler for a fixed MTProxy backend.
func NewHandler(address, secret string) (http.Handler, error) {
	return NewHandlerWithDialer(address, secret, nil)
}

// NewHandlerWithDialer uses the supplied dialer for backend connections.
// A nil dialer uses the default five-second connection timeout.
func NewHandlerWithDialer(address, secret string, dialer *net.Dialer) (http.Handler, error) {
	key, err := parseSecret(secret)
	if err != nil {
		return nil, err
	}

	if dialer == nil {
		dialer = &net.Dialer{Timeout: 5 * time.Second}
	}

	return &server{
		dial: func(ctx context.Context) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", address)
		},
		secret:     key,
		signer:     newTokenSigner(),
		bootstraps: make(map[string]*bootstrap),
		sessions:   make(map[string]*relaySession),
		streams:    make(chan struct{}, maxBackendStreams),
		budget:     bufferBudget{limit: maxBufferedBytes},
	}, nil
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.URL.Path {
	case "/":
		s.bridge(w, r)
	case "/api/v1/session":
		if r.Method == http.MethodPost {
			s.create(w, r)
		} else if r.Method == http.MethodDelete {
			s.remove(w, r)
		} else {
			http.NotFound(w, r)
		}
	case "/api/v1/ws":
		s.websocket(w, r)
	default:
		http.NotFound(w, r)
	}
}

// prune removes expired entries and returns the pending and active session counts.
// The caller must hold s.mu.
func (s *server) prune(now time.Time) (pending, active int) {
	for token, b := range s.bootstraps {
		if !now.Before(b.expires) {
			delete(s.bootstraps, token)
		}
	}

	for token, entry := range s.sessions {
		switch {
		case entry.session != nil:
			active++
		case !now.Before(entry.expires):
			delete(s.sessions, token)
		default:
			pending++
		}
	}

	return pending, active
}

func (s *server) bridge(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(host)

	q := r.URL.Query()
	if r.Method != http.MethodGet || len(q) != 1 || len(q["bridge"]) != 1 || !validBridge(host, s.secret, q.Get("bridge")) {
		http.NotFound(w, r)
		return
	}

	s.mu.Lock()
	s.prune(time.Now())
	if len(s.bootstraps) >= maxPendingSessions {
		s.mu.Unlock()
		unavailable(w)
		return
	}
	token := s.signer.issue(tokenBootstrap)
	s.bootstraps[token] = &bootstrap{expires: time.Now().Add(bootstrapTTL)}
	s.mu.Unlock()

	serveBridge(w, token)
}

func unavailable(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	w.WriteHeader(http.StatusServiceUnavailable)
}

func bearer(r *http.Request) string {
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
}

func (s *server) create(w http.ResponseWriter, r *http.Request) {
	token := bearer(r)
	if !s.signer.valid(tokenBootstrap, token) || r.Header.Get("Content-Type") != "application/octet-stream" || r.Header.Get("Cookie") != "" {
		http.NotFound(w, r)
		return
	}

	// Bound the time spent reading the bootstrap request.
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer controller.SetReadDeadline(time.Time{})

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64))
	frames, parseErr := parseFrames(body, true)
	if err != nil || parseErr != nil || len(frames) != 1 || frames[0].typ != frameHello {
		http.NotFound(w, r)
		return
	}

	s.mu.Lock()
	pending, _ := s.prune(time.Now())
	b := s.bootstraps[token]
	if b == nil {
		s.mu.Unlock()
		http.NotFound(w, r)
		return
	}

	// Reuse the token when the client retries session creation.
	if b.token == "" {
		if pending >= maxPendingSessions {
			s.mu.Unlock()
			unavailable(w)
			return
		}
		b.token = s.signer.issue(tokenSession)
		s.sessions[b.token] = &relaySession{expires: time.Now().Add(bootstrapTTL)}
	}

	token = b.token
	entry := s.sessions[token]
	s.mu.Unlock()
	if entry == nil {
		http.NotFound(w, r)
		return
	}

	w.Header().Set("X-Session-Token", token)
	w.Header().Set("X-Down-Cursor", "0")
	w.Header().Set("X-Carrier-Mode", "websocket")
	w.Header().Set("Content-Type", "application/octet-stream")
	data, _ := appendFrame(nil, frame{typ: frameWelcome}, false)
	_, _ = w.Write(data)
}

func (s *server) remove(w http.ResponseWriter, r *http.Request) {
	token := bearer(r)
	if !s.signer.valid(tokenSession, token) || r.Header.Get("Cookie") != "" {
		http.NotFound(w, r)
		return
	}
	s.mu.Lock()
	entry := s.sessions[token]
	delete(s.sessions, token)
	s.mu.Unlock()
	if entry != nil && entry.session != nil {
		entry.session.close()
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) websocket(w http.ResponseWriter, r *http.Request) {
	protocol := r.Header.Get("Sec-WebSocket-Protocol")
	token, ok := strings.CutPrefix(protocol, "tproxy-v1.")
	if r.Method != http.MethodGet || !ok || !s.signer.valid(tokenSession, token) {
		http.NotFound(w, r)
		return
	}
	s.mu.Lock()
	_, active := s.prune(time.Now())
	entry := s.sessions[token]
	if entry == nil || entry.session != nil {
		s.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	if active >= maxActiveSessions {
		s.mu.Unlock()
		unavailable(w)
		return
	}
	entry.session = newSession(s.dial)
	entry.session.slots = s.streams
	entry.session.budget = &s.budget
	for key, b := range s.bootstraps {
		if b.token == token {
			delete(s.bootstraps, key)
			break
		}
	}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.sessions, token)
		s.mu.Unlock()
	}()

	serveWebSocket(w, r, entry.session, protocol)
}
