package tunnel

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
)

// ALPN identifies the reverse tunnel protocol.
const ALPN = "pnproxy-tunnel/1"

const registrationTimeout = 5 * time.Second
const maxRegistrationSize = 1024

type registration struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

var sessions = map[string]*yamux.Session{}
var mu sync.RWMutex

func Pass(src net.Conn, username string, hello []byte) error {
	mu.RLock()
	session := sessions[username]
	mu.RUnlock()
	if session == nil {
		return errors.New("tunnel: not connected")
	}

	dst, err := session.Open()
	if err != nil {
		return err
	}
	defer dst.Close()

	// Restore the consumed ClientHello.
	if _, err = dst.Write(hello); err != nil {
		return err
	}

	go func() {
		_, _ = io.Copy(dst, src)
		_ = dst.Close()
	}()
	_, _ = io.Copy(src, dst)
	_ = src.Close()
	return nil
}

// Serve authenticates and registers a named session on the first stream of a TLS transport.
func Serve(conn net.Conn, password string) error {
	session, err := yamux.Server(conn, nil)
	if err != nil {
		return err
	}
	defer session.Close()

	timer := time.AfterFunc(registrationTimeout, func() {
		_ = session.Close()
	})
	defer timer.Stop()

	control, err := session.AcceptStream()
	if err != nil {
		return err
	}
	defer control.Close()

	var req registration
	if err = json.NewDecoder(io.LimitReader(control, maxRegistrationSize)).Decode(&req); err != nil {
		return errors.New("tunnel: invalid registration")
	}

	if req.Username == "" || subtle.ConstantTimeCompare([]byte(password), []byte(req.Password)) != 1 {
		return errors.New("tunnel: authentication failed")
	}

	if !timer.Stop() {
		return errors.New("tunnel: registration timeout")
	}

	mu.Lock()
	previous := sessions[req.Username]
	sessions[req.Username] = session
	mu.Unlock()

	if previous != nil {
		_ = previous.Close()
	}
	defer func() {
		mu.Lock()
		if sessions[req.Username] == session {
			delete(sessions, req.Username)
		}
		mu.Unlock()
	}()

	_ = control.Close()

	// Keep the session registered only for the lifetime of the session.
	<-session.CloseChan()
	return nil
}
