package tunnel

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/AlexxIT/pnproxy/pkg/xnet"
	"github.com/hashicorp/yamux"
)

// ALPN identifies the reverse tunnel protocol.
const ALPN = "pnproxy-tunnel/1"

const registrationTimeout = 5 * time.Second
const maxRegistrationSize = 1024

type registration struct {
	Name   string `json:"name"`
	Secret string `json:"secret"`
}

var sessions = map[string]*yamux.Session{}
var mu sync.RWMutex

func Pass(src net.Conn, name string, hello []byte) error {
	mu.RLock()
	session := sessions[name]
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

	xnet.Relay(dst, src)
	return nil
}

// Serve authenticates and registers a named session on the first stream of a TLS transport.
func Serve(conn net.Conn, secret string) error {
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
		return &xnet.ClientError{Err: errors.New("tunnel: invalid registration")}
	}

	if req.Name == "" || subtle.ConstantTimeCompare([]byte(secret), []byte(req.Secret)) != 1 {
		return &xnet.ClientError{Err: errors.New("tunnel: authentication failed")}
	}

	if !timer.Stop() {
		return &xnet.ClientError{Err: errors.New("tunnel: registration timeout")}
	}

	mu.Lock()
	previous := sessions[req.Name]
	sessions[req.Name] = session
	mu.Unlock()

	if previous != nil {
		_ = previous.Close()
	}
	defer func() {
		mu.Lock()
		if sessions[req.Name] == session {
			delete(sessions, req.Name)
		}
		mu.Unlock()
	}()

	_ = control.Close()

	// Keep the session registered only for the lifetime of the session.
	<-session.CloseChan()
	return nil
}
