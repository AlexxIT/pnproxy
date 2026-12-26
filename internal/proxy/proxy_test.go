package proxy

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/AlexxIT/pnproxy/internal/sni"
)

// Force the CONNECT payload into the hijacked reader before handing it to Handle.
type readAheadWriter struct {
	http.ResponseWriter
	n int
}

func (w readAheadWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	if _, err = rw.Reader.Peek(w.n); err != nil {
		conn.Close()
		return nil, nil, err
	}
	return conn, rw, nil
}

func TestConnectBufferedPayload(t *testing.T) {
	const host = "connect-buffer.test"
	// A minimal ClientHello record without SNI uses the CONNECT authority.
	hello := []byte{0x16, 3, 3, 0, 4, 1, 0, 0, 0}
	payload := []byte("buffered application data")
	handled := make(chan error, 1)

	sni.Register(host, nil, func(conn net.Conn, name string, gotHello []byte) (err error) {
		defer func() { handled <- err }()

		if name != host || !bytes.Equal(gotHello, hello) {
			return fmt.Errorf("unexpected host or hello: %s %x", name, gotHello)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		var got bytes.Buffer
		if _, err = io.Copy(&got, conn); err != nil {
			return err
		}
		if !bytes.Equal(got.Bytes(), payload) {
			return fmt.Errorf("payload = %q, want %q", got.Bytes(), payload)
		}
		_, err = conn.Write(got.Bytes())
		return err
	})
	defer sni.Register(host, nil, nil)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Handle(readAheadWriter{w, len(hello) + len(payload)}, r)
	}))
	defer server.Close()

	conn, err := net.DialTimeout("tcp", server.Listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	request := []byte("CONNECT " + host + ":443 HTTP/1.1\r\nHost: " + host + ":443\r\n\r\n")
	request = append(request, hello...)
	request = append(request, payload...)
	if _, err = conn.Write(request); err != nil {
		t.Fatal(err)
	}
	if err = conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}

	reader := bufio.NewReader(conn)
	res, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatal(res.Status)
	}

	got := make([]byte, len(payload))
	if _, err = io.ReadFull(reader, got); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("echo = %q, err = %v", got, err)
	}

	select {
	case err = <-handled:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("CONNECT handler did not finish")
	}
}
