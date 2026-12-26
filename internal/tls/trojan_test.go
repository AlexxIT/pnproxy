package tls

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/AlexxIT/pnproxy/pkg/tlshello"
	"golang.org/x/crypto/acme"
)

// SHA-224("secret"), encoded as lowercase hexadecimal.
const trojanAuth = "95c7fbca92ac5083afda62a564a3d014fc3b72c9140e3cb99ea6bf12"

func trojanRequest(atyp byte, address []byte, port uint16) []byte {
	request := append([]byte(trojanAuth+"\r\n"), 1, atyp)
	if atyp == 3 {
		request = append(request, byte(len(address)))
	}
	request = append(request, address...)
	request = binary.BigEndian.AppendUint16(request, port)
	return append(request, '\r', '\n')
}

func TestTrojanProxy(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	previous := serverTLSConfig
	serverTLSConfig = fixture.TLS.Clone()
	defer func() { serverTLSConfig = previous }()

	if parseAction("trojan_proxy") != nil {
		t.Fatal("accepted empty password")
	}
	handler := parseAction("trojan_proxy password secret")
	if handler == nil {
		t.Fatal("nil trojan_proxy handler")
	}

	pool := x509.NewCertPool()
	pool.AddCert(fixture.Certificate())
	name := fixture.Certificate().DNSNames[0]

	for _, mode := range []string{"connect", "server first", "invalid password", "ACME"} {
		t.Run(mode, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			_ = a.SetDeadline(time.Now().Add(5 * time.Second))

			done := make(chan error, 1)
			go func() {
				defer b.Close()
				hello, err := tlshello.ReadClientHello(b)
				if err == nil {
					err = handler(b, name, hello)
				}
				done <- err
			}()

			config := &tls.Config{RootCAs: pool, ServerName: name}
			if mode == "ACME" {
				config.NextProtos = []string{acme.ALPNProto}
			}
			conn := tls.Client(a, config)
			if err := conn.Handshake(); err != nil {
				t.Fatal(err)
			}

			switch mode {
			case "ACME":
				if got := conn.ConnectionState().NegotiatedProtocol; got != acme.ALPNProto {
					t.Fatalf("ALPN = %q", got)
				}
				if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
					t.Fatalf("expected EOF after ACME, got %v", err)
				}
			case "invalid password":
				request := trojanRequest(1, net.IPv4(127, 0, 0, 1).To4(), 80)
				request[0] = '0'
				if _, err := conn.Write(request); err != nil {
					t.Fatal(err)
				}
				if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
					t.Fatalf("expected EOF, got %v", err)
				}
			case "connect", "server first":
				ln, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				port := uint16(ln.Addr().(*net.TCPAddr).Port)
				backendDone := make(chan error, 1)
				go func() {
					dst, err := ln.Accept()
					if err != nil {
						backendDone <- err
						return
					}
					defer dst.Close()
					_ = dst.SetDeadline(time.Now().Add(5 * time.Second))
					// Server-first protocol: no inner ClientHello.
					if _, err = dst.Write([]byte("ready")); err == nil {
						_, err = io.Copy(dst, dst)
					}
					backendDone <- err
				}()

				request := trojanRequest(1, net.IPv4(127, 0, 0, 1).To4(), port)
				payload := []byte{0, 1, 255}
				want := append([]byte("ready"), payload...)
				if mode == "server first" {
					request = trojanRequest(3, []byte("localhost"), port)
					if _, err = conn.Write(request); err != nil {
						t.Fatal(err)
					}
					greeting := make([]byte, len("ready"))
					if _, err = io.ReadFull(conn, greeting); err != nil || string(greeting) != "ready" {
						t.Fatalf("greeting = %q, err = %v", greeting, err)
					}
					if _, err = conn.Write(payload); err != nil {
						t.Fatal(err)
					}
					want = payload
				} else {
					// Split the header across TLS records and coalesce the last
					// header bytes with the first application payload.
					if _, err = conn.Write(request[:17]); err != nil {
						t.Fatal(err)
					}
					if _, err = conn.Write(append(request[17:], payload...)); err != nil {
						t.Fatal(err)
					}
				}
				got := make([]byte, len(want))
				if _, err = io.ReadFull(conn, got); err != nil || !bytes.Equal(got, want) {
					t.Fatalf("reply = %x, err = %v, want %x", got, err, want)
				}
				_ = a.Close()
				select {
				case err = <-backendDone:
					if err != nil {
						t.Fatal(err)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("backend did not finish")
				}
			}

			_ = a.Close()
			select {
			case err := <-done:
				if mode == "invalid password" {
					if !errors.Is(err, errTLSConsumed) {
						t.Fatalf("expected consumed TLS error, got %v", err)
					}
				} else if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("handler did not finish")
			}
		})
	}
}
