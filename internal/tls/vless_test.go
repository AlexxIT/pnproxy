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
	"github.com/AlexxIT/pnproxy/pkg/xnet"
	"golang.org/x/crypto/acme"
)

const vlessUUID = "550e8400-e29b-41d4-a716-446655440000"

var vlessAuth = []byte{0x55, 0x0e, 0x84, 0x00, 0xe2, 0x9b, 0x41, 0xd4, 0xa7, 0x16, 0x44, 0x66, 0x55, 0x44, 0, 0}

func vlessRequest(atyp byte, address []byte, port uint16) []byte {
	request := append([]byte{0}, vlessAuth...)
	request = append(request, 0, 1)
	request = binary.BigEndian.AppendUint16(request, port)
	request = append(request, atyp)
	if atyp == 2 {
		request = append(request, byte(len(address)))
	}
	return append(request, address...)
}

func TestVlessProxy(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	previous := serverTLSConfig
	serverTLSConfig = fixture.TLS.Clone()
	defer func() { serverTLSConfig = previous }()

	if parseAction("vless_proxy") != nil {
		t.Fatal("accepted empty UUID")
	}
	handler := parseAction("vless_proxy uuid " + vlessUUID)
	if handler == nil {
		t.Fatal("nil vless_proxy handler")
	}

	pool := x509.NewCertPool()
	pool.AddCert(fixture.Certificate())
	name := fixture.Certificate().DNSNames[0]

	for _, mode := range []string{"connect", "server first", "invalid UUID", "ACME"} {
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
			case "invalid UUID":
				request := vlessRequest(1, net.IPv4(127, 0, 0, 1).To4(), 80)
				request[1] = 0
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

				request := vlessRequest(1, net.IPv4(127, 0, 0, 1).To4(), port)
				payload := []byte{0, 1, 255}
				want := payload
				if mode == "server first" {
					request = vlessRequest(2, []byte("localhost"), port)
				}
				// Split the header across TLS records.
				if _, err = conn.Write(request[:17]); err != nil {
					t.Fatal(err)
				}
				if _, err = conn.Write(request[17:]); err != nil {
					t.Fatal(err)
				}
				var response [2]byte
				if _, err = io.ReadFull(conn, response[:]); err != nil || response != [2]byte{} {
					t.Fatalf("response = %x, err = %v", response, err)
				}
				greeting := make([]byte, len("ready"))
				if _, err = io.ReadFull(conn, greeting); err != nil || string(greeting) != "ready" {
					t.Fatalf("greeting = %q, err = %v", greeting, err)
				}
				if _, err = conn.Write(payload); err != nil {
					t.Fatal(err)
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
				if mode == "invalid UUID" {
					var clientErr *xnet.ClientError
					if !errors.Is(err, errTLSConsumed) || !errors.As(err, &clientErr) {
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
