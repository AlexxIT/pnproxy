package vless

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"testing/iotest"
	"time"
)

const testUUID = "550e8400-e29b-41d4-a716-446655440000"

var testAuth = [16]byte{0x55, 0x0e, 0x84, 0x00, 0xe2, 0x9b, 0x41, 0xd4, 0xa7, 0x16, 0x44, 0x66, 0x55, 0x44, 0x00, 0x00}

func request(cmd, atyp byte, address []byte, port uint16) []byte {
	p := append([]byte{0}, testAuth[:]...)
	p = append(p, 0, cmd)
	p = binary.BigEndian.AppendUint16(p, port)
	p = append(p, atyp)
	if atyp == 2 {
		p = append(p, byte(len(address)))
	}
	return append(p, address...)
}

func TestNewServer(t *testing.T) {
	for _, uuid := range []string{"", "550e8400e29b41d4a716446655440000", "550e8400-e29b-41d4-a716-44665544000z", "550e8400-e29b-41d4-a716-44665544000-"} {
		if _, err := NewServer(uuid, nil); err == nil {
			t.Fatalf("accepted invalid UUID %q", uuid)
		}
	}
	for _, uuid := range []string{testUUID, "550E8400-E29B-41D4-A716-446655440000"} {
		server, err := NewServer(uuid, nil)
		if err != nil || server.auth != testAuth {
			t.Fatalf("invalid server for %q: %v", uuid, err)
		}
	}
}

func TestReadRequest(t *testing.T) {
	for _, tt := range []struct {
		name, network, address string
		request                []byte
	}{
		{"ipv4 TCP", "tcp", "192.0.2.1:80", request(1, 1, []byte{192, 0, 2, 1}, 80)},
		{"ipv6 TCP", "tcp", "[2001:db8::1]:8443", request(1, 3, net.ParseIP("2001:db8::1"), 8443)},
		{"domain TCP", "tcp", "example.org:22", request(1, 2, []byte("example.org"), 22)},
		{"ipv4 UDP", "udp", "192.0.2.1:53", request(2, 1, []byte{192, 0, 2, 1}, 53)},
		{"ipv6 UDP", "udp", "[2001:db8::1]:53", request(2, 3, net.ParseIP("2001:db8::1"), 53)},
		{"domain UDP", "udp", "example.org:53", request(2, 2, []byte("example.org"), 53)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			payload := []byte{0, 1, 255}
			r := bytes.NewReader(append(tt.request, payload...))
			network, address, err := readRequest(iotest.OneByteReader(r), testAuth)
			if err != nil || network != tt.network || address != tt.address {
				t.Fatalf("got %s %s, err = %v", network, address, err)
			}
			rest, err := io.ReadAll(r)
			if err != nil || !bytes.Equal(rest, payload) {
				t.Fatalf("payload = %x, err = %v", rest, err)
			}
			for i := 0; i < len(tt.request); i++ {
				if _, _, err := readRequest(bytes.NewReader(tt.request[:i]), testAuth); err == nil {
					t.Fatalf("accepted truncated request of %d bytes", i)
				}
			}
		})
	}
}

func TestReadRequestInvalid(t *testing.T) {
	for _, tt := range []struct {
		name  string
		index int
		value byte
	}{
		{"version", 0, 1},
		{"UUID", 1, 0},
		{"addons", 17, 1},
		{"Mux", 18, 3},
		{"unknown command", 18, 4},
		{"zero port", 19, 0},
		{"address type", 21, 4},
		{"empty domain", 22, 0},
		{"invalid domain", 23, ':'},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := request(1, 2, []byte("a"), 256)
			p[tt.index] = tt.value
			if _, _, err := readRequest(bytes.NewReader(p), testAuth); err == nil {
				t.Fatal("accepted invalid request")
			}
		})
	}
}

func TestUnsupportedCommand(t *testing.T) {
	// Mux has no destination, so reject it without reading further bytes.
	p := append([]byte{0}, testAuth[:]...)
	p = append(p, 0, 3, 42)

	r := bytes.NewReader(p)
	if _, _, err := readRequest(r, testAuth); err == nil {
		t.Fatal("accepted Mux command")
	}
	if r.Len() != 1 {
		t.Fatal("read past the unsupported command")
	}
}

func TestServeUDP(t *testing.T) {
	dst, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	_ = dst.SetDeadline(time.Now().Add(5 * time.Second))

	server, err := NewServer(testUUID, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_ = a.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan error, 1)
	go func() {
		defer b.Close()
		done <- server.Serve(b)
	}()

	p := request(2, 1, []byte{127, 0, 0, 1}, uint16(dst.LocalAddr().(*net.UDPAddr).Port))
	if _, err = a.Write(p); err != nil {
		t.Fatal(err)
	}
	var response [2]byte
	if _, err = io.ReadFull(a, response[:]); err != nil || response != [2]byte{} {
		t.Fatalf("response = %x, err = %v", response, err)
	}

	// Two coalesced packets, with the first length split across writes.
	if _, err = a.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	if _, err = a.Write([]byte{3, 0, 1, 255, 0, 1, 42}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 65535)
	for _, want := range [][]byte{{0, 1, 255}, {42}} {
		n, addr, err := dst.ReadFromUDP(buf)
		if err != nil || !bytes.Equal(buf[:n], want) {
			t.Fatalf("packet = %x, err = %v, want %x", buf[:n], err, want)
		}
		if _, err = dst.WriteToUDP(want, addr); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 2+len(want))
		if _, err = io.ReadFull(a, got); err != nil || int(binary.BigEndian.Uint16(got)) != len(want) || !bytes.Equal(got[2:], want) {
			t.Fatalf("reply = %x, err = %v", got, err)
		}
	}

	_ = a.Close()
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not finish")
	}
}
