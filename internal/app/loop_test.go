package app

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestCheckLoop(t *testing.T) {
	RegisterListener(&net.TCPAddr{IP: net.IPv6zero, Port: 443})
	RegisterListener(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8443})
	RegisterListener(&net.UDPAddr{IP: net.IPv4zero, Port: 53})

	tests := []struct {
		network string
		address string
		blocked bool
	}{
		{"tcp4", "127.0.0.1:443", true},
		{"tcp6", "[::1]:443", true},
		{"tcp6", "[::ffff:127.0.0.1]:443", true},
		{"tcp4", "127.0.0.1:8443", true},
		{"tcp4", "127.0.0.2:8443", false},
		{"tcp4", "127.0.0.1:8123", false},
		{"tcp4", "203.0.113.1:443", false},
		{"udp4", "127.0.0.1:53", true},
		{"tcp4", "127.0.0.1:53", false},
		{"udp6", "[::1]:53", false},
	}

	for _, tt := range tests {
		t.Run(tt.network+"/"+tt.address, func(t *testing.T) {
			err := checkLoop(tt.network, tt.address, nil)
			if (err != nil) != tt.blocked {
				t.Fatalf("blocked = %v, want %v", err != nil, tt.blocked)
			}
		})
	}
}

func TestDialerLoop(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	RegisterListener(ln.Addr())

	dialer := NewDialer(time.Second)
	conn, err := dialer.Dial("tcp", ln.Addr().String())
	if err == nil {
		conn.Close()
		t.Fatal("connection to registered listener succeeded")
	}
	if !strings.Contains(err.Error(), "proxy loop detected") {
		t.Fatal(err)
	}
}
