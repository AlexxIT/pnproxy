package trojan

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"testing/iotest"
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

func TestNewServer(t *testing.T) {
	if _, err := NewServer("", nil); err == nil {
		t.Fatal("accepted empty password")
	}
	server, err := NewServer("secret", nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(server.auth) != trojanAuth {
		t.Fatalf("digest = %q, want %q", server.auth, trojanAuth)
	}
}

func TestReadRequest(t *testing.T) {
	for _, tt := range []struct {
		name    string
		request []byte
		want    string
	}{
		{"ipv4", trojanRequest(1, net.IPv4(192, 0, 2, 1).To4(), 80), "192.0.2.1:80"},
		{"ipv6", trojanRequest(4, net.ParseIP("2001:db8::1"), 8443), "[2001:db8::1]:8443"},
		{"domain", trojanRequest(3, []byte("example.org"), 22), "example.org:22"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			payload := []byte{0, 1, 255}
			r := bytes.NewReader(append(tt.request, payload...))
			got, err := readRequest(iotest.OneByteReader(r), []byte(trojanAuth))
			if err != nil || got != tt.want {
				t.Fatalf("destination = %q, err = %v, want %q", got, err, tt.want)
			}
			rest, err := io.ReadAll(r)
			if err != nil || !bytes.Equal(rest, payload) {
				t.Fatalf("payload = %x, err = %v", rest, err)
			}

			for i := 0; i < len(tt.request); i++ {
				if _, err := readRequest(bytes.NewReader(tt.request[:i]), []byte(trojanAuth)); err == nil {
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
		{"password", 0, '0'},
		{"auth CRLF", 56, 'x'},
		{"UDP ASSOCIATE", 58, 3},
		{"address type", 59, 2},
		{"empty domain", 60, 0},
		{"invalid domain", 61, ':'},
		{"port", 62, 0},
		{"request CRLF", 64, 'x'},
	} {
		t.Run(tt.name, func(t *testing.T) {
			request := trojanRequest(3, []byte("a"), 256)
			request[tt.index] = tt.value
			if _, err := readRequest(bytes.NewReader(request), []byte(trojanAuth)); err == nil {
				t.Fatal("accepted invalid request")
			}
		})
	}
}
