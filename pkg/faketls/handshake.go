package faketls

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// ErrHandshake indicates that ClientHello was rejected before writing a response.
var ErrHandshake = errors.New("faketls: invalid handshake")

// Server authenticates Fake TLS clients and tracks replayed handshakes.
type Server struct {
	secret      [16]byte
	mu          sync.Mutex
	seen        map[[32]byte]time.Time
	nextCleanup time.Time
}

// NewServer creates a server for the given MTProxy secret.
func NewServer(secret [16]byte) *Server {
	return &Server{secret: secret, seen: make(map[[32]byte]time.Time)}
}

func (s *Server) digest(parts ...[]byte) []byte {
	mac := hmac.New(sha256.New, s.secret[:])
	for _, p := range parts {
		_, _ = mac.Write(p)
	}
	return mac.Sum(nil)
}

func (s *Server) authenticate(hello []byte, now time.Time) (byte, error) {
	// Check the record and handshake headers before accessing their fields.
	if len(hello) < 84 || len(hello)-5 > maxRecordSize || hello[0] != 22 || hello[1] != 3 || hello[2] != 1 {
		return 0, ErrHandshake
	}
	if int(binary.BigEndian.Uint16(hello[3:5])) != len(hello)-5 || hello[5] != 1 {
		return 0, ErrHandshake
	}
	length := int(hello[6])<<16 | int(hello[7])<<8 | int(hello[8])
	if length != len(hello)-9 || hello[9] != 3 || hello[10] != 3 || hello[43] != 32 {
		return 0, ErrHandshake
	}

	// Authenticate ClientHello with its random field set to zero.
	var zero [32]byte
	digest := s.digest(hello[:11], zero[:], hello[43:])
	if !hmac.Equal(digest[:28], hello[11:39]) {
		return 0, ErrHandshake
	}

	// The last four bytes of the random field encode the timestamp.
	timestamp := binary.LittleEndian.Uint32(digest[28:]) ^ binary.LittleEndian.Uint32(hello[39:43])
	unix := int64(timestamp)
	if unix <= now.Unix()-600 || unix > now.Unix()+3 {
		return 0, ErrHandshake
	}

	// Select a TLS 1.3 cipher suite offered by the client.
	n := int(binary.BigEndian.Uint16(hello[76:78]))
	if n < 2 || n%2 != 0 || n > len(hello)-82 {
		return 0, ErrHandshake
	}
	var suite byte
	for i := 78; i < 78+n; i += 2 {
		if hello[i] == 0x13 && hello[i+1] >= 1 && hello[i+1] <= 3 {
			suite = hello[i+1]
			break
		}
	}
	if suite == 0 {
		return 0, ErrHandshake
	}

	// Validate the remaining ClientHello vectors before accepting it.
	rest := hello[78+n:]
	if rest[0] != 1 || rest[1] != 0 {
		return 0, ErrHandshake
	}
	extensions := rest[4:]
	if int(binary.BigEndian.Uint16(rest[2:4])) != len(extensions) {
		return 0, ErrHandshake
	}
	for len(extensions) > 0 {
		if len(extensions) < 4 {
			return 0, ErrHandshake
		}
		size := int(binary.BigEndian.Uint16(extensions[2:4]))
		if size > len(extensions)-4 {
			return 0, ErrHandshake
		}
		extensions = extensions[4+size:]
	}

	// Reject previously accepted handshakes within the timestamp window.
	var random [32]byte
	copy(random[:], hello[11:43])
	s.mu.Lock()
	defer s.mu.Unlock()

	// Avoid scanning the replay cache on every handshake.
	if !now.Before(s.nextCleanup) {
		for k, expiry := range s.seen {
			if !now.Before(expiry) {
				delete(s.seen, k)
			}
		}
		s.nextCleanup = now.Add(time.Minute)
	}
	if _, ok := s.seen[random]; ok {
		return 0, ErrHandshake
	}

	// Bound memory usage without evicting unexpired replay entries.
	const maxReplayEntries = 65536
	if len(s.seen) >= maxReplayEntries {
		return 0, ErrHandshake
	}

	s.seen[random] = time.Unix(unix+600, 0)
	return suite, nil
}

// Handshake authenticates the already-read ClientHello and writes ServerHello.
// Only ErrHandshake permits falling back to another protocol.
func (s *Server) Handshake(conn net.Conn, hello []byte) (*Conn, error) {
	suite, err := s.authenticate(hello, time.Now())
	if err != nil {
		return nil, err
	}

	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	// Mimic a TLS 1.3 ServerHello followed by ChangeCipherSpec and application data.
	const padding = 3000
	response := make([]byte, 138+padding)
	copy(response, []byte{22, 3, 3, 0, 122, 2, 0, 0, 118, 3, 3})
	response[43] = 32
	copy(response[44:76], hello[44:76])
	copy(response[76:], []byte{0x13, suite, 0, 0, 46, 0, 0x33, 0, 36, 0, 29, 0, 32})
	copy(response[89:121], key.PublicKey().Bytes())
	copy(response[121:], []byte{0, 0x2b, 0, 2, 3, 4, 20, 3, 3, 0, 1, 1, 23, 3, 3})
	binary.BigEndian.PutUint16(response[136:138], padding)
	if _, err = rand.Read(response[138:]); err != nil {
		return nil, err
	}

	// Authenticate the response using the original client random.
	copy(response[11:43], s.digest(hello[11:43], response))
	if n, err := conn.Write(response); err != nil {
		return nil, err
	} else if n != len(response) {
		return nil, io.ErrShortWrite
	}

	// Consume the client ChangeCipherSpec before exposing application data.
	var ccs [6]byte
	if _, err = io.ReadFull(conn, ccs[:]); err != nil {
		return nil, err
	}
	if ccs != [6]byte{20, 3, 3, 0, 1, 1} {
		return nil, errors.New("faketls: invalid ChangeCipherSpec")
	}

	return NewConn(conn), nil
}
