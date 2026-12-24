package faketls

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestAuthenticate(t *testing.T) {
	s := NewServer([16]byte{1})
	now := time.Unix(1700000000, 0)
	hello := testClientHello(s, now)

	if suite, err := s.authenticate(hello, now); err != nil || suite != 1 {
		t.Fatalf("suite=%d err=%v", suite, err)
	}
	if _, err := s.authenticate(hello, now); err == nil {
		t.Fatal("accepted replay")
	}

	hello[11] ^= 1
	if _, err := s.authenticate(hello, now); err == nil {
		t.Fatal("accepted invalid HMAC")
	}
}

func TestReplayCacheFull(t *testing.T) {
	s := NewServer([16]byte{1})
	now := time.Unix(1700000000, 0)

	for i := 0; i < 65536; i++ {
		var random [32]byte
		binary.LittleEndian.PutUint32(random[:], uint32(i))
		s.seen[random] = now.Add(time.Second)
	}

	hello := testClientHello(s, now)

	if _, err := s.authenticate(hello, now); err != ErrHandshake {
		t.Fatalf("expected full cache rejection, got %v", err)
	}
	if len(s.seen) != 65536 {
		t.Fatalf("unexpected cache size: %d", len(s.seen))
	}

	// The next scheduled cleanup makes room for new handshakes.
	if _, err := s.authenticate(hello, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if len(s.seen) != 1 {
		t.Fatalf("unexpected cache size after cleanup: %d", len(s.seen))
	}
}

func testClientHello(s *Server, now time.Time) []byte {
	hello := make([]byte, 91)
	copy(hello, []byte{22, 3, 1, 0, 86, 1, 0, 0, 82, 3, 3})
	hello[43] = 32
	// Cipher suite, null compression, supported_versions (TLS 1.3).
	copy(hello[76:], []byte{0, 2, 0x13, 1, 1, 0, 0, 7, 0, 43, 0, 3, 2, 3, 4})
	signTestClientHello(s, hello, now)
	return hello
}

func signTestClientHello(s *Server, hello []byte, now time.Time) {
	clear(hello[11:43])
	binary.BigEndian.PutUint16(hello[3:5], uint16(len(hello)-5))
	binary.BigEndian.PutUint32(hello[5:9], 1<<24|uint32(len(hello)-9))
	digest := s.digest(hello)
	copy(hello[11:43], digest)
	binary.LittleEndian.PutUint32(hello[39:43], binary.LittleEndian.Uint32(digest[28:])^uint32(now.Unix()))
}

func TestAuthenticateMalformed(t *testing.T) {
	now := time.Unix(1700000000, 0)
	for _, tt := range []struct {
		name string
		edit func([]byte) []byte
	}{
		{"legacy version", func(p []byte) []byte { p[10] = 1; return p }},
		{"missing compression", func(p []byte) []byte { return p[:80] }},
		{"bad compression", func(p []byte) []byte { p[81] = 1; return p }},
		{"odd cipher length", func(p []byte) []byte { p[77] = 3; return p }},
		{"oversized cipher length", func(p []byte) []byte { p[77] = 14; return p }},
		{"truncated extensions", func(p []byte) []byte { return p[:90] }},
		{"truncated extension header", func(p []byte) []byte { p[83] = 3; return p[:87] }},
		{"extension overrun", func(p []byte) []byte { p[87] = 4; return p }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := NewServer([16]byte{1})
			hello := tt.edit(testClientHello(s, now))
			signTestClientHello(s, hello, now)
			if _, err := s.authenticate(hello, now); err != ErrHandshake {
				t.Fatalf("expected handshake rejection, got %v", err)
			}
			if len(s.seen) != 0 {
				t.Fatal("invalid handshake entered replay cache")
			}
		})
	}
}

func TestAuthenticateConcurrentReplay(t *testing.T) {
	s := NewServer([16]byte{1})
	now := time.Unix(1700000000, 0)
	hello := testClientHello(s, now)
	const attempts = 32
	results := make(chan error, attempts)
	for i := 0; i < attempts; i++ {
		go func() {
			_, err := s.authenticate(hello, now)
			results <- err
		}()
	}
	accepted := 0
	for i := 0; i < attempts; i++ {
		switch err := <-results; err {
		case nil:
			accepted++
		case ErrHandshake:
		default:
			t.Fatal(err)
		}
	}
	if accepted != 1 {
		t.Fatalf("accepted %d handshakes, want 1", accepted)
	}
}

func TestAuthenticateTimestamp(t *testing.T) {
	now := time.Unix(1700000000, 0)
	for _, tt := range []struct {
		offset time.Duration
		valid  bool
	}{
		{-600 * time.Second, false},
		{-599 * time.Second, true},
		{3 * time.Second, true},
		{4 * time.Second, false},
	} {
		s := NewServer([16]byte{1})
		hello := testClientHello(s, now.Add(tt.offset))
		if _, err := s.authenticate(hello, now); (err == nil) != tt.valid {
			t.Errorf("offset %v: got %v, valid=%v", tt.offset, err, tt.valid)
		}
	}
}

func FuzzAuthenticate(f *testing.F) {
	now := time.Unix(1700000000, 0)
	f.Add(testClientHello(NewServer([16]byte{1}), now))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, hello []byte) {
		s := NewServer([16]byte{1})
		_, _ = s.authenticate(hello, now)
	})
}
