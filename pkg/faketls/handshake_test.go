package faketls

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestAuthenticate(t *testing.T) {
	s := NewServer([16]byte{1})
	now := time.Unix(1700000000, 0)
	hello := make([]byte, 80)
	copy(hello, []byte{22, 3, 1, 0, 75, 1, 0, 0, 71, 3, 3})
	hello[43] = 32
	copy(hello[76:], []byte{0, 2, 0x13, 1})

	digest := s.digest(hello)
	copy(hello[11:43], digest)
	binary.LittleEndian.PutUint32(hello[39:43], binary.LittleEndian.Uint32(digest[28:])^uint32(now.Unix()))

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
