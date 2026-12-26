package tlshello

import (
	"bytes"
	"encoding/binary"
	"testing"
	"testing/iotest"
)

func TestReadClientHelloRecord(t *testing.T) {
	hello := []byte{0x16, 3, 3, 0, 4, 1, 0, 0, 0}
	next := []byte{0x17, 3, 3, 0, 1, 0}
	r := bytes.NewReader(append(append([]byte(nil), hello...), next...))

	got, err := ReadClientHello(iotest.OneByteReader(r))
	if err != nil || !bytes.Equal(got, hello) || r.Len() != len(next) {
		t.Fatalf("record = %x, err = %v, remaining = %d", got, err, r.Len())
	}
}

func TestReadClientHelloInvalid(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{"record type", []byte{0x17, 3, 3, 0, 4, 1, 0, 0, 0}},
		{"handshake type", []byte{0x16, 3, 3, 0, 4, 2, 0, 0, 0}},
		{"short record", []byte{0x16, 3, 3, 0, 3, 1, 0, 0}},
		{"oversized record", []byte{0x16, 3, 3, 0x40, 1}},
		{"truncated header", []byte{0x16, 3, 3}},
		{"truncated payload", []byte{0x16, 3, 3, 0, 4, 1}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ReadClientHello(bytes.NewReader(tt.data)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestParseSNIMalformed(t *testing.T) {
	// A large cipher suites length must not wrap the offset.
	hello := make([]byte, 46)
	hello[44], hello[45] = 0xff, 0xff
	if got := ParseSNI(hello); got != "" {
		t.Fatalf("unexpected SNI: %q", got)
	}

	for _, data := range [][]byte{
		{0},
		{0, 0, 0},
		{0, 0, 0xff, 0xff, 0},
		{0, 0, 0, 5, 0, 3, 0, 0, 1},
	} {
		hello := helloWithExtensions(data)
		if got := ParseSNI(hello); got != "" {
			t.Fatalf("extensions %x: unexpected SNI %q", data, got)
		}
		if got := SNIOffset(hello); got != -1 {
			t.Fatalf("extensions %x: unexpected offset %d", data, got)
		}
	}
}

func helloWithExtensions(data []byte) []byte {
	hello := make([]byte, 43)
	hello[0], hello[5] = 0x16, 1
	// Empty session ID, cipher suites and compression methods.
	hello = append(hello, 0, 0, 0, 0)
	hello = binary.BigEndian.AppendUint16(hello, uint16(len(data)))
	return append(hello, data...)
}

func TestSNIOffset(t *testing.T) {
	ext := []byte{0, 0, 0, 8, 0, 6, 0, 0, 3, 'a', 'b', 'c'}
	// Include a preceding extension to check absolute offsets.
	data := append([]byte{0, 10, 0, 1, 0}, ext...)
	hello := helloWithExtensions(data)
	if got := ParseSNI(hello); got != "abc" {
		t.Fatalf("SNI = %q", got)
	}
	offset := SNIOffset(hello)
	if offset != len(hello)-3 || string(hello[offset:]) != "abc" {
		t.Fatalf("SNI offset = %d", offset)
	}

	// The offset parser historically accepted a mismatched name-list length.
	hello[offset-5] = 0xff
	if got := ParseSNI(hello); got != "" {
		t.Fatalf("unexpected SNI = %q", got)
	}
	if got := SNIOffset(hello); got != offset {
		t.Fatalf("offset = %d, want %d", got, offset)
	}
}
