package webproxy

import (
	"bytes"
	"testing"
)

func TestFrameCodec(t *testing.T) {
	f := frame{typ: frameData, streamID: 0x010203, payload: []byte{0xaa, 0xbb}}
	b, err := appendFrame(nil, f, true)
	if err != nil {
		t.Fatal(err)
	}

	want := []byte{2, 1, 2, 3, 0, 0, 0, 2, 0xaa, 0xbb}
	if !bytes.Equal(b, want) {
		t.Fatalf("got %x, want %x", b, want)
	}
	frames, err := parseFrames(append(b, b...), true)
	if err != nil || len(frames) != 2 {
		t.Fatalf("frames=%v err=%v", frames, err)
	}

	for _, got := range frames {
		if got.typ != f.typ || got.streamID != f.streamID || !bytes.Equal(got.payload, f.payload) {
			t.Fatalf("unexpected frame: %+v", got)
		}
	}

	for i := 0; i < len(want); i++ {
		if _, err := parseFrames(want[:i], true); err == nil {
			t.Fatalf("accepted truncated frame: %d", i)
		}
	}
}

func TestFrameValidation(t *testing.T) {
	for _, f := range []frame{
		{typ: frameOpen},
		{typ: frameData, streamID: 1},
		{typ: frameWindow, streamID: 1, payload: make([]byte, 4)},
		{typ: frameHello, payload: []byte{2}},
		{typ: frameWelcome},
		{typ: frameData, streamID: maxStreamID + 1, payload: []byte{1}},
		{typ: frameData, streamID: 1, payload: make([]byte, maxFramePayload+1)},
	} {
		if _, err := appendFrame(nil, f, true); err == nil {
			t.Fatalf("accepted invalid frame type %x", f.typ)
		}
	}
	b, err := appendFrame(nil, frame{typ: frameOpen, streamID: 1}, true)
	if err != nil {
		t.Fatal(err)
	}

	if _, err = parseFrames(bytes.Repeat(b, maxBatchFrames+1), true); err == nil {
		t.Fatal("accepted oversized batch")
	}

	if _, err = parseFrames(b, false); err == nil {
		t.Fatal("accepted server OPEN")
	}
}
