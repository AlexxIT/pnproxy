package webproxy

import (
	"encoding/binary"
	"errors"
)

const (
	frameOpen    byte = 0x01
	frameData    byte = 0x02
	frameClose   byte = 0x03
	frameWindow  byte = 0x04
	framePing    byte = 0x05
	framePong    byte = 0x06
	frameHello   byte = 0x10
	frameWelcome byte = 0x11
	frameBye     byte = 0x1f

	frameHeaderSize = 8
	maxFramePayload = 1 << 20
	maxBatchFrames  = 4096
	maxStreamID     = 1<<24 - 1
)

var errFrame = errors.New("webproxy: invalid frame")

// frame represents the shared WEB proxy wire format.
// The header contains a type byte, a 24-bit stream ID and a 32-bit length.
type frame struct {
	typ      byte
	streamID uint32
	payload  []byte
}

func (f frame) valid(fromClient bool) bool {
	n := len(f.payload)
	if f.streamID > maxStreamID || n > maxFramePayload {
		return false
	}

	switch f.typ {
	case frameOpen:
		return fromClient && f.streamID != 0 && n == 0
	case frameData:
		return f.streamID != 0 && n != 0
	case frameClose:
		return f.streamID != 0 && n == 0
	case frameWindow:
		return f.streamID != 0 && n == 4 && binary.BigEndian.Uint32(f.payload) != 0
	case framePing, framePong:
		return f.streamID == 0 && (f.typ == framePong) == fromClient
	case frameHello:
		return fromClient && f.streamID == 0 && n == 1 && f.payload[0] == 1
	case frameWelcome:
		return !fromClient && f.streamID == 0 && n == 0
	case frameBye:
		return !fromClient && f.streamID == 0
	}

	return false
}

// appendFrame appends a complete frame to a carrier batch.
func appendFrame(dst []byte, f frame, fromClient bool) ([]byte, error) {
	if !f.valid(fromClient) {
		return dst, errFrame
	}

	dst = binary.BigEndian.AppendUint32(dst, uint32(f.typ)<<24|f.streamID)
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(f.payload)))
	return append(dst, f.payload...), nil
}

// parseFrames validates a complete carrier batch before any frame is applied.
// Payload slices reference the original batch.
func parseFrames(b []byte, fromClient bool) ([]frame, error) {
	return parseFramesInto(nil, b, fromClient)
}

func parseFramesInto(frames []frame, b []byte, fromClient bool) ([]frame, error) {
	for len(b) != 0 {
		if len(b) < frameHeaderSize || len(frames) == maxBatchFrames {
			return nil, errFrame
		}
		n := binary.BigEndian.Uint32(b[4:8])
		if n > maxFramePayload || n > uint32(len(b)-frameHeaderSize) {
			return nil, errFrame
		}

		f := frame{
			typ:      b[0],
			streamID: binary.BigEndian.Uint32(b[:4]) & maxStreamID,
			payload:  b[8 : 8+int(n)],
		}
		if !f.valid(fromClient) {
			return nil, errFrame
		}
		frames = append(frames, f)
		b = b[8+int(n):]
	}

	if len(frames) == 0 {
		return nil, errFrame
	}

	return frames, nil
}
