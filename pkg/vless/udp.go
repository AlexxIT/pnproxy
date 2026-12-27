package vless

import (
	"encoding/binary"
	"io"
	"net"
	"time"
)

const udpIdleTimeout = 2 * time.Minute

// relayUDP relays length-prefixed VLESS packets to a single UDP destination.
func relayUDP(dst, src net.Conn) {
	// Activity in either direction extends the UDP session deadline.
	_ = dst.SetDeadline(time.Now().Add(udpIdleTimeout))

	// Client to destination: decode one frame at a time and send one datagram.
	go func() {
		defer dst.Close() // Unblock the UDP read when the client disconnects.

		var length [2]byte
		buf := make([]byte, 65535)

		for {
			if _, err := io.ReadFull(src, length[:]); err != nil {
				return
			}

			packet := buf[:binary.BigEndian.Uint16(length[:])]
			if _, err := io.ReadFull(src, packet); err != nil {
				return
			}

			if _, err := dst.Write(packet); err != nil {
				return
			}
			_ = dst.SetDeadline(time.Now().Add(udpIdleTimeout))
		}
	}()

	// Destination to client: reserve two bytes for the datagram length so each
	// reply can be written as a single VLESS frame.
	buf := make([]byte, 2+65535)

	for {
		n, err := dst.Read(buf[2:])
		if err != nil {
			return
		}
		_ = dst.SetDeadline(time.Now().Add(udpIdleTimeout))

		binary.BigEndian.PutUint16(buf[:2], uint16(n))

		// Avoid blocking indefinitely if the client stops reading.
		_ = src.SetWriteDeadline(time.Now().Add(udpIdleTimeout))
		if _, err := src.Write(buf[:2+n]); err != nil {
			return
		}
	}
}
