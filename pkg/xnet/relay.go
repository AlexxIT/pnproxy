package xnet

import (
	"io"
	"net"
)

// Relay copies in both directions and closes each destination when copying ends.
func Relay(dst, src net.Conn) {
	go func() {
		_, _ = io.Copy(dst, src)
		_ = dst.Close()
	}()

	_, _ = io.Copy(src, dst)
	_ = src.Close()
}
