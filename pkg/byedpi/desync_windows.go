//go:build windows

package byedpi

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/AlexxIT/pnproxy/pkg/tlshello"
	"golang.org/x/sys/windows"
)

const (
	tlsRecordHeaderSize = 5
	tlsClientHello      = 1
	disorderSNIShift    = 3
)

var errMalformedClientHello = errors.New("byedpi: malformed TLS ClientHello")

func desyncFirst(c *net.TCPConn, p []byte) (int, error) {
	recordEnd := tlsRecordHeaderSize + int(binary.BigEndian.Uint16(p[3:tlsRecordHeaderSize]))
	offset := tlshello.SNIOffset(p[:recordEnd])
	if offset < 0 {
		return 0, errMalformedClientHello
	}
	offset += disorderSNIShift
	if offset <= 1 || offset >= len(p) {
		return 0, errMalformedClientHello
	}
	if err := sendWindowsStrategy(c, p, offset); err != nil {
		_ = c.Close()
		return 0, err
	}
	return len(p), nil
}

func sendWindowsStrategy(c *net.TCPConn, p []byte, disorderOffset int) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	remote, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok || remote.IP == nil {
		return errors.New("byedpi: invalid TCP remote address")
	}
	level, option := windows.IPPROTO_IP, windows.IP_TTL
	if remote.IP.To4() == nil {
		level, option = windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS
	}
	var originalTTL int
	var optionErr error
	err = raw.Control(func(fd uintptr) {
		originalTTL, optionErr = windows.GetsockoptInt(windows.Handle(fd), level, option)
	})
	if err != nil {
		return err
	}
	if optionErr != nil {
		return fmt.Errorf("read socket hop limit: %w", optionErr)
	}
	setTTL := func(value int) error {
		var setErr error
		err := raw.Control(func(fd uintptr) {
			setErr = windows.SetsockoptInt(windows.Handle(fd), level, option, value)
		})
		return errors.Join(err, setErr)
	}

	if err = writeAll(c, p[:1]); err != nil {
		return err
	}
	if err = setTTL(1); err != nil {
		return err
	}
	writeErr := writeAll(c, p[1:disorderOffset])
	restoreErr := setTTL(originalTTL)
	if err = errors.Join(writeErr, restoreErr); err != nil {
		return err
	}
	return writeAll(c, p[disorderOffset:])
}

func writeAll(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if n < 0 || n > len(p) {
			return fmt.Errorf("byedpi: invalid write count %d", n)
		}
		p = p[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
