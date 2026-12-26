package tlshello

import (
	"encoding/binary"
	"errors"
	"io"
)

const tlsClientHello = 1

func ReadClientHello(r io.Reader) ([]byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}

	n := int(binary.BigEndian.Uint16(header[3:]))
	if header[0] != 0x16 || n < 4 || n > 16*1024 {
		return nil, errors.New("tls: not a handshake")
	}

	// Read exactly one record, leaving subsequent data in the connection.
	buf := make([]byte, len(header)+n)
	copy(buf, header[:])
	if _, err := io.ReadFull(r, buf[len(header):]); err != nil {
		return nil, err
	}
	if buf[5] != tlsClientHello {
		return nil, errors.New("tls: not a client hello")
	}

	return buf, nil
}

func ParseSNI(hello []byte) string {
	_, data := sniExtension(hello)
	name := serverName(data)
	if name == nil || len(name) != len(data)-5 || int(binary.BigEndian.Uint16(data)) != len(data)-2 {
		return ""
	}
	return string(name)
}

// SNIOffset returns the hostname offset in a ClientHello record, or -1.
// It locates the first non-empty hostname without requiring an exact name-list length.
func SNIOffset(hello []byte) int {
	if len(hello) < 9 || hello[0] != 0x16 || hello[5] != tlsClientHello {
		return -1
	}

	offset, data := sniExtension(hello)
	if len(serverName(data)) == 0 {
		return -1
	}
	return offset + 5
}

func sniExtension(hello []byte) (int, []byte) {
	// https://datatracker.ietf.org/doc/html/rfc8446#page-27
	// byte - content type (0x16 - handshake)
	// uint16 - version
	// uint16 - packet length

	// byte - message type (0x01 - client hello)
	// uint24 - message length
	// uint16 - version
	// [32]byte - random

	helloLen := len(hello)
	i := 1 + 2 + 2 + 1 + 3 + 2 + 32 // session ID offset

	// byte - session ID length
	if i+1 > helloLen {
		return 0, nil
	}
	sessionIDLen := int(hello[i])
	i += 1 + sessionIDLen // cipher suites offset

	// uint16 - cipher suites length
	if i+2 > helloLen {
		return 0, nil
	}
	cipherSuitesLen := int(binary.BigEndian.Uint16(hello[i:]))
	i += 2 + cipherSuitesLen // compression methods offset

	// byte - compression methods length
	if i+1 > helloLen {
		return 0, nil
	}
	compressionMethodsLen := int(hello[i])
	i += 1 + compressionMethodsLen // extensions offset

	// uint16 - extensions length
	if i+2 > helloLen {
		return 0, nil
	}
	extensionsLen := int(binary.BigEndian.Uint16(hello[i:]))

	if i+2+extensionsLen > helloLen {
		return 0, nil
	}
	offset, data := findSNIExtension(hello[i+2 : i+2+extensionsLen])
	return i + 2 + offset, data
}

func findSNIExtension(data []byte) (int, []byte) {
	dataLen := len(data)

	for i := 0; i+4 <= dataLen; {
		extType := binary.BigEndian.Uint16(data[i:])
		extLen := int(binary.BigEndian.Uint16(data[i+2:]))
		i += 4

		if i+extLen > dataLen {
			break
		}

		const typeServerName = 0x00
		if extType == typeServerName {
			return i, data[i : i+extLen]
		}

		i += extLen
	}

	return 0, nil
}

func serverName(data []byte) []byte {
	if len(data) < 5 || data[2] != 0 {
		return nil
	}

	nameLen := int(binary.BigEndian.Uint16(data[3:]))
	if nameLen > len(data)-5 {
		return nil
	}
	return data[5 : 5+nameLen]
}
