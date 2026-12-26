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
		return ""
	}
	sessionIDLen := int(hello[i])
	i += 1 + sessionIDLen // cipher suites offset

	// uint16 - cipher suites length
	if i+2 > helloLen {
		return ""
	}
	cipherSuitesLen := int(binary.BigEndian.Uint16(hello[i:]))
	i += 2 + cipherSuitesLen // compression methods offset

	// byte - compression methods length
	if i+1 > helloLen {
		return ""
	}
	compressionMethodsLen := int(hello[i])
	i += 1 + compressionMethodsLen // extensions offset

	// uint16 - extensions length
	if i+2 > helloLen {
		return ""
	}
	extensionsLen := int(binary.BigEndian.Uint16(hello[i:]))

	if i+2+extensionsLen > helloLen {
		return ""
	}
	return parseExtensions(hello[i+2 : i+2+extensionsLen])
}

func parseExtensions(data []byte) string {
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
			return parseSNIExtension(data[i : i+extLen])
		}

		i += extLen
	}

	return ""
}

func parseSNIExtension(data []byte) string {
	dataLen := len(data)

	if dataLen < 5 {
		return ""
	}

	listLen := int(binary.BigEndian.Uint16(data))
	if listLen != dataLen-2 {
		return ""
	}

	nameType := data[2]
	const typeHostName = 0x00
	if nameType != typeHostName {
		return ""
	}

	nameLen := int(binary.BigEndian.Uint16(data[3:]))
	if nameLen != dataLen-5 {
		return ""
	}

	return string(data[5 : 5+nameLen])
}
