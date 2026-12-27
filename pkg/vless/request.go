package vless

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
)

// readRequest reads the VLESS header without consuming application data.
func readRequest(r io.Reader, auth [16]byte) (string, string, error) {
	// Version (1), UUID (16), addons length (1), command (1),
	// destination port (2), and address type (1).
	var header [22]byte
	if _, err := io.ReadFull(r, header[:18]); err != nil {
		return "", "", err
	}

	if header[0] != 0 || subtle.ConstantTimeCompare(header[1:17], auth[:]) != 1 {
		return "", "", errors.New("vless: invalid version or authentication")
	}
	if header[17] != 0 {
		return "", "", errors.New("vless: unsupported addons")
	}

	// Reject unsupported commands before reading a destination (Mux has none).
	if _, err := io.ReadFull(r, header[18:19]); err != nil {
		return "", "", err
	}

	var network string
	switch header[18] {
	case 1:
		network = "tcp"
	case 2:
		network = "udp"
	default:
		return "", "", errors.New("vless: unsupported command")
	}

	// Destination port (2), address type (1), address (variable).
	if _, err := io.ReadFull(r, header[19:]); err != nil {
		return "", "", err
	}

	port := binary.BigEndian.Uint16(header[19:21])
	if port == 0 {
		return "", "", errors.New("vless: invalid port")
	}

	host, err := readHost(r, header[21])
	if err != nil {
		return "", "", err
	}

	return network, net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

// readHost reads an IPv4 address, a length-prefixed domain or an IPv6 address.
func readHost(r io.Reader, atyp byte) (string, error) {
	var buf [255]byte
	var size int

	switch atyp {
	case 1:
		size = net.IPv4len
	case 2:
		if _, err := io.ReadFull(r, buf[:1]); err != nil {
			return "", err
		}
		size = int(buf[0])
		if size == 0 {
			return "", errors.New("vless: empty domain")
		}
	case 3:
		size = net.IPv6len
	default:
		return "", errors.New("vless: unsupported address type")
	}

	if _, err := io.ReadFull(r, buf[:size]); err != nil {
		return "", err
	}

	if atyp != 2 {
		return net.IP(buf[:size]).String(), nil
	}

	host := string(buf[:size])
	if strings.ContainsAny(host, "\x00\r\n\t :[]") {
		return "", errors.New("vless: invalid domain")
	}

	return host, nil
}
