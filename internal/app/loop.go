package app

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	listenerMu sync.RWMutex
	listeners  = make(map[net.Addr]netip.AddrPort)
)

func RegisterListener(addr net.Addr) {
	bound, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return
	}

	listenerMu.Lock()
	listeners[addr] = bound
	listenerMu.Unlock()
}

func ListenAndServe(srv *http.Server) error {
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return err
	}

	RegisterListener(ln.Addr())

	return srv.Serve(ln)
}

func NewDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout: timeout,
		Control: checkLoop,
	}
}

func NewTransport() *http.Transport {
	dialer := NewDialer(30 * time.Second)
	dialer.KeepAlive = 30 * time.Second

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = dialer.DialContext

	return transport
}

// checkLoop runs after DNS resolution, before the socket is connected.
func checkLoop(network, address string, _ syscall.RawConn) error {
	dst, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}

	ip := dst.Addr().Unmap()

	listenerMu.RLock()
	defer listenerMu.RUnlock()

	for addr, bound := range listeners {
		if !strings.HasPrefix(network, addr.Network()) || bound.Port() != dst.Port() {
			continue
		}

		host := bound.Addr().Unmap()
		wildcard := host.IsUnspecified() && (!host.Is4() || ip.Is4())
		if host == ip || (wildcard && isLocalIP(ip)) {
			return fmt.Errorf("proxy loop detected: %s %s", network, address)
		}
	}

	return nil
}

func isLocalIP(ip netip.Addr) bool {
	if ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}

	addrs, _ := net.InterfaceAddrs()

	for _, addr := range addrs {
		a, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}

		local, ok := netip.AddrFromSlice(a.IP)
		if ok && local.Unmap() == ip.WithZone("") {
			return true
		}
	}

	return false
}
