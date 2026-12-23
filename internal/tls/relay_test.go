package tls

import (
	"bufio"
	"io"
	"net"
	"testing"
)

type benchmarkWrappedConn struct{ net.Conn }

type benchmarkBufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *benchmarkBufferedConn) Read(p []byte) (int, error)          { return c.reader.Read(p) }
func (c *benchmarkBufferedConn) WriteTo(w io.Writer) (int64, error)  { return c.reader.WriteTo(w) }
func (c *benchmarkBufferedConn) ReadFrom(r io.Reader) (int64, error) { return io.Copy(c.Conn, r) }

func benchmarkTCPPair(b *testing.B) (*net.TCPConn, *net.TCPConn) {
	b.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	client, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { client.Close() })
	server, err := ln.AcceptTCP()
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { server.Close() })
	return client, server
}

func BenchmarkTCPRelay(b *testing.B) {
	for _, name := range []string{"TCP", "Wrapped", "Buffered"} {
		b.Run(name, func(b *testing.B) {
			sender, src := benchmarkTCPPair(b)
			dst, receiver := benchmarkTCPPair(b)
			var input net.Conn = src
			switch name {
			case "Wrapped":
				input = &benchmarkWrappedConn{src}
			case "Buffered":
				input = &benchmarkBufferedConn{Conn: src, reader: bufio.NewReader(src)}
			}
			done := make(chan error, 1)
			go func() { _, err := io.Copy(dst, input); dst.CloseWrite(); done <- err }()
			defer func() { sender.Close(); receiver.Close(); src.Close(); dst.Close(); <-done }()
			payload := make([]byte, 256*1024)
			received := make([]byte, len(payload))
			b.SetBytes(int64(len(payload)))
			b.ReportAllocs()
			result := make(chan error, 1)
			go func() {
				for i := 0; i < b.N; i++ {
					_, err := io.ReadFull(receiver, received)
					result <- err
					if err != nil {
						return
					}
				}
			}()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := sender.Write(payload); err != nil {
					b.Fatal(err)
				}
				if err := <-result; err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
		})
	}
}
