package xnet

import (
	"bufio"
	"io"
	"net"
	"testing"
	"time"
)

type benchmarkWrappedConn struct{ net.Conn }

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
				input = NewBufferedConn(src, bufio.NewReader(src))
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

func TestRelay(t *testing.T) {
	client, src := net.Pipe()
	dst, server := net.Pipe()
	defer client.Close()
	defer src.Close()
	defer dst.Close()
	defer server.Close()

	for _, conn := range []net.Conn{client, src, dst, server} {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	}

	done := make(chan struct{})
	go func() {
		Relay(dst, src)
		close(done)
	}()

	for _, pair := range [][2]net.Conn{{client, server}, {server, client}} {
		written := make(chan error, 1)
		go func() {
			_, err := pair[0].Write([]byte("hello"))
			written <- err
		}()
		p := make([]byte, len("hello"))
		if _, err := io.ReadFull(pair[1], p); err != nil || string(p) != "hello" {
			t.Fatalf("read = %q, err = %v", p, err)
		}
		if err := <-written; err != nil {
			t.Fatal(err)
		}
	}

	_ = client.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not stop after client closed")
	}

	if _, err := server.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("read error = %v, want EOF", err)
	}
}
