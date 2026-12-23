package faketls

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
)

func BenchmarkFakeTLSWrite(b *testing.B) {
	for _, size := range []int{1024, 16384, 65536} {
		for _, name := range []string{"Copy", "Buffers"} {
			b.Run(fmt.Sprintf("%s/%d", name, size), func(b *testing.B) {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					b.Fatal(err)
				}
				defer ln.Close()

				client, err := net.Dial("tcp", ln.Addr().String())
				if err != nil {
					b.Fatal(err)
				}
				defer client.Close()
				server, err := ln.Accept()
				if err != nil {
					b.Fatal(err)
				}
				defer server.Close()

				// Acknowledge each payload after consuming all record bytes.
				wireSize := int64(size + 5*((size+maxRecordSize-1)/maxRecordSize))
				done := make(chan error, 1)
				go func() {
					for {
						if _, err := io.CopyN(io.Discard, server, wireSize); err != nil {
							done <- err
							return
						}
						if _, err := server.Write([]byte{0}); err != nil {
							done <- err
							return
						}
					}
				}()
				defer func() {
					_ = client.Close()
					_ = server.Close()
					<-done
				}()

				write := NewConn(client).Write
				if name == "Copy" {
					write = func(p []byte) (int, error) { return benchmarkCopyWrite(client, p) }
				}
				payload := make([]byte, size)
				var ack [1]byte
				b.SetBytes(int64(size))
				b.ReportAllocs()
				b.ResetTimer()
				for range b.N {
					if _, err := write(payload); err != nil {
						b.Fatal(err)
					}
					if _, err := io.ReadFull(client, ack[:]); err != nil {
						b.Fatal(err)
					}
				}
				b.StopTimer()
			})
		}
	}
}

// benchmarkCopyWrite reproduces the previous record encoding strategy.
func benchmarkCopyWrite(conn net.Conn, p []byte) (int, error) {
	buf := make([]byte, 5+min(len(p), maxRecordSize))
	n := 0
	for len(p) > 0 {
		size := min(len(p), maxRecordSize)
		b := buf[:5+size]
		b[0], b[1], b[2] = 0x17, 3, 3
		binary.BigEndian.PutUint16(b[3:], uint16(size))
		copy(b[5:], p[:size])
		written, err := conn.Write(b)
		n += max(0, written-5)
		if err != nil {
			return n, err
		}
		if written != len(b) {
			return n, io.ErrShortWrite
		}
		p = p[size:]
	}
	return n, nil
}
