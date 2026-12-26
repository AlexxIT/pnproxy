package doh

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestConn(t *testing.T) {
	query := []byte{1, 2, 3}
	reply := []byte{4, 5, 6}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Accept") != "application/dns-message" || r.Header.Get("Content-Type") != "application/dns-message" {
			t.Error("unexpected request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		b, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(b, query) {
			t.Errorf("query = %x, err = %v", b, err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(reply)
	}))
	defer server.Close()

	conn := NewConn(context.Background(), server.Client(), server.URL)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	b := bytes.Clone(query)
	if n, err := conn.WriteTo(b, nil); err != nil || n != len(b) {
		t.Fatalf("write = %d, %v", n, err)
	}
	clear(b)

	n, _, err := conn.ReadFrom(b)
	if err != nil || !bytes.Equal(b[:n], reply) {
		t.Fatalf("read = %x, %v", b[:n], err)
	}
	if _, err = conn.Read(b); err != io.EOF {
		t.Fatalf("second read = %v, want EOF", err)
	}
}
