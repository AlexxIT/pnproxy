package sni

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"

	"github.com/AlexxIT/pnproxy/pkg/xnet"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

func TestConnectionLog(t *testing.T) {
	var buf bytes.Buffer
	previous := log.Logger
	log.Logger = zerolog.New(&buf).Level(zerolog.TraceLevel)
	defer func() { log.Logger = previous }()

	for _, tt := range []struct {
		name  string
		err   error
		level string
	}{
		{"success", nil, "trace"},
		{"EOF", io.EOF, "debug"},
		{"client error", &xnet.ClientError{Err: errors.New("rejected")}, "debug"},
		{"joined client error", errors.Join(errors.New("consumed"), &xnet.ClientError{Err: errors.New("rejected")}), "debug"},
		{"backend error", &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, "warn"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			buf.Reset()
			connectionLog(tt.err).Send()
			var event struct {
				Level string `json:"level"`
			}
			if err := json.Unmarshal(buf.Bytes(), &event); err != nil {
				t.Fatal(err)
			}
			if event.Level != tt.level {
				t.Fatalf("level = %q, want %q", event.Level, tt.level)
			}
		})
	}
}
