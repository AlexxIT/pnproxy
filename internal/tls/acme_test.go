package tls

import (
	"slices"
	"testing"

	"golang.org/x/crypto/acme"
)

func TestNewACMEConfig(t *testing.T) {
	for _, cfg := range []acmeConfig{
		{},
		{Cache: t.TempDir()},
		{Domains: []string{"example.com"}},
	} {
		if _, err := newACMEConfig(cfg); err == nil {
			t.Fatal("expected invalid configuration error")
		}
	}

	cfg, err := newACMEConfig(acmeConfig{
		Cache:   t.TempDir(),
		Domains: []string{"example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GetCertificate == nil || !slices.Contains(cfg.NextProtos, acme.ALPNProto) {
		t.Fatal("missing ACME TLS configuration")
	}
}
