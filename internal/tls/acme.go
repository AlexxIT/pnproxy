package tls

import (
	"crypto/tls"
	"errors"

	"golang.org/x/crypto/acme/autocert"
)

type acmeConfig struct {
	Email   string   `yaml:"email"`
	Cache   string   `yaml:"cache"`
	Domains []string `yaml:"domains"`
}

func newACMEConfig(cfg acmeConfig) (*tls.Config, error) {
	if cfg.Cache == "" {
		return nil, errors.New("acme: cache is required")
	}
	if len(cfg.Domains) == 0 {
		return nil, errors.New("acme: domains are required")
	}

	// Restrict certificate issuance to explicitly configured domains.
	manager := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Email:      cfg.Email,
		Cache:      autocert.DirCache(cfg.Cache),
		HostPolicy: autocert.HostWhitelist(cfg.Domains...),
	}

	return manager.TLSConfig(), nil
}
