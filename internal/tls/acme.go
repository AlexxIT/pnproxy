package tls

import (
	"crypto/tls"

	"golang.org/x/crypto/acme/autocert"
)

type acmeConfig struct {
	Email   string   `yaml:"email"`
	Cache   string   `yaml:"cache"`
	Domains []string `yaml:"domains"`
}

func (c acmeConfig) TLSConfig() *tls.Config {
	if c.Email == "" || c.Cache == "" || len(c.Domains) == 0 {
		return nil
	}

	// Restrict certificate issuance to explicitly configured domains.
	manager := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Email:      c.Email,
		Cache:      autocert.DirCache(c.Cache),
		HostPolicy: autocert.HostWhitelist(c.Domains...),
	}

	return manager.TLSConfig()
}
