package tls

import (
	"crypto/tls"

	"golang.org/x/crypto/acme/autocert"
)

type acmeConfig struct {
	Email string   `yaml:"email"`
	Cache string   `yaml:"cache"`
	Hosts []string `yaml:"hosts"`
}

func (c acmeConfig) TLSConfig() *tls.Config {
	if c.Cache == "" || len(c.Hosts) == 0 {
		return nil
	}

	// Restrict certificate issuance to explicitly configured hosts.
	manager := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Email:      c.Email,
		Cache:      autocert.DirCache(c.Cache),
		HostPolicy: autocert.HostWhitelist(c.Hosts...),
	}

	return manager.TLSConfig()
}
