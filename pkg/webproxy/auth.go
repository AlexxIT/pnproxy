package webproxy

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
)

const (
	tokenBootstrap byte = 1
	tokenSession   byte = 2
)

// parseSecret accepts the standard secret and the dd random-padding variant.
func parseSecret(secret string) ([]byte, error) {
	b, err := hex.DecodeString(secret)
	if err != nil || (len(b) != 16 && (len(b) != 17 || b[0] != 0xdd)) {
		return nil, errors.New("webproxy: invalid secret")
	}

	return b, nil
}

// bridgeCapability binds the MTProxy secret to the canonical hostname.
func bridgeCapability(host string, secret []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("tdesktop-web-proxy-bridge-v1\n" + host))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func validBridge(host string, secret []byte, capability string) bool {
	return hmac.Equal([]byte(bridgeCapability(host, secret)), []byte(capability))
}

// tokenSigner authenticates opaque tokens independently of session state.
type tokenSigner struct {
	key [32]byte
}

func newTokenSigner() (*tokenSigner, error) {
	s := new(tokenSigner)
	if _, err := rand.Read(s.key[:]); err != nil {
		return nil, err
	}

	return s, nil
}

func (s *tokenSigner) sign(kind byte, nonce []byte) []byte {
	mac := hmac.New(sha256.New, s.key[:])
	mac.Write([]byte("tproxy-server-token-v1\x00"))
	mac.Write([]byte{kind})
	mac.Write(nonce)
	return mac.Sum(nil)[:16]
}

// issue encodes a random nonce followed by its truncated MAC.
func (s *tokenSigner) issue(kind byte) (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:16]); err != nil {
		return "", err
	}
	copy(b[16:], s.sign(kind, b[:16]))
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func (s *tokenSigner) valid(kind byte, token string) bool {
	if len(token) != 43 {
		return false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(b) != 32 {
		return false
	}

	return hmac.Equal(b[16:], s.sign(kind, b[:16]))
}
