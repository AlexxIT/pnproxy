package webproxy

import (
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"html/template"
	"net/http"
)

//go:embed bridge.html
var bridgeHTML string

//go:embed bridge.js
var bridgeJS string

var bridgeTemplate = template.Must(template.New("bridge").Parse(bridgeHTML))

// serveBridge renders the page after the caller authenticates the capability.
func serveBridge(w http.ResponseWriter, bootstrap string) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	nonce := base64.RawStdEncoding.EncodeToString(b[:])

	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-DNS-Prefetch-Control", "off")
	h.Set("Permissions-Policy", "autoplay=(), camera=(), microphone=(), geolocation=(), display-capture=(), payment=(), usb=(), clipboard-read=(), clipboard-write=()")
	h.Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; connect-src 'self'; frame-ancestors http://127.0.0.1:*; script-src 'nonce-"+nonce+"'; sandbox allow-same-origin allow-scripts")

	_ = bridgeTemplate.Execute(w, struct {
		Nonce     string
		Bootstrap string
		Script    template.JS
	}{
		Nonce:     nonce,
		Bootstrap: bootstrap,
		Script:    template.JS(bridgeJS),
	})
}
