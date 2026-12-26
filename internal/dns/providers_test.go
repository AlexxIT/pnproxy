package dns

import (
	"context"
	"net"
	"net/url"
	"testing"
	"time"
)

func TestProviders(t *testing.T) {
	if testing.Short() {
		t.Skip("requires external DNS providers")
	}

	test := func(f func(params url.Values) dialFunc, provider string) {
		params := map[string][]string{"provider": {provider}}
		resolver := &net.Resolver{PreferGo: true, Dial: f(params)}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		addrs, err := resolver.LookupHost(ctx, "dns.google")
		if err != nil {
			t.Fatalf("%s: %v", provider, err)
		}
		if len(addrs) == 0 {
			t.Fatalf("%s: no addresses", provider)
		}
	}

	for provider := range providers {
		test(dialDNS, provider)
		test(dialDOH, provider)
		test(dialDOT, provider)
	}
}
