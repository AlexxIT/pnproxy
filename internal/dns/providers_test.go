package dns

import (
	"context"
	"net"
	"net/url"
	"testing"
)

func TestProviders(t *testing.T) {
	test := func(f func(params url.Values) dialFunc, provider string) {
		params := map[string][]string{"provider": {provider}}
		resolver := &net.Resolver{PreferGo: true, Dial: f(params)}
		addrs, err := resolver.LookupHost(context.Background(), "dns.google")
		if err != nil {
			t.Fatalf("%s: %v", provider, err)
		}
		if len(addrs) != 4 {
			t.Fatalf("%s: got %d addresses, want 4", provider, len(addrs))
		}
	}

	for provider := range providers {
		test(dialDNS, provider)
		test(dialDOH, provider)
		test(dialDOT, provider)
	}
}
