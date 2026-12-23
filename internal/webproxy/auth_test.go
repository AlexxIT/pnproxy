package webproxy

import "testing"

func TestBridgeCapability(t *testing.T) {
	for _, tt := range []struct{ secret, want string }{
		{"000102030405060708090a0b0c0d0e0f", "MHLEY5PmW1GWqJkSrlmJpvJUiLhBH_QKy6yKg8a0JPk"},
		{"dd000102030405060708090a0b0c0d0e0f", "IpJrt3e7sKtzPyoXy6w-Zj6GGEvsvclN66JzQEfPYLA"},
	} {
		secret, err := parseSecret(tt.secret)
		if err != nil {
			t.Fatal(err)
		}
		if got := bridgeCapability("proxy.example.com", secret); got != tt.want {
			t.Fatalf("got %s, want %s", got, tt.want)
		}
		if validBridge("other.example.com", secret, tt.want) {
			t.Fatal("accepted wrong host")
		}
	}
}

func TestTokenSigner(t *testing.T) {
	s, err := newTokenSigner()
	if err != nil {
		t.Fatal(err)
	}
	token, err := s.issue(tokenBootstrap)
	if err != nil {
		t.Fatal(err)
	}

	if !s.valid(tokenBootstrap, token) || s.valid(tokenSession, token) {
		t.Fatal("invalid token kind validation")
	}

	if s.valid(tokenBootstrap, token+"=") {
		t.Fatal("accepted noncanonical token")
	}
	other, err := newTokenSigner()
	if err != nil {
		t.Fatal(err)
	}

	if other.valid(tokenBootstrap, token) {
		t.Fatal("accepted foreign token")
	}
}

func TestParseSecret(t *testing.T) {
	for _, secret := range []string{"", "zz", "ee000102030405060708090a0b0c0d0e0f", "000102"} {
		if _, err := parseSecret(secret); err == nil {
			t.Fatalf("accepted %q", secret)
		}
	}
}
