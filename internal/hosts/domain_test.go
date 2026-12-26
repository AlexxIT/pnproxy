package hosts

import "testing"

func TestLookupDomain(t *testing.T) {
	items := map[string]string{
		"com":             "top",
		"example.com":     "domain",
		"www.example.com": "exact",
		"empty.net":       "",
	}

	tests := []struct {
		host string
		want string
		ok   bool
	}{
		{"www.example.com", "exact", true},
		{"sub.example.com", "top", true},
		{"example.com", "domain", true},
		{"example.net", "", false},
		{"empty.net", "", true},
		{"", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			got, ok := lookupDomain(items, tt.host)
			if got != tt.want || ok != tt.ok {
				t.Fatalf("lookup = %q, %t, want %q, %t", got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestFindRule(t *testing.T) {
	previous := static
	static = map[string]string{"example.com": "group"}
	defer func() { static = previous }()

	rules := map[string]string{
		"exact.example.com": "exact",
		"group":             "group handler",
		"default":           "named default",
	}
	lookup := func(name string) (string, bool) {
		handler, ok := rules[name]
		return handler, ok
	}

	tests := []struct {
		host string
		want string
		rule string
	}{
		{"exact.example.com", "exact", "exact.example.com"},
		{"other.example.com", "group handler", "group"},
		{"unknown.net", "fallback", "default"},
		{"default", "named default", "default"},
	}

	for _, tt := range tests {
		handler, rule := FindRule(tt.host, "fallback", lookup)
		if handler != tt.want || rule != tt.rule {
			t.Fatalf("%s: got %q, %q, want %q, %q", tt.host, handler, rule, tt.want, tt.rule)
		}
	}
}
