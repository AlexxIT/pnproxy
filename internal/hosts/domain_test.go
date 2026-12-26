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
