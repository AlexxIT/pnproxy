package app

import (
	"maps"
	"net/url"
	"slices"
	"testing"
)

func TestParseAction(t *testing.T) {
	fields, params := ParseAction("static address 192.168.1.123")

	wantFields := []string{"static", "address", "192.168.1.123"}
	if !slices.Equal(fields, wantFields) {
		t.Fatalf("got fields %v, want %v", fields, wantFields)
	}

	wantParams := url.Values{
		"address": {"192.168.1.123"},
	}
	if !maps.EqualFunc(params, wantParams, slices.Equal[[]string]) {
		t.Fatalf("got params %v, want %v", params, wantParams)
	}
}
