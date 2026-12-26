package ui

import (
	"testing"

	"github.com/yellowdking/tailscale-hub/internal/config"
)

func TestSanitizeHostname(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"txkr", "txkr"},
		{"HK DERP", "hk-derp"},
		{"  My_Relay--01  ", "my-relay-01"},
		{"香港节点", ""},
		{"香港-hk1", "hk1"},
	}
	for _, tc := range cases {
		if got := sanitizeHostname(tc.in); got != tc.want {
			t.Errorf("sanitizeHostname(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestDefaultRelayHostname(t *testing.T) {
	if got := defaultRelayHostname(nil, "txkr", "kr"); got != "txkr" {
		t.Fatalf("expected txkr, got %q", got)
	}
	if got := defaultRelayHostname(nil, "香港中转", "hk"); got != "hk" {
		t.Fatalf("expected fallback to regionCode hk, got %q", got)
	}
	if got := defaultRelayHostname(nil, config.DefaultRegionName, config.DefaultRegionCode); got != "derp-relay" {
		t.Fatalf("expected default derp-relay, got %q", got)
	}
	existing := &config.Settings{Client: &config.ClientConfig{Hostname: "my-box"}}
	if got := defaultRelayHostname(existing, "txkr", "kr"); got != "my-box" {
		t.Fatalf("expected existing client hostname my-box, got %q", got)
	}
}
