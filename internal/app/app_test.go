package app

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/yellowdking/tailscale-hub/internal/config"
)

func TestGenerateACLJSON(t *testing.T) {
	cfg := &config.DERPConfig{
		Mode:               config.ModeIP,
		Host:               "43.155.231.14",
		IPv4:               "43.155.231.14",
		DERPPort:           33445,
		STUNPort:           3478,
		RegionID:           900,
		RegionCode:         "myderp",
		RegionName:         "My Custom DERP",
		CertSHA256:         "12ddf6eabc8e0ff782ef51ae0872fcb68fbc904922c84df217d92e4ec7860920",
		OmitDefaultRegions: true,
	}

	full, err := GenerateACLJSON(cfg, true)
	if err != nil {
		t.Fatalf("GenerateACLJSON(full): %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(full), &parsed); err != nil {
		t.Fatalf("generated full ACL is not valid JSON: %v\n%s", err, full)
	}
	if !strings.Contains(full, `"OmitDefaultRegions": true`) {
		t.Fatalf("missing OmitDefaultRegions:\n%s", full)
	}
	if !strings.Contains(full, `"CertName": "sha256-raw:12ddf6eabc8e0ff782ef51ae0872fcb68fbc904922c84df217d92e4ec7860920"`) {
		t.Fatalf("missing CertName:\n%s", full)
	}
	if !strings.Contains(full, `"IPv6": "none"`) {
		t.Fatalf("missing IPv6 none:\n%s", full)
	}
	for _, want := range []string{`"tagOwners"`, `"tag:server"`, `"autoApprovers"`, `"192.168.0.0/16"`, `"exitNode"`, `"autogroup:admin"`} {
		if !strings.Contains(full, want) {
			t.Fatalf("missing %s in full ACL:\n%s", want, full)
		}
	}

	domainCfg := &config.DERPConfig{
		Mode:               config.ModeDomain,
		Host:               "derp.example.com",
		IPv4:               "1.2.3.4",
		DERPPort:           443,
		STUNPort:           3478,
		RegionID:           901,
		RegionCode:         "hk",
		RegionName:         "HK DERP",
		OmitDefaultRegions: true,
	}
	domJSON, err := GenerateACLJSON(domainCfg, false)
	if err != nil {
		t.Fatalf("GenerateACLJSON(domain): %v", err)
	}
	if strings.Contains(domJSON, "CertName") {
		t.Fatalf("domain mode should omit CertName:\n%s", domJSON)
	}
}
