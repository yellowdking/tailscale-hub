package config

import "testing"

func TestStoreSaveAndLoad(t *testing.T) {
	store := NewStore(t.TempDir())
	empty, err := store.Load()
	if err != nil {
		t.Fatalf("load empty: %v", err)
	}
	if empty.DERP != nil || empty.Client != nil {
		t.Fatalf("expected empty settings, got %+v", empty)
	}

	want := &Settings{
		Mirror: "https://ghfast.top",
		DERP: &DERPConfig{
			Enabled:            true,
			Mode:               ModeIP,
			Host:               "1.2.3.4",
			IPv4:               "1.2.3.4",
			DERPPort:           33445,
			STUNPort:           3478,
			HTTPPort:           -1,
			RegionID:           900,
			RegionCode:         "myderp",
			RegionName:         "My Custom DERP",
			CertDir:            DefaultCertDir,
			CertSHA256:         "abcdef",
			VerifyClients:      true,
			OmitDefaultRegions: true,
		},
	}
	if err := store.Save(want); err != nil {
		t.Fatalf("save: %v", err)
	}

	got, err := store.Load()
	if err != nil {
		t.Fatalf("load saved: %v", err)
	}
	if got.Mirror != want.Mirror || got.DERP == nil || got.DERP.Host != "1.2.3.4" || !got.DERP.VerifyClients {
		t.Fatalf("mismatch: got %+v", got)
	}
}

func TestValidators(t *testing.T) {
	if err := ValidatePort(33445); err != nil {
		t.Fatalf("valid port failed: %v", err)
	}
	if err := ValidatePort(0); err == nil {
		t.Fatal("expected error for port 0")
	}
	if err := ValidateRegionID(900); err != nil {
		t.Fatalf("valid region id failed: %v", err)
	}
	if err := ValidateRegionID(100); err == nil {
		t.Fatal("expected error for region id 100")
	}
	if err := ValidateIPv4("43.155.231.14"); err != nil {
		t.Fatalf("valid ipv4 failed: %v", err)
	}
	if err := ValidateIPv4("2001:db8::1"); err == nil {
		t.Fatal("expected error for ipv6 in ValidateIPv4")
	}
	if err := ValidateDomain("derp.example.com"); err != nil {
		t.Fatalf("valid domain failed: %v", err)
	}
	if err := ValidateDomain("not a domain"); err == nil {
		t.Fatal("expected error for invalid domain")
	}

	cidrs, err := ParseCIDRs("192.168.1.5/24, 10.0.0.1/24 192.168.1.0/24")
	if err != nil {
		t.Fatalf("ParseCIDRs failed: %v", err)
	}
	if len(cidrs) != 2 || cidrs[0] != "192.168.1.0/24" || cidrs[1] != "10.0.0.0/24" {
		t.Fatalf("unexpected cidrs: %v", cidrs)
	}

	m, err := NormalizeMirror("https://ghfast.top/")
	if err != nil || m != "https://ghfast.top" {
		t.Fatalf("unexpected mirror: %q %v", m, err)
	}
	if _, err := NormalizeMirror("ftp://example.com"); err == nil {
		t.Fatal("expected error for ftp mirror")
	}
}
