package probe

import (
	"encoding/binary"
	"hash/crc32"
	"testing"
)

func TestBuildTailscaleSTUNRequest(t *testing.T) {
	var tx [12]byte
	for i := range tx {
		tx[i] = byte(i + 1)
	}
	pkt := BuildTailscaleSTUNRequest(tx)
	if len(pkt) != 40 {
		t.Fatalf("expected 40 bytes, got %d", len(pkt))
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != stunBindingRequest {
		t.Fatalf("wrong type: 0x%04x", binary.BigEndian.Uint16(pkt[0:2]))
	}
	if binary.BigEndian.Uint32(pkt[4:8]) != stunMagicCookie {
		t.Fatalf("wrong magic cookie")
	}
	wantFP := crc32.ChecksumIEEE(pkt[:32]) ^ stunFingerprintXOR
	gotFP := binary.BigEndian.Uint32(pkt[36:40])
	if gotFP != wantFP {
		t.Fatalf("fingerprint mismatch: got 0x%08x want 0x%08x", gotFP, wantFP)
	}
}

func TestIsVirtualInterface(t *testing.T) {
	if !isVirtualInterface("docker0") || !isVirtualInterface("tailscale0") || !isVirtualInterface("singtun0") {
		t.Fatal("expected virtual interfaces to be skipped")
	}
	if isVirtualInterface("eth0") || isVirtualInterface("enp5s0") {
		t.Fatal("expected physical interfaces not to be skipped")
	}
}

func TestIsProxyInterface(t *testing.T) {
	for _, name := range []string{"singtun0", "mihomo0", "clash0", "tun0", "utun3"} {
		if !isProxyInterface(name) {
			t.Fatalf("expected %q to be detected as proxy interface", name)
		}
	}
	for _, name := range []string{"eth0", "ens5", "docker0", "tailscale0", "lo"} {
		if isProxyInterface(name) {
			t.Fatalf("expected %q not to be detected as proxy interface", name)
		}
	}
}

func TestParseSSHConnectionServerIP(t *testing.T) {
	if got := parseSSHConnectionServerIP("171.37.92.161 54321 43.155.231.14 55822"); got != "43.155.231.14" {
		t.Fatalf("expected public server IP 43.155.231.14, got %q", got)
	}
	if got := parseSSHConnectionServerIP("171.37.92.161 54321 10.8.0.12 55822"); got != "" {
		t.Fatalf("expected private NAT IP ignored, got %q", got)
	}
	if got := parseSSHConnectionServerIP("171.37.92.161 54321 100.108.156.7 55822"); got != "" {
		t.Fatalf("expected CGNAT Tailscale IP ignored, got %q", got)
	}
}
