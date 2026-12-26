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
