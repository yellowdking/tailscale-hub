package cert

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"testing"
)

func TestEnsureSelfSignedIP(t *testing.T) {
	dir := t.TempDir()
	res1, err := EnsureSelfSignedIP(dir, "159.195.185.11", false)
	if err != nil {
		t.Fatalf("generate cert: %v", err)
	}
	if len(res1.SHA256) != 64 {
		t.Fatalf("expected 64-char sha256 hex, got %q", res1.SHA256)
	}

	raw, err := os.ReadFile(res1.CertPath)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	blk, _ := pem.Decode(raw)
	parsed, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	if len(parsed.IPAddresses) != 1 || !parsed.IPAddresses[0].Equal(net.ParseIP("159.195.185.11")) {
		t.Fatalf("unexpected SAN IPs: %v", parsed.IPAddresses)
	}

	// Second call without force should reuse existing cert
	res2, err := EnsureSelfSignedIP(dir, "159.195.185.11", false)
	if err != nil {
		t.Fatalf("reuse cert: %v", err)
	}
	if res2.SHA256 != res1.SHA256 {
		t.Fatalf("expected reused sha256 %s, got %s", res1.SHA256, res2.SHA256)
	}

	// ReadCertSHA256 matches
	sha, err := ReadCertSHA256(res1.CertPath)
	if err != nil || sha != res1.SHA256 {
		t.Fatalf("ReadCertSHA256 mismatch: %q %v", sha, err)
	}
}
