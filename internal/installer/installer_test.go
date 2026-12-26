package installer

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func TestParseSHA256Sums(t *testing.T) {
	raw := []byte("aaaa1111  derper-linux-amd64\nbbbb2222 *tailscale-hub-linux-arm64\n")
	if got := ParseSHA256Sums(raw, "derper-linux-amd64"); got != "aaaa1111" {
		t.Fatalf("got %q want aaaa1111", got)
	}
	if got := ParseSHA256Sums(raw, "tailscale-hub-linux-arm64"); got != "bbbb2222" {
		t.Fatalf("got %q want bbbb2222", got)
	}
	if got := ParseSHA256Sums(raw, "missing"); got != "" {
		t.Fatalf("expected empty, got %q", got)
	}
}

func TestExtractTailscaleTarball(t *testing.T) {
	dir := t.TempDir()
	tgzPath := filepath.Join(dir, "tailscale.tgz")
	f, err := os.Create(tgzPath)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	files := map[string]string{
		"tailscale_1.0_amd64/tailscale":  "ts-cli",
		"tailscale_1.0_amd64/tailscaled": "ts-daemon",
		"tailscale_1.0_amd64/README.txt": "ignored",
	}
	for name, body := range files {
		hdr := &tar.Header{Name: name, Mode: 0o755, Size: int64(len(body))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = gz.Close()
	_ = f.Close()

	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := extractTailscaleTarball(tgzPath, binDir); err != nil {
		t.Fatalf("extract failed: %v", err)
	}

	b1, err := os.ReadFile(filepath.Join(binDir, "tailscale"))
	if err != nil || string(b1) != "ts-cli" {
		t.Fatalf("tailscale mismatch: %q %v", string(b1), err)
	}
	b2, err := os.ReadFile(filepath.Join(binDir, "tailscaled"))
	if err != nil || string(b2) != "ts-daemon" {
		t.Fatalf("tailscaled mismatch: %q %v", string(b2), err)
	}
}

func TestApplyMirror(t *testing.T) {
	u := "https://github.com/yellowdking/tailscale-hub/releases/download/v0.1.2/SHA256SUMS"
	got := applyMirror(u, "https://hubproxy.wlyarlya.space")
	want := "https://hubproxy.wlyarlya.space/" + u
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	// Idempotent when mirror prefix is already present
	if got2 := applyMirror(got, "https://hubproxy.wlyarlya.space/"); got2 != want {
		t.Fatalf("expected idempotent result, got %q", got2)
	}
}
