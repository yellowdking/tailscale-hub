package systemd

import (
	"strings"
	"testing"

	"github.com/yellowdking/tailscale-hub/internal/config"
)

func TestRenderDERPUnit(t *testing.T) {
	cfg := &config.DERPConfig{
		Mode:          config.ModeIP,
		Host:          "1.2.3.4",
		DERPPort:      33445,
		STUNPort:      3478,
		CertDir:       "/etc/tailscale-hub/certs",
		VerifyClients: true,
	}
	unit := RenderDERPUnit("/usr/local/bin", cfg)
	for _, want := range []string{
		"After=network-online.target tailscaled.service",
		"-hostname=1.2.3.4",
		"-certmode=manual",
		"-a=:33445",
		"-http-port=-1",
		"-stun-port=3478",
		"-verify-clients",
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("unit missing %q:\n%s", want, unit)
		}
	}
}

func TestRenderTailscaledUnit(t *testing.T) {
	normal := RenderTailscaledUnit("/usr/local/bin", false)
	if strings.Contains(normal, "userspace-networking") || !strings.Contains(normal, "--port=41641") {
		t.Fatalf("unexpected normal unit:\n%s", normal)
	}
	us := RenderTailscaledUnit("/usr/local/bin", true)
	if !strings.Contains(us, "--tun=userspace-networking") || !strings.Contains(us, "--port=0") {
		t.Fatalf("unexpected userspace unit:\n%s", us)
	}
}
