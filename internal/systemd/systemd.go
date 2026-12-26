package systemd

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/yellowdking/tailscale-hub/internal/config"
)

const (
	UnitDir           = "/etc/systemd/system"
	ServiceDERP       = "derper.service"
	ServiceTailscaled = "tailscaled.service"
	SysctlFile        = "/etc/sysctl.d/99-tailscale-hub.conf"
)

type Manager struct {
	UnitDir string
}

func NewManager(unitDir string) *Manager {
	if strings.TrimSpace(unitDir) == "" {
		unitDir = UnitDir
	}
	return &Manager{UnitDir: unitDir}
}

func RenderTailscaledUnit(binDir string, userspace bool) string {
	bin := filepath.Join(binDir, "tailscaled")
	execLine := fmt.Sprintf("%s --state=/var/lib/tailscale/tailscaled.state --socket=/run/tailscale/tailscaled.sock --port=41641", bin)
	if userspace {
		execLine = fmt.Sprintf("%s --tun=userspace-networking --state=/var/lib/tailscale/tailscaled.state --socket=/run/tailscale/tailscaled.sock --port=0", bin)
	}
	return fmt.Sprintf(`[Unit]
Description=Tailscale node agent (managed by tailscale-hub)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
RuntimeDirectory=tailscale
RuntimeDirectoryMode=0755
StateDirectory=tailscale
StateDirectoryMode=0700
ExecStart=%s
Restart=always
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
`, execLine)
}

func RenderDERPUnit(binDir string, cfg *config.DERPConfig) string {
	bin := filepath.Join(binDir, "derper")
	after := "network-online.target"
	wants := "network-online.target"
	if cfg.VerifyClients {
		after += " tailscaled.service"
		wants += " tailscaled.service"
	}

	certDir := cfg.CertDir
	if strings.TrimSpace(certDir) == "" {
		certDir = config.DefaultCertDir
	}
	certMode := "manual"
	httpPort := -1
	if cfg.Mode == config.ModeDomain {
		certMode = "letsencrypt"
		httpPort = cfg.HTTPPort
		if httpPort == 0 {
			httpPort = 80
		}
	}

	args := []string{
		bin,
		fmt.Sprintf("-hostname=%s", cfg.Host),
		fmt.Sprintf("-certmode=%s", certMode),
		fmt.Sprintf("-certdir=%s", certDir),
		fmt.Sprintf("-c=%s", filepath.Join(certDir, "derper.key")),
		fmt.Sprintf("-a=:%d", cfg.DERPPort),
		fmt.Sprintf("-http-port=%d", httpPort),
		"-stun=true",
		fmt.Sprintf("-stun-port=%d", cfg.STUNPort),
	}
	if cfg.VerifyClients {
		args = append(args, "-verify-clients")
	}

	return fmt.Sprintf(`[Unit]
Description=Tailscale DERP Relay Server (managed by tailscale-hub)
After=%s
Wants=%s

[Service]
Type=simple
ExecStart=%s
Restart=always
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
`, after, wants, strings.Join(args, " \\\n  "))
}

func (m *Manager) WriteUnit(serviceName, content string) error {
	if err := os.MkdirAll(m.UnitDir, 0o755); err != nil {
		return err
	}
	p := filepath.Join(m.UnitDir, serviceName)
	return os.WriteFile(p, []byte(content), 0o644)
}

func (m *Manager) DaemonReload() error {
	return runSystemctl("daemon-reload")
}

func (m *Manager) EnableAndRestart(serviceName string) error {
	if err := m.DaemonReload(); err != nil {
		return err
	}
	if err := runSystemctl("enable", serviceName); err != nil {
		return err
	}
	return runSystemctl("restart", serviceName)
}

func (m *Manager) Start(serviceName string) error {
	return runSystemctl("start", serviceName)
}

func (m *Manager) Stop(serviceName string) error {
	return runSystemctl("stop", serviceName)
}

func (m *Manager) Restart(serviceName string) error {
	return runSystemctl("restart", serviceName)
}

func (m *Manager) State(serviceName string) string {
	out, _ := exec.Command("systemctl", "is-active", serviceName).Output()
	s := strings.TrimSpace(string(out))
	if s == "" {
		return "inactive"
	}
	return s
}

func (m *Manager) IsActive(serviceName string) bool {
	return m.State(serviceName) == "active"
}

func (m *Manager) UnitExists(serviceName string) bool {
	_, err := os.Stat(filepath.Join(m.UnitDir, serviceName))
	return err == nil
}

func (m *Manager) Logs(serviceName string, lines int) (string, error) {
	if lines <= 0 {
		lines = 40
	}
	out, err := exec.Command("journalctl", "-u", serviceName, "-n", fmt.Sprintf("%d", lines), "--no-pager").CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("读取日志失败: %w", err)
	}
	return string(out), nil
}

func (m *Manager) DisableAndRemove(serviceName string) error {
	_ = exec.Command("systemctl", "disable", "--now", serviceName).Run()
	p := filepath.Join(m.UnitDir, serviceName)
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	_ = m.DaemonReload()
	return nil
}

func EnableIPForwarding() error {
	content := "net.ipv4.ip_forward = 1\nnet.ipv6.conf.all.forwarding = 1\n"
	if err := os.MkdirAll(filepath.Dir(SysctlFile), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(SysctlFile, []byte(content), 0o644); err != nil {
		return fmt.Errorf("写入转发配置失败: %w", err)
	}
	out, err := exec.Command("sysctl", "-p", SysctlFile).CombinedOutput()
	if err != nil {
		return fmt.Errorf("应用内核转发失败: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func runSystemctl(args ...string) error {
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("systemctl %s 失败: %s", strings.Join(args, " "), msg)
		}
		return fmt.Errorf("systemctl %s 失败: %w", strings.Join(args, " "), err)
	}
	return nil
}
