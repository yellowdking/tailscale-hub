package ui

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/yellowdking/tailscale-hub/internal/app"
	"github.com/yellowdking/tailscale-hub/internal/installer"
	"github.com/yellowdking/tailscale-hub/internal/systemd"
)

var (
	titleStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("39"))
	okStyle    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("42"))
	warnStyle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("214"))
	errStyle   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("196"))
	dimStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
)

func printHeader(a *app.App, version string) {
	fmt.Println()
	header := "Tailscale Hub"
	if version != "" && version != "dev" {
		header += " " + version
	}
	fmt.Println(titleStyle.Render(header))

	tsStatus := "未安装"
	if ver, err := installer.InstalledTailscaleVersion(a.BinDir); err == nil && ver != "" {
		state := "已停止"
		if a.Systemd.IsActive(systemd.ServiceTailscaled) {
			state = "运行中"
		}
		tsStatus = fmt.Sprintf("v%s (%s)", strings.TrimPrefix(ver, "v"), state)
	}

	derpStatus := "未安装"
	if ver, err := installer.InstalledDerperVersion(a.BinDir); err == nil && ver != "" {
		state := "已停止"
		if a.Systemd.IsActive(systemd.ServiceDERP) {
			state = "运行中"
		}
		if cfg, err := a.LoadSettings(); err == nil && cfg.DERP != nil {
			if cfg.DERP.VerifyClients {
				state += " · 防白嫖开"
			} else {
				state += " · 防白嫖关"
			}
		}
		derpStatus = fmt.Sprintf("%s (%s)", ver, state)
	}

	fmt.Println(dimStyle.Render(fmt.Sprintf("Tailscale: %s | DERP 中继: %s", tsStatus, derpStatus)))
	fmt.Println()
}

func printProgress(msg string) {
	fmt.Println(dimStyle.Render("-> " + msg))
}

func waitEnter() {
	fmt.Print(dimStyle.Render("\n按回车继续..."))
	_, _ = bufio.NewReader(os.Stdin).ReadBytes('\n')
}
