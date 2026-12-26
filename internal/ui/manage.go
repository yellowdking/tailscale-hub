package ui

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/charmbracelet/huh"
	"github.com/yellowdking/tailscale-hub/internal/app"
	"github.com/yellowdking/tailscale-hub/internal/config"
	"github.com/yellowdking/tailscale-hub/internal/installer"
	"github.com/yellowdking/tailscale-hub/internal/probe"
	"github.com/yellowdking/tailscale-hub/internal/systemd"
)

func RunStatusView(ctx context.Context, a *app.App) error {
	settings, _ := a.LoadSettings()

	fmt.Println()
	fmt.Println(titleStyle.Render("=== DERP 中继服务端 ==="))
	if settings != nil && settings.DERP != nil {
		d := settings.DERP
		state := a.Systemd.State(systemd.ServiceDERP)
		stateText := errStyle.Render(state)
		if state == "active" {
			stateText = okStyle.Render("运行中")
		}
		fmt.Printf("  状态: %s | 地址: %s | DERP: %d/tcp | STUN: %d/udp\n", stateText, d.Host, d.DERPPort, d.STUNPort)
		fmt.Printf("  防白嫖: %v | 禁用官方中继: %v\n", d.VerifyClients, d.OmitDefaultRegions)

		if state == "active" {
			expectedSHA := ""
			if d.Mode == config.ModeIP {
				expectedSHA = d.CertSHA256
			}
			if r, err := probe.CheckDERPHTTPS(ctx, d.Host, d.DERPPort, expectedSHA); err == nil {
				fmt.Println(okStyle.Render(fmt.Sprintf("  DERP 探活: 正常 (HTTP %d, %dms)", r.StatusCode, r.Latency.Milliseconds())))
			} else {
				fmt.Println(warnStyle.Render("  DERP 探活失败: " + err.Error()))
			}
			if r, err := probe.CheckSTUN(ctx, d.Host, d.STUNPort); err == nil {
				fmt.Println(okStyle.Render(fmt.Sprintf("  STUN 探活: 正常 (%s, %dms)", r.MappedAddr, r.Latency.Milliseconds())))
			} else {
				fmt.Println(warnStyle.Render("  STUN 探活失败: " + err.Error()))
			}
		}
	} else {
		fmt.Println(dimStyle.Render("  尚未配置 DERP 中继服务端"))
	}

	fmt.Println()
	fmt.Println(titleStyle.Render("=== Tailscale 组网状态 ==="))
	if installer.IsTailscaleInstalled(a.BinDir) && a.Systemd.IsActive(systemd.ServiceTailscaled) {
		if st, err := a.QueryTailscaleStatus(); err == nil {
			fmt.Printf("  登录状态: %s | 设备名: %s | 密钥有效期: %s\n", st.BackendState, st.HostName, st.KeyExpiry)
			if len(st.TailscaleIPs) > 0 {
				fmt.Printf("  组网 IP: %s\n", strings.Join(st.TailscaleIPs, ", "))
			}
		}
		if raw, err := a.RawTailscaleStatus(); err == nil && raw != "" {
			fmt.Println("\n节点列表:")
			fmt.Println(raw)
		}
		fmt.Println("\n中继与打洞检测 (netcheck):")
		if nc, err := a.RawTailscaleNetcheck(); err == nil && nc != "" {
			fmt.Println(nc)
		} else if err != nil {
			fmt.Println(warnStyle.Render("  netcheck 执行失败: " + err.Error()))
		}
	} else {
		fmt.Println(dimStyle.Render("  Tailscale 未安装或未运行"))
	}

	if settings != nil && settings.DERP != nil {
		showACL := false
		_ = huh.NewForm(huh.NewGroup(
			huh.NewConfirm().
				Title("是否显示当前中继对应的完整 Tailscale ACL 配置？").
				Affirmative("显示").
				Negative("跳过").
				Value(&showACL),
		)).Run()
		if showACL {
			if acl, err := app.GenerateACLJSON(settings.DERP, true); err == nil {
				fmt.Println()
				fmt.Println(acl)
			}
		}
	}
	return nil
}

func RunManageMenu(a *app.App) error {
	for {
		settings, _ := a.LoadSettings()
		derpState := a.Systemd.State(systemd.ServiceDERP)
		tsState := a.Systemd.State(systemd.ServiceTailscaled)
		verifyText := "未配置"
		if settings != nil && settings.DERP != nil {
			if settings.DERP.VerifyClients {
				verifyText = "已开启"
			} else {
				verifyText = "已关闭"
			}
		}

		fmt.Println()
		fmt.Println(titleStyle.Render("服务与日志管理"))
		fmt.Printf("  DERP 中继: %s（防白嫖: %s） | Tailscale: %s\n\n", derpState, verifyText, tsState)

		var action string
		form := huh.NewForm(
			huh.NewGroup(
				huh.NewSelect[string]().
					Title("选择操作").
					Options(
						huh.NewOption("重启 DERP 中继服务", "restart-derp"),
						huh.NewOption("启动 / 停止 DERP 中继服务", "toggle-derp"),
						huh.NewOption("切换 DERP 防白嫖开关 — 开启后仅自己账号设备可用", "toggle-verify"),
						huh.NewOption("查看 DERP 运行日志（最近 50 条）", "logs-derp"),
						huh.NewOption("重启 Tailscale 服务", "restart-ts"),
						huh.NewOption("启动 / 停止 Tailscale 服务", "toggle-ts"),
						huh.NewOption("查看 Tailscale 运行日志（最近 50 条）", "logs-ts"),
						huh.NewOption("返回主菜单", "back"),
					).
					Value(&action),
			),
		)
		if err := form.Run(); err != nil {
			if errors.Is(err, huh.ErrUserAborted) {
				return nil
			}
			return err
		}

		var err error
		switch action {
		case "restart-derp":
			err = a.Systemd.Restart(systemd.ServiceDERP)
			if err == nil {
				fmt.Println(okStyle.Render("DERP 中继服务已重启"))
			}
		case "toggle-derp":
			if a.Systemd.IsActive(systemd.ServiceDERP) {
				err = a.Systemd.Stop(systemd.ServiceDERP)
				if err == nil {
					fmt.Println(okStyle.Render("DERP 中继服务已停止"))
				}
			} else {
				err = a.Systemd.Start(systemd.ServiceDERP)
				if err == nil {
					fmt.Println(okStyle.Render("DERP 中继服务已启动"))
				}
			}
		case "toggle-verify":
			if settings == nil || settings.DERP == nil {
				err = errors.New("尚未配置 DERP 中继服务端")
			} else {
				target := !settings.DERP.VerifyClients
				err = a.ToggleVerifyClients(target)
				if err == nil {
					if target {
						fmt.Println(okStyle.Render("已开启防白嫖并重启 DERP 服务"))
					} else {
						fmt.Println(warnStyle.Render("已关闭防白嫖并重启 DERP 服务"))
					}
				}
			}
		case "logs-derp":
			var logs string
			logs, err = a.Systemd.Logs(systemd.ServiceDERP, 50)
			fmt.Println(logs)
		case "restart-ts":
			err = a.Systemd.Restart(systemd.ServiceTailscaled)
			if err == nil {
				fmt.Println(okStyle.Render("Tailscale 服务已重启"))
			}
		case "toggle-ts":
			if a.Systemd.IsActive(systemd.ServiceTailscaled) {
				err = a.Systemd.Stop(systemd.ServiceTailscaled)
				if err == nil {
					fmt.Println(okStyle.Render("Tailscale 服务已停止"))
				}
			} else {
				err = a.Systemd.Start(systemd.ServiceTailscaled)
				if err == nil {
					fmt.Println(okStyle.Render("Tailscale 服务已启动"))
				}
			}
		case "logs-ts":
			var logs string
			logs, err = a.Systemd.Logs(systemd.ServiceTailscaled, 50)
			fmt.Println(logs)
		case "back":
			return nil
		}

		if err != nil {
			fmt.Println(errStyle.Render("操作失败: " + err.Error()))
		}
		waitEnter()
	}
}
