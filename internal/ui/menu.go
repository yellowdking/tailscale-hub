package ui

import (
	"context"
	"errors"
	"fmt"

	"github.com/charmbracelet/huh"
	"github.com/yellowdking/tailscale-hub/internal/app"
)

func RunMainMenu(ctx context.Context, a *app.App, version string) error {
	for {
		printHeader(a, version)
		var action string
		form := huh.NewForm(
			huh.NewGroup(
				huh.NewSelect[string]().
					Title("选择操作（方向键选择，回车确认）").
					Options(
						huh.NewOption("配置中继服务端 — 把本机搭建为自建 DERP 节点（支持防白嫖与 ACL 生成）", "server"),
						huh.NewOption("加入组网 — 把本机连入 Tailscale 网络（可选开放局域网 / 出口节点）", "client"),
						huh.NewOption("查看状态与测试 — 查看设备延迟、中继路径、连通自检与 ACL 配置", "status"),
						huh.NewOption("服务与日志管理 — 启停服务、开关防白嫖、查看运行日志", "manage"),
						huh.NewOption("升级核心与加速 — 升级 Tailscale / DERP 核心、本工具、设置下载加速", "upgrade"),
						huh.NewOption("卸载 — 停止并清理本机服务与核心文件", "uninstall"),
						huh.NewOption("退出", "exit"),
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
		case "server":
			err = RunServerWizard(ctx, a)
		case "client":
			err = RunClientWizard(ctx, a)
		case "status":
			err = RunStatusView(ctx, a)
		case "manage":
			err = RunManageMenu(a)
		case "upgrade":
			err = RunUpgradeMenu(ctx, a)
		case "uninstall":
			err = RunUninstallWizard(a)
		case "exit":
			return nil
		}

		if err != nil && !errors.Is(err, huh.ErrUserAborted) {
			fmt.Println(errStyle.Render("错误: " + err.Error()))
		}
		if action != "manage" && action != "upgrade" {
			waitEnter()
		}
	}
}
