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
)

func RunUpgradeMenu(ctx context.Context, a *app.App) error {
	for {
		tsVer := "未安装"
		if v, err := installer.InstalledTailscaleVersion(a.BinDir); err == nil && v != "" {
			tsVer = "v" + strings.TrimPrefix(v, "v")
		}
		derpVer := "未安装"
		if v, err := installer.InstalledDerperVersion(a.BinDir); err == nil && v != "" {
			derpVer = v
		}
		mirror := a.ResolveMirror("")
		mirrorText := "未设置（直连）"
		if mirror != "" {
			mirrorText = mirror
		}

		fmt.Println()
		fmt.Println(titleStyle.Render("升级核心与下载加速"))
		fmt.Printf("  Tailscale 核心: %s\n", tsVer)
		fmt.Printf("  DERP 中继核心:  %s\n", derpVer)
		fmt.Printf("  下载加速地址:   %s\n\n", mirrorText)

		var action string
		form := huh.NewForm(
			huh.NewGroup(
				huh.NewSelect[string]().
					Title("选择操作").
					Options(
						huh.NewOption("升级 / 安装 Tailscale 核心 — 从官方源更新并自动重启服务", "ts"),
						huh.NewOption("升级 / 安装 DERP 中继核心 — 更新 derper 并自动重启中继", "derp"),
						huh.NewOption("一键全部升级 — 同时更新 Tailscale 与 DERP 核心", "all"),
						huh.NewOption("升级 tailscale-hub 工具自身", "self"),
						huh.NewOption("设置下载加速地址 — 国内服务器下载慢时可填写代理前缀", "mirror"),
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
		case "ts":
			err = upgradeTailscaleFlow(ctx, a)
		case "derp":
			err = upgradeDERPFlow(ctx, a)
		case "all":
			if ver, e := a.UpgradeTailscale(ctx, "latest", printProgress); e != nil {
				fmt.Println(errStyle.Render("Tailscale 升级失败: " + e.Error()))
			} else {
				fmt.Println(okStyle.Render("Tailscale 已升级到 v" + strings.TrimPrefix(ver, "v")))
			}
			if ver, e := a.UpgradeDERP(ctx, "latest", printProgress); e != nil {
				fmt.Println(errStyle.Render("DERP 升级失败: " + e.Error()))
			} else {
				fmt.Println(okStyle.Render("DERP 核心已升级到 " + ver))
			}
		case "self":
			var tag string
			tag, err = installer.SelfUpdate(ctx, "latest", a.ResolveMirror(""), printProgress)
			if err == nil {
				fmt.Println(okStyle.Render("tailscale-hub 已升级到 " + tag + "（重新运行 tshub 生效）"))
			}
		case "mirror":
			err = editMirrorFlow(a)
		case "back":
			return nil
		}

		if err != nil && !errors.Is(err, huh.ErrUserAborted) {
			fmt.Println(errStyle.Render("操作失败: " + err.Error()))
		}
		waitEnter()
	}
}

func upgradeTailscaleFlow(ctx context.Context, a *app.App) error {
	version := "latest"
	if err := huh.NewForm(huh.NewGroup(
		huh.NewInput().
			Title("Tailscale 目标版本").
			Description("保持 latest 自动安装最新稳定版，或输入指定版本号如 1.106.6").
			Value(&version),
	)).Run(); err != nil {
		return err
	}
	ver, err := a.UpgradeTailscale(ctx, version, printProgress)
	if err != nil {
		return err
	}
	fmt.Println(okStyle.Render("Tailscale 核心已更新到 v" + strings.TrimPrefix(ver, "v")))
	return nil
}

func upgradeDERPFlow(ctx context.Context, a *app.App) error {
	ver, err := a.UpgradeDERP(ctx, "latest", printProgress)
	if err != nil {
		return err
	}
	fmt.Println(okStyle.Render("DERP 中继核心已更新到 " + ver))
	return nil
}

func editMirrorFlow(a *app.App) error {
	cfg, _ := a.LoadSettings()
	mirror := ""
	if cfg != nil {
		mirror = cfg.Mirror
	}
	if err := huh.NewForm(huh.NewGroup(
		huh.NewInput().
			Title("GitHub 下载加速地址").
			Description("留空表示直连；国内机器可填加速前缀，如 https://ghfast.top").
			Placeholder("https://ghfast.top").
			Value(&mirror).
			Validate(func(s string) error {
				_, err := config.NormalizeMirror(s)
				return err
			}),
	)).Run(); err != nil {
		return err
	}
	saved, err := a.SetMirror(mirror)
	if err != nil {
		return err
	}
	if saved == "" {
		fmt.Println(okStyle.Render("已清除加速地址（恢复直连）"))
	} else {
		fmt.Println(okStyle.Render("已保存加速地址: " + saved))
	}
	return nil
}

func RunUninstallWizard(a *app.App) error {
	confirm := false
	purge := false
	if err := huh.NewForm(huh.NewGroup(
		huh.NewConfirm().
			Title("确认卸载本机 Tailscale 与 DERP 服务及核心文件？").
			Affirmative("确认卸载").
			Negative("取消").
			Value(&confirm),
		huh.NewConfirm().
			Title("同时删除所有配置、自签证书与节点登录状态？").
			Description("如果之后还想重装并保留当前设备身份，请选择「保留」").
			Affirmative("全部删除").
			Negative("保留配置").
			Value(&purge),
	)).Run(); err != nil {
		return err
	}
	if !confirm {
		return nil
	}
	if err := a.Uninstall(purge); err != nil {
		return err
	}
	fmt.Println(okStyle.Render("卸载完成"))
	return nil
}
