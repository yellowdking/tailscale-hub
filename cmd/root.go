package cmd

import (
	"context"
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/yellowdking/tailscale-hub/internal/app"
	"github.com/yellowdking/tailscale-hub/internal/config"
	"github.com/yellowdking/tailscale-hub/internal/installer"
	"github.com/yellowdking/tailscale-hub/internal/probe"
	"github.com/yellowdking/tailscale-hub/internal/ui"
)

var (
	Version = "dev"
	Commit  = "none"
)

func Execute() {
	root := newRootCmd()
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "错误:", err)
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	a := app.New()

	root := &cobra.Command{
		Use:   "tailscale-hub",
		Short: "Linux 端 Tailscale 组网与自建 DERP 中继交互管理工具",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireRoot(); err != nil {
				return err
			}
			return ui.RunMainMenu(cmd.Context(), a, Version)
		},
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	root.AddCommand(
		newVersionCmd(),
		newStatusCmd(a),
		newACLCmd(a),
		newCheckCmd(a),
		newUpgradeCmd(a),
	)
	return root
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "显示版本信息",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("tailscale-hub %s (%s)\n", Version, Commit)
		},
	}
}

func newStatusCmd(a *app.App) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "查看 DERP 中继与 Tailscale 组网状态",
		RunE: func(cmd *cobra.Command, args []string) error {
			return ui.RunStatusView(cmd.Context(), a)
		},
	}
}

func newACLCmd(a *app.App) *cobra.Command {
	fragment := false
	c := &cobra.Command{
		Use:   "acl",
		Short: "输出当前自建 DERP 的 Tailscale ACL JSON 配置",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := a.LoadSettings()
			if err != nil {
				return err
			}
			out, err := app.GenerateACLJSON(cfg.DERP, !fragment)
			if err != nil {
				return err
			}
			fmt.Println(out)
			return nil
		},
	}
	c.Flags().BoolVar(&fragment, "fragment", false, "仅输出 derpMap 片段（用于已有自定义 ACL 时合并）")
	return c
}

func newCheckCmd(a *app.App) *cobra.Command {
	return &cobra.Command{
		Use:   "check",
		Short: "检测当前 DERP HTTPS 与 STUN UDP 连通性",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := a.LoadSettings()
			if err != nil {
				return err
			}
			if cfg.DERP == nil {
				return fmt.Errorf("尚未配置 DERP 中继服务端")
			}
			d := cfg.DERP
			sha := ""
			if d.Mode == config.ModeIP {
				sha = d.CertSHA256
			}
			if r, err := probe.CheckDERPHTTPS(cmd.Context(), d.Host, d.DERPPort, sha); err != nil {
				fmt.Printf("[失败] DERP HTTPS (%s:%d/tcp): %v\n", d.Host, d.DERPPort, err)
			} else {
				fmt.Printf("[通过] DERP HTTPS (%s:%d/tcp): HTTP %d, %dms\n", d.Host, d.DERPPort, r.StatusCode, r.Latency.Milliseconds())
			}
			if r, err := probe.CheckSTUN(cmd.Context(), d.Host, d.STUNPort); err != nil {
				fmt.Printf("[失败] STUN (%s:%d/udp): %v\n", d.Host, d.STUNPort, err)
			} else {
				fmt.Printf("[通过] STUN (%s:%d/udp): %s, %dms\n", d.Host, d.STUNPort, r.MappedAddr, r.Latency.Milliseconds())
			}
			return nil
		},
	}
}

func newUpgradeCmd(a *app.App) *cobra.Command {
	target := "all"
	c := &cobra.Command{
		Use:   "upgrade",
		Short: "升级 Tailscale / DERP 核心或工具自身",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireRoot(); err != nil {
				return err
			}
			ctx := cmd.Context()
			progress := func(msg string) { fmt.Println("->", msg) }
			switch target {
			case "tailscale", "ts":
				v, err := a.UpgradeTailscale(ctx, "latest", progress)
				if err != nil {
					return err
				}
				fmt.Println("Tailscale 已升级到:", v)
			case "derp", "derper":
				v, err := a.UpgradeDERP(ctx, "latest", progress)
				if err != nil {
					return err
				}
				fmt.Println("DERP 核心已升级到:", v)
			case "self":
				v, err := installer.SelfUpdate(ctx, "latest", a.ResolveMirror(""), progress)
				if err != nil {
					return err
				}
				fmt.Println("tailscale-hub 已升级到:", v)
			case "all":
				return upgradeAll(ctx, a, progress)
			default:
				return fmt.Errorf("未知升级目标 %q（可选: all / tailscale / derp / self）", target)
			}
			return nil
		},
	}
	c.Flags().StringVar(&target, "target", "all", "升级目标: all / tailscale / derp / self")
	return c
}

func upgradeAll(ctx context.Context, a *app.App, progress func(string)) error {
	if v, err := a.UpgradeTailscale(ctx, "latest", progress); err != nil {
		return err
	} else {
		fmt.Println("Tailscale 已升级到:", v)
	}
	if v, err := a.UpgradeDERP(ctx, "latest", progress); err != nil {
		return err
	} else {
		fmt.Println("DERP 核心已升级到:", v)
	}
	return nil
}

func requireRoot() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("请使用 root 或 sudo 运行 tailscale-hub")
	}
	return nil
}
