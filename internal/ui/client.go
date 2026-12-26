package ui

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/charmbracelet/huh"
	"github.com/yellowdking/tailscale-hub/internal/app"
	"github.com/yellowdking/tailscale-hub/internal/config"
	"github.com/yellowdking/tailscale-hub/internal/probe"
)

func RunClientWizard(ctx context.Context, a *app.App) error {
	existing, _ := a.LoadSettings()

	hostname := app.DefaultHostname()
	runMode := "full"
	authMode := "browser"
	authKey := ""
	tagServer := false
	acceptRoutes := true
	acceptDNS := true
	exitNode := false

	if existing != nil && existing.Client != nil {
		c := existing.Client
		if c.Hostname != "" {
			hostname = c.Hostname
		}
		if c.Userspace {
			runMode = "userspace"
		}
		tagServer = c.TagServer
		acceptRoutes = c.AcceptRoutes
		acceptDNS = c.AcceptDNS
		exitNode = c.AdvertiseExitNode
	}

	baseForm := huh.NewForm(
		huh.NewGroup(
			huh.NewInput().
				Title("设备名称").
				Description("在 Tailscale 设备列表中看到的本机名称").
				Placeholder(hostname).
				Value(&hostname),
			huh.NewSelect[string]().
				Title("接入模式").
				Description("普通设备互访选「完整组网」；仅给 DERP 做防白嫖验证选「轻量验证」").
				Options(
					huh.NewOption("完整组网（推荐）— 创建虚拟网卡，可与其他设备互访、开放内网", "full"),
					huh.NewOption("轻量验证模式 — 仅维持账号在线给 DERP 防白嫖，不改本机网络路由", "userspace"),
				).
				Value(&runMode),
			huh.NewSelect[string]().
				Title("账号登录方式").
				Description("新手选「浏览器链接登录」，弹出链接后在电脑/手机浏览器点开授权即可").
				Options(
					huh.NewOption("浏览器链接登录（推荐）— 终端显示登录链接，点开授权", "browser"),
					huh.NewOption("Auth Key 自动登录 — 使用后台生成的 tskey-auth-... 密钥", "key"),
				).
				Value(&authMode),
		),
	)
	if err := baseForm.Run(); err != nil {
		return err
	}

	if authMode == "key" {
		if err := huh.NewForm(huh.NewGroup(
			huh.NewInput().
				Title("输入 Auth Key").
				Description("可在 Tailscale 后台 Settings → Keys 中生成").
				Placeholder("tskey-auth-...").
				Value(&authKey).
				Validate(func(s string) error {
					if strings.TrimSpace(s) == "" {
						return fmt.Errorf("Auth Key 不能为空")
					}
					return nil
				}),
		)).Run(); err != nil {
			return err
		}
	}

	userspace := (runMode == "userspace")
	var routes []string

	if !userspace {
		var err error
		routes, err = promptSubnets()
		if err != nil {
			return err
		}

		optForm := huh.NewForm(
			huh.NewGroup(
				huh.NewConfirm().
					Title("是否允许其他设备使用本机作为出口节点（Exit Node）？").
					Description("开启后其他设备可通过本机出口上网；普通组网选「暂不开启」").
					Affirmative("开启").
					Negative("暂不开启").
					Value(&exitNode),
				huh.NewConfirm().
					Title("接受其他设备开放的局域网路由？").
					Description("开启后本机可访问家里/公司其他节点开放的内网设备").
					Affirmative("接受").
					Negative("不接受").
					Value(&acceptRoutes),
				huh.NewConfirm().
					Title("启用 MagicDNS（用设备名直接访问）？").
					Description("服务器如对本机 DNS 有特殊配置，可选择关闭").
					Affirmative("启用").
					Negative("关闭").
					Value(&acceptDNS),
				huh.NewConfirm().
					Title("标记为服务器节点（自动免 180 天密钥过期）？").
					Description("需先在 Tailscale ACL 保存过本工具生成的完整配置（含 tag:server），未保存过请先选「暂不标记」").
					Affirmative("标记 tag:server").
					Negative("暂不标记").
					Value(&tagServer),
			),
		)
		if err := optForm.Run(); err != nil {
			return err
		}
	}

	err := a.SetupClient(ctx, app.ClientSetupInput{
		Hostname:          strings.TrimSpace(hostname),
		AuthKey:           strings.TrimSpace(authKey),
		Userspace:         userspace,
		TagServer:         tagServer,
		AdvertiseRoutes:   routes,
		AdvertiseExitNode: exitNode,
		AcceptRoutes:      acceptRoutes,
		AcceptDNS:         acceptDNS,
	}, os.Stdout, printProgress)
	if err != nil {
		return err
	}

	fmt.Println()
	fmt.Println(okStyle.Render("本机已成功加入 Tailscale 组网"))
	if len(routes) > 0 || exitNode {
		fmt.Println(dimStyle.Render("提示：若已在 ACL 保存过本工具生成的 autoApprovers 配置，局域网路由与出口节点会自动批准；否则请到后台 Machines 页面勾选启用。"))
	}
	if st, err := a.QueryTailscaleStatus(); err == nil && len(st.TailscaleIPs) > 0 {
		fmt.Printf("  设备名: %s | 组网 IP: %s\n", st.HostName, strings.Join(st.TailscaleIPs, ", "))
	}
	return nil
}

func promptSubnets() ([]string, error) {
	detected := probe.DetectLocalLANSubnets()
	if len(detected) == 0 {
		raw := ""
		err := huh.NewForm(huh.NewGroup(
			huh.NewInput().
				Title("开放本机局域网网段（可选）").
				Description("让外网手机/电脑通过本机访问家里路由器、NAS 等内网设备，不需要请留空").
				Placeholder("例如 192.168.1.0/24（多个用逗号分隔）").
				Value(&raw).
				Validate(func(s string) error {
					_, err := config.ParseCIDRs(s)
					return err
				}),
		)).Run()
		if err != nil {
			return nil, err
		}
		return config.ParseCIDRs(raw)
	}

	choice := "none"
	opts := []huh.Option[string]{
		huh.NewOption("不开放局域网（仅本机互通，推荐默认）", "none"),
	}
	for _, sub := range detected {
		opts = append(opts, huh.NewOption(fmt.Sprintf("开放本机内网 %s（让外网设备访问此局域网）", sub), sub))
	}
	if len(detected) > 1 {
		all := strings.Join(detected, ",")
		opts = append(opts, huh.NewOption("全部开放 ("+strings.Join(detected, ", ")+")", all))
	}
	opts = append(opts, huh.NewOption("手动输入网段", "custom"))

	if err := huh.NewForm(huh.NewGroup(
		huh.NewSelect[string]().
			Title("是否开放本机所在局域网给其他 Tailscale 设备访问？").
			Description("如果这是家里的服务器/软路由/NAS，选对应内网即可外网直访家里所有设备").
			Options(opts...).
			Value(&choice),
	)).Run(); err != nil {
		return nil, err
	}
	if choice == "none" {
		return nil, nil
	}
	if choice != "custom" {
		return config.ParseCIDRs(choice)
	}

	raw := detected[0]
	if err := huh.NewForm(huh.NewGroup(
		huh.NewInput().
			Title("输入要开放的内网网段").
			Placeholder("例如 192.168.1.0/24, 192.168.2.0/24").
			Value(&raw).
			Validate(func(s string) error {
				_, err := config.ParseCIDRs(s)
				return err
			}),
	)).Run(); err != nil {
		return nil, err
	}
	return config.ParseCIDRs(raw)
}
