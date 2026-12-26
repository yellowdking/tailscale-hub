package ui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/charmbracelet/huh"
	"github.com/yellowdking/tailscale-hub/internal/app"
	"github.com/yellowdking/tailscale-hub/internal/config"
	"github.com/yellowdking/tailscale-hub/internal/probe"
)

func RunServerWizard(ctx context.Context, a *app.App) error {
	existing, _ := a.LoadSettings()

	mode := config.ModeIP
	host := probe.DetectPublicIPv4(ctx)
	ipv4 := host
	ipv6 := probe.DetectPublicIPv6(ctx)
	derpPort := pickFreePort("tcp", config.DefaultDERPPort)
	stunPort := pickFreePort("udp", config.DefaultSTUNPort)
	regionID := config.DefaultRegionID
	regionCode := config.DefaultRegionCode
	regionName := config.DefaultRegionName
	verifyClients := true
	omitDefault := true

	if existing != nil && existing.DERP != nil {
		d := existing.DERP
		mode = d.Mode
		if d.Host != "" {
			host = d.Host
		}
		if d.IPv4 != "" {
			ipv4 = d.IPv4
		}
		ipv6 = d.IPv6
		if d.DERPPort > 0 {
			derpPort = d.DERPPort
		}
		if d.STUNPort > 0 {
			stunPort = d.STUNPort
		}
		if d.RegionID >= 900 && d.RegionID <= 999 {
			regionID = d.RegionID
		}
		if d.RegionCode != "" {
			regionCode = d.RegionCode
		}
		if d.RegionName != "" {
			regionName = d.RegionName
		}
		verifyClients = d.VerifyClients
		omitDefault = d.OmitDefaultRegions
	}

	modeForm := huh.NewForm(
		huh.NewGroup(
			huh.NewSelect[string]().
				Title("选择证书与接入方式").
				Description("新手推荐选「IP 直连」：不用域名、不占 80/443 端口、10 年免续期").
				Options(
					huh.NewOption("IP 直连（推荐）— 自动生成自签证书与指纹，免域名、免续期", config.ModeIP),
					huh.NewOption("域名自动证书 — 需域名已解析到本机，且 80/443 端口未被占用", config.ModeDomain),
				).
				Value(&mode),
		),
	)
	if err := modeForm.Run(); err != nil {
		return err
	}

	if mode == config.ModeDomain {
		if existing == nil || existing.DERP == nil || existing.DERP.Mode != config.ModeDomain {
			host = ""
			derpPort = 443
		}
	}

	derpPortStr := strconv.Itoa(derpPort)
	stunPortStr := strconv.Itoa(stunPort)
	regionIDStr := strconv.Itoa(regionID)

	hostTitle := "服务器公网 IPv4 地址"
	hostDesc := "已自动探测；若不准确请手动修改为本机公网 IP"
	hostPlaceholder := "例如 1.2.3.4"
	hostValidate := config.ValidateIPv4
	if mode == config.ModeDomain {
		hostTitle = "已解析到本机的域名"
		hostDesc = "请确保域名的 A 记录已指向本机公网 IP"
		hostPlaceholder = "例如 derp.example.com"
		hostValidate = config.ValidateDomain
	}

	paramForm := huh.NewForm(
		huh.NewGroup(
			huh.NewInput().
				Title(hostTitle).
				Description(hostDesc).
				Placeholder(hostPlaceholder).
				Value(&host).
				Validate(hostValidate),
			huh.NewInput().
				Title("DERP 中继端口（TCP）").
				Description("请确保云服务器安全组/防火墙放行此 TCP 端口").
				Placeholder(derpPortStr).
				Value(&derpPortStr).
				Validate(validatePortStr),
			huh.NewInput().
				Title("STUN 打洞辅助端口（UDP）").
				Description("帮助设备优先 P2P 直连；请确保防火墙放行此 UDP 端口").
				Placeholder(stunPortStr).
				Value(&stunPortStr).
				Validate(validatePortStr),
			huh.NewConfirm().
				Title("开启防白嫖保护（推荐）").
				Description("开启后仅你 Tailscale 账号下的设备可使用本中继，陌生人直接拒绝").
				Affirmative("开启").
				Negative("暂不开启").
				Value(&verifyClients),
			huh.NewConfirm().
				Title("禁用 Tailscale 官方中继（推荐）").
				Description("开启后打不通洞时只走本机中转，不绕行海外官方节点").
				Affirmative("禁用官方，仅走自建").
				Negative("保留官方作为备用").
				Value(&omitDefault),
		),
	)
	if err := paramForm.Run(); err != nil {
		return err
	}

	advanced := false
	if err := huh.NewForm(huh.NewGroup(
		huh.NewConfirm().
			Title("是否自定义区域编号与显示名称？").
			Description("单台节点直接选「使用默认」即可（默认编号 900 / 名称 My Custom DERP）").
			Affirmative("自定义").
			Negative("使用默认").
			Value(&advanced),
	)).Run(); err != nil {
		return err
	}

	if advanced {
		advForm := huh.NewForm(
			huh.NewGroup(
				huh.NewInput().
					Title("区域编号（900-999）").
					Description("多台自建中继时每台填不同编号").
					Value(&regionIDStr).
					Validate(validateRegionIDStr),
				huh.NewInput().
					Title("区域代号").
					Description("纯小写字母/数字，如 hk、myderp").
					Value(&regionCode).
					Validate(config.ValidateRegionCode),
				huh.NewInput().
					Title("区域显示名称").
					Description("在 tailscale netcheck 中看到的名字").
					Value(&regionName),
			),
		)
		if err := advForm.Run(); err != nil {
			return err
		}
	}

	userspaceAuth := true
	if verifyClients {
		modeChoice := "userspace"
		if err := huh.NewForm(huh.NewGroup(
			huh.NewSelect[string]().
				Title("本机 Tailscale 认证运行方式").
				Description("本机仅做中转服务器选「轻量验证模式」即可，不会改动服务器现有网络和路由").
				Options(
					huh.NewOption("轻量验证模式（推荐）— 仅用于防白嫖验证，不建虚拟网卡、不改路由", "userspace"),
					huh.NewOption("完整组网模式 — 本机同时也作为普通节点加入 Tailscale 互通", "full"),
				).
				Value(&modeChoice),
		)).Run(); err != nil {
			return err
		}
		userspaceAuth = (modeChoice == "userspace")
	}

	dp, _ := strconv.Atoi(strings.TrimSpace(derpPortStr))
	sp, _ := strconv.Atoi(strings.TrimSpace(stunPortStr))
	rid, _ := strconv.Atoi(strings.TrimSpace(regionIDStr))

	if mode == config.ModeIP {
		ipv4 = strings.TrimSpace(host)
	}

	res, err := a.SetupDERP(ctx, app.DERPSetupInput{
		Mode:               mode,
		Host:               strings.TrimSpace(host),
		IPv4:               ipv4,
		IPv6:               ipv6,
		DERPPort:           dp,
		STUNPort:           sp,
		RegionID:           rid,
		RegionCode:         strings.TrimSpace(regionCode),
		RegionName:         strings.TrimSpace(regionName),
		VerifyClients:      verifyClients,
		OmitDefaultRegions: omitDefault,
		UserspaceAuth:      userspaceAuth,
	}, printProgress)
	if err != nil {
		return err
	}

	printDERPResult(res)

	if res.NeedsLogin {
		fmt.Println()
		loginNow := true
		if err := huh.NewForm(huh.NewGroup(
			huh.NewConfirm().
				Title("防白嫖需要本机登录你的 Tailscale 账号，现在立即获取授权链接？").
				Description("选择「立即登录」后会输出链接，在浏览器点开确认即可自动完成").
				Affirmative("立即登录").
				Negative("稍后再说").
				Value(&loginNow),
		)).Run(); err == nil && loginNow {
			fmt.Println(dimStyle.Render("\n打开下方链接用你的 Tailscale 账号确认授权（按 Ctrl+C 可跳过）："))
			err := a.SetupClient(ctx, app.ClientSetupInput{
				Hostname:  "derp-relay",
				Userspace: userspaceAuth,
			}, os.Stdout, printProgress)
			if err != nil {
				fmt.Println(warnStyle.Render("登录未完成: " + err.Error()))
				fmt.Println(dimStyle.Render("可稍后在主菜单选择「加入组网」完成登录。"))
			} else {
				fmt.Println(okStyle.Render("\n防白嫖账号授权成功！"))
				fmt.Println(warnStyle.Render("重要提醒：请到 https://login.tailscale.com/admin/machines 找到 derp-relay，点右侧「...」→ Disable key expiry（禁用密钥过期）。"))
			}
		}
	}
	return nil
}

func printDERPResult(res *app.DERPSetupResult) {
	fmt.Println()
	fmt.Println(okStyle.Render("DERP 中继服务端已启动"))
	fmt.Printf("  地址: %s | DERP(TCP): %d | STUN(UDP): %d\n", res.Config.Host, res.Config.DERPPort, res.Config.STUNPort)
	if res.Config.VerifyClients {
		fmt.Println("  防白嫖: 已开启（仅允许你同一账号下的设备使用）")
	} else {
		fmt.Println("  防白嫖: 未开启")
	}

	fmt.Println()
	fmt.Println(titleStyle.Render("本机连通性自检:"))
	if res.DERPCheckEr == nil && res.DERPCheck != nil {
		fmt.Println(okStyle.Render(fmt.Sprintf("  [通过] DERP HTTPS (%d/tcp) 响应 HTTP %d，延迟 %dms", res.Config.DERPPort, res.DERPCheck.StatusCode, res.DERPCheck.Latency.Milliseconds())))
	} else {
		fmt.Println(warnStyle.Render(fmt.Sprintf("  [未通] DERP HTTPS (%d/tcp): %v", res.Config.DERPPort, res.DERPCheckEr)))
		fmt.Println(dimStyle.Render("         请检查云服务器安全组/防火墙是否放行 TCP " + strconv.Itoa(res.Config.DERPPort)))
	}
	if res.STUNCheckEr == nil && res.STUNCheck != nil {
		fmt.Println(okStyle.Render(fmt.Sprintf("  [通过] STUN (%d/udp) 反射地址 %s，延迟 %dms", res.Config.STUNPort, res.STUNCheck.MappedAddr, res.STUNCheck.Latency.Milliseconds())))
	} else {
		fmt.Println(warnStyle.Render(fmt.Sprintf("  [未通] STUN (%d/udp): %v", res.Config.STUNPort, res.STUNCheckEr)))
		fmt.Println(dimStyle.Render("         请检查云服务器安全组/防火墙是否放行 UDP " + strconv.Itoa(res.Config.STUNPort)))
	}

	fmt.Println()
	fmt.Println(titleStyle.Render("下一步：在 Tailscale 后台启用此中继"))
	fmt.Println("  1. 打开 https://login.tailscale.com/admin/acls/file")
	fmt.Println("  2. 如果之前没改过 ACL，直接全选替换为下方完整配置并保存：")
	fmt.Println()
	fmt.Println(res.FullACL)
	fmt.Println()
	fmt.Println(dimStyle.Render("提示：随时可执行 `tshub acl` 再次查看此配置；若已有自定义 ACL，执行 `tshub acl --fragment` 仅复制 derpMap 片段。"))
}

func pickFreePort(network string, preferred int) int {
	if probe.IsPortAvailable(network, preferred) {
		return preferred
	}
	for p := preferred + 1; p < preferred+50; p++ {
		if probe.IsPortAvailable(network, p) {
			return p
		}
	}
	return preferred
}

func validatePortStr(s string) error {
	p, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return errors.New("请输入有效端口号")
	}
	return config.ValidatePort(p)
}

func validateRegionIDStr(s string) error {
	id, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return errors.New("请输入 900-999 之间的数字")
	}
	return config.ValidateRegionID(id)
}
