package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/yellowdking/tailscale-hub/internal/cert"
	"github.com/yellowdking/tailscale-hub/internal/config"
	"github.com/yellowdking/tailscale-hub/internal/installer"
	"github.com/yellowdking/tailscale-hub/internal/probe"
	"github.com/yellowdking/tailscale-hub/internal/systemd"
)

type App struct {
	Store   *config.Store
	Systemd *systemd.Manager
	BinDir  string
}

func New() *App {
	return &App{
		Store:   config.NewStore(config.DefaultConfigDir),
		Systemd: systemd.NewManager(systemd.UnitDir),
		BinDir:  config.DefaultBinDir,
	}
}

func DefaultHostname() string {
	h, err := os.Hostname()
	if err != nil || strings.TrimSpace(h) == "" {
		return "linux-node"
	}
	return strings.TrimSpace(h)
}

func (a *App) LoadSettings() (*config.Settings, error) {
	return a.Store.Load()
}

func (a *App) ResolveMirror(override string) string {
	if s := strings.TrimSpace(override); s != "" {
		return strings.TrimRight(s, "/")
	}
	if s := strings.TrimSpace(os.Getenv("TAILSCALE_HUB_MIRROR")); s != "" {
		return strings.TrimRight(s, "/")
	}
	if cfg, err := a.Store.Load(); err == nil && cfg.Mirror != "" {
		return cfg.Mirror
	}
	return ""
}

func (a *App) SetMirror(raw string) (string, error) {
	norm, err := config.NormalizeMirror(raw)
	if err != nil {
		return "", err
	}
	cfg, err := a.Store.Load()
	if err != nil {
		return "", err
	}
	cfg.Mirror = norm
	if err := a.Store.Save(cfg); err != nil {
		return "", err
	}
	return norm, nil
}

type DERPSetupInput struct {
	Mode               string
	Host               string
	IPv4               string
	IPv6               string
	DERPPort           int
	STUNPort           int
	HTTPPort           int
	RegionID           int
	RegionCode         string
	RegionName         string
	VerifyClients      bool
	OmitDefaultRegions bool
	UserspaceAuth      bool // if true, run tailscaled in userspace mode when setting up auth
}

type DERPSetupResult struct {
	Config      *config.DERPConfig
	FullACL     string
	DERPMapOnly string
	NeedsLogin  bool
	DERPCheck   *probe.DERPCheckResult
	DERPCheckEr error
	STUNCheck   *probe.STUNCheckResult
	STUNCheckEr error
}

func (a *App) SetupDERP(ctx context.Context, in DERPSetupInput, progress func(string)) (*DERPSetupResult, error) {
	if in.Mode != config.ModeIP && in.Mode != config.ModeDomain {
		return nil, fmt.Errorf("未知证书模式: %s", in.Mode)
	}
	if in.Mode == config.ModeIP {
		if err := config.ValidateIPv4(in.Host); err != nil {
			return nil, err
		}
		if in.IPv4 == "" {
			in.IPv4 = in.Host
		}
		in.HTTPPort = -1
	} else {
		if err := config.ValidateDomain(in.Host); err != nil {
			return nil, err
		}
		if in.HTTPPort == 0 {
			in.HTTPPort = 80
		}
	}
	if err := config.ValidatePort(in.DERPPort); err != nil {
		return nil, err
	}
	if err := config.ValidatePort(in.STUNPort); err != nil {
		return nil, err
	}
	if err := config.ValidateRegionID(in.RegionID); err != nil {
		return nil, err
	}
	if err := config.ValidateRegionCode(in.RegionCode); err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.RegionName) == "" {
		in.RegionName = config.DefaultRegionName
	}

	mirror := a.ResolveMirror("")
	if !installer.IsDerperInstalled(a.BinDir) {
		if _, err := installer.InstallDerper(ctx, "latest", mirror, a.BinDir, progress); err != nil {
			return nil, err
		}
	}

	certDir := config.DefaultCertDir
	var sha256Hex string
	if in.Mode == config.ModeIP {
		emit(progress, "准备 IP 自签证书...")
		cRes, err := cert.EnsureSelfSignedIP(certDir, in.Host, false)
		if err != nil {
			return nil, err
		}
		sha256Hex = cRes.SHA256
	} else {
		if err := os.MkdirAll(certDir, 0o700); err != nil {
			return nil, err
		}
	}

	needsLogin := false
	if in.VerifyClients {
		if !installer.IsTailscaleInstalled(a.BinDir) {
			if _, err := installer.InstallTailscale(ctx, "latest", mirror, a.BinDir, progress); err != nil {
				return nil, fmt.Errorf("开启防白嫖需安装 Tailscale 核心: %w", err)
			}
		}
		if !a.Systemd.IsActive(systemd.ServiceTailscaled) {
			emit(progress, "启动本地 Tailscale 服务用于防白嫖校验...")
			unit := systemd.RenderTailscaledUnit(a.BinDir, in.UserspaceAuth)
			if err := a.Systemd.WriteUnit(systemd.ServiceTailscaled, unit); err != nil {
				return nil, err
			}
			if err := a.Systemd.EnableAndRestart(systemd.ServiceTailscaled); err != nil {
				return nil, err
			}
			time.Sleep(1500 * time.Millisecond)
		}
		st, _ := a.QueryTailscaleStatus()
		if st == nil || st.BackendState != "Running" {
			needsLogin = true
		}
	}

	derpCfg := &config.DERPConfig{
		Enabled:            true,
		Mode:               in.Mode,
		Host:               strings.TrimSpace(in.Host),
		IPv4:               strings.TrimSpace(in.IPv4),
		IPv6:               strings.TrimSpace(in.IPv6),
		DERPPort:           in.DERPPort,
		STUNPort:           in.STUNPort,
		HTTPPort:           in.HTTPPort,
		RegionID:           in.RegionID,
		RegionCode:         strings.TrimSpace(in.RegionCode),
		RegionName:         strings.TrimSpace(in.RegionName),
		CertDir:            certDir,
		CertSHA256:         sha256Hex,
		VerifyClients:      in.VerifyClients,
		OmitDefaultRegions: in.OmitDefaultRegions,
	}

	emit(progress, "写入并启动 derper.service ...")
	if err := a.Systemd.WriteUnit(systemd.ServiceDERP, systemd.RenderDERPUnit(a.BinDir, derpCfg)); err != nil {
		return nil, err
	}
	if err := a.Systemd.EnableAndRestart(systemd.ServiceDERP); err != nil {
		return nil, err
	}

	settings, err := a.Store.Load()
	if err != nil {
		return nil, err
	}
	settings.DERP = derpCfg
	if err := a.Store.Save(settings); err != nil {
		return nil, err
	}

	time.Sleep(1200 * time.Millisecond)
	emit(progress, "执行 DERP / STUN 连通性自检...")
	fullACL, err := GenerateACLJSON(derpCfg, true)
	if err != nil {
		return nil, err
	}
	mapOnly, err := GenerateACLJSON(derpCfg, false)
	if err != nil {
		return nil, err
	}

	res := &DERPSetupResult{
		Config:      derpCfg,
		FullACL:     fullACL,
		DERPMapOnly: mapOnly,
		NeedsLogin:  needsLogin,
	}
	checkHost := derpCfg.Host
	if derpCfg.Mode == config.ModeIP {
		res.DERPCheck, res.DERPCheckEr = probe.CheckDERPHTTPS(ctx, checkHost, derpCfg.DERPPort, derpCfg.CertSHA256)
	} else {
		res.DERPCheck, res.DERPCheckEr = probe.CheckDERPHTTPS(ctx, checkHost, derpCfg.DERPPort, "")
	}
	res.STUNCheck, res.STUNCheckEr = probe.CheckSTUN(ctx, checkHost, derpCfg.STUNPort)
	return res, nil
}

type ClientSetupInput struct {
	Hostname          string
	AuthKey           string
	Userspace         bool
	TagServer         bool
	AdvertiseRoutes   []string
	AdvertiseExitNode bool
	AcceptRoutes      bool
	AcceptDNS         bool
}

func (a *App) SetupClient(ctx context.Context, in ClientSetupInput, out io.Writer, progress func(string)) error {
	mirror := a.ResolveMirror("")
	if !installer.IsTailscaleInstalled(a.BinDir) {
		if _, err := installer.InstallTailscale(ctx, "latest", mirror, a.BinDir, progress); err != nil {
			return err
		}
	}

	if !in.Userspace && (len(in.AdvertiseRoutes) > 0 || in.AdvertiseExitNode) {
		emit(progress, "开启内核 IP 转发（子网路由 / 出口节点必需）...")
		if err := systemd.EnableIPForwarding(); err != nil {
			return err
		}
	}

	emit(progress, "写入并启动 tailscaled.service ...")
	if err := a.Systemd.WriteUnit(systemd.ServiceTailscaled, systemd.RenderTailscaledUnit(a.BinDir, in.Userspace)); err != nil {
		return err
	}
	if err := a.Systemd.EnableAndRestart(systemd.ServiceTailscaled); err != nil {
		return err
	}
	time.Sleep(1500 * time.Millisecond)

	args := []string{"up"}
	if strings.TrimSpace(in.Hostname) != "" {
		args = append(args, "--hostname="+strings.TrimSpace(in.Hostname))
	}
	if strings.TrimSpace(in.AuthKey) != "" {
		args = append(args, "--auth-key="+strings.TrimSpace(in.AuthKey))
	}
	if in.TagServer {
		args = append(args, "--advertise-tags=tag:server")
	}
	if in.Userspace {
		args = append(args, "--accept-dns=false", "--accept-routes=false")
	} else {
		args = append(args, fmt.Sprintf("--accept-routes=%t", in.AcceptRoutes))
		args = append(args, fmt.Sprintf("--accept-dns=%t", in.AcceptDNS))
		if len(in.AdvertiseRoutes) > 0 {
			args = append(args, "--advertise-routes="+strings.Join(in.AdvertiseRoutes, ","))
		} else {
			args = append(args, "--advertise-routes=")
		}
		args = append(args, fmt.Sprintf("--advertise-exit-node=%t", in.AdvertiseExitNode))
	}

	emit(progress, "正在接入 Tailscale 网络（如需浏览器授权，请打开下方链接登录）...")
	cmd := exec.CommandContext(ctx, installer.TailscalePath(a.BinDir), args...)
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("tailscale up 执行未完成: %w", err)
	}

	settings, err := a.Store.Load()
	if err != nil {
		return err
	}
	settings.Client = &config.ClientConfig{
		Enabled:           true,
		Hostname:          strings.TrimSpace(in.Hostname),
		Userspace:         in.Userspace,
		TagServer:         in.TagServer,
		AdvertiseRoutes:   in.AdvertiseRoutes,
		AdvertiseExitNode: in.AdvertiseExitNode,
		AcceptRoutes:      in.AcceptRoutes,
		AcceptDNS:         in.AcceptDNS,
	}
	return a.Store.Save(settings)
}

func (a *App) ToggleVerifyClients(enabled bool) error {
	settings, err := a.Store.Load()
	if err != nil {
		return err
	}
	if settings.DERP == nil {
		return errors.New("尚未配置 DERP 中继服务端")
	}
	if enabled {
		st, err := a.QueryTailscaleStatus()
		if err != nil || st.BackendState != "Running" {
			return errors.New("本地 Tailscale 尚未登录运行，请先通过「加入组网」完成授权登录")
		}
	}
	settings.DERP.VerifyClients = enabled
	if err := a.Systemd.WriteUnit(systemd.ServiceDERP, systemd.RenderDERPUnit(a.BinDir, settings.DERP)); err != nil {
		return err
	}
	if err := a.Systemd.EnableAndRestart(systemd.ServiceDERP); err != nil {
		return err
	}
	return a.Store.Save(settings)
}

type TailscaleStatusSummary struct {
	BackendState string
	AuthURL      string
	HostName     string
	TailscaleIPs []string
	KeyExpiry    string
	PeerCount    int
}

func (a *App) QueryTailscaleStatus() (*TailscaleStatusSummary, error) {
	if !installer.IsTailscaleInstalled(a.BinDir) {
		return nil, errors.New("未安装 Tailscale")
	}
	out, err := exec.Command(installer.TailscalePath(a.BinDir), "status", "--json").Output()
	if err != nil {
		return nil, err
	}
	var raw struct {
		BackendState string `json:"BackendState"`
		AuthURL      string `json:"AuthURL"`
		Self         struct {
			HostName     string   `json:"HostName"`
			TailscaleIPs []string `json:"TailscaleIPs"`
			KeyExpiry    *string  `json:"KeyExpiry"`
		} `json:"Self"`
		Peer map[string]json.RawMessage `json:"Peer"`
	}
	if err := json.Unmarshal(out, &raw); err != nil {
		return nil, err
	}
	expiry := "永不过期"
	if raw.Self.KeyExpiry != nil && *raw.Self.KeyExpiry != "" {
		expiry = *raw.Self.KeyExpiry
	}
	return &TailscaleStatusSummary{
		BackendState: raw.BackendState,
		AuthURL:      raw.AuthURL,
		HostName:     raw.Self.HostName,
		TailscaleIPs: raw.Self.TailscaleIPs,
		KeyExpiry:    expiry,
		PeerCount:    len(raw.Peer),
	}, nil
}

func (a *App) RawTailscaleStatus() (string, error) {
	out, err := exec.Command(installer.TailscalePath(a.BinDir), "status").CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (a *App) RawTailscaleNetcheck() (string, error) {
	out, err := exec.Command(installer.TailscalePath(a.BinDir), "netcheck").CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (a *App) UpgradeTailscale(ctx context.Context, version string, progress func(string)) (string, error) {
	wasActive := a.Systemd.IsActive(systemd.ServiceTailscaled)
	ver, err := installer.InstallTailscale(ctx, version, a.ResolveMirror(""), a.BinDir, progress)
	if err != nil {
		return "", err
	}
	if wasActive {
		emit(progress, "重启运行中的 tailscaled.service ...")
		if err := a.Systemd.Restart(systemd.ServiceTailscaled); err != nil {
			return ver, err
		}
	}
	return ver, nil
}

func (a *App) UpgradeDERP(ctx context.Context, version string, progress func(string)) (string, error) {
	wasActive := a.Systemd.IsActive(systemd.ServiceDERP)
	ver, err := installer.InstallDerper(ctx, version, a.ResolveMirror(""), a.BinDir, progress)
	if err != nil {
		return "", err
	}
	if wasActive {
		emit(progress, "重启运行中的 derper.service ...")
		if err := a.Systemd.Restart(systemd.ServiceDERP); err != nil {
			return ver, err
		}
	}
	return ver, nil
}

func (a *App) Uninstall(purge bool) error {
	_ = a.Systemd.DisableAndRemove(systemd.ServiceDERP)
	_ = a.Systemd.DisableAndRemove(systemd.ServiceTailscaled)
	for _, p := range []string{
		installer.DerperPath(a.BinDir),
		installer.TailscalePath(a.BinDir),
		installer.TailscaledPath(a.BinDir),
		systemd.SysctlFile,
	} {
		_ = os.Remove(p)
	}
	if purge {
		_ = os.RemoveAll(a.Store.Dir)
		_ = os.RemoveAll("/var/lib/tailscale")
	}
	return nil
}

type aclDERPNode struct {
	Name     string `json:"Name"`
	RegionID int    `json:"RegionID"`
	HostName string `json:"HostName"`
	IPv4     string `json:"IPv4,omitempty"`
	IPv6     string `json:"IPv6,omitempty"`
	DERPPort int    `json:"DERPPort,omitempty"`
	STUNPort int    `json:"STUNPort,omitempty"`
	CertName string `json:"CertName,omitempty"`
}

type aclDERPRegion struct {
	RegionID   int           `json:"RegionID"`
	RegionCode string        `json:"RegionCode"`
	RegionName string        `json:"RegionName"`
	Nodes      []aclDERPNode `json:"Nodes"`
}

type aclDERPMap struct {
	OmitDefaultRegions bool                     `json:"OmitDefaultRegions"`
	Regions            map[string]aclDERPRegion `json:"Regions"`
}

// GenerateACLJSON produces valid Tailscale ACL JSON.
// When full is true, it returns a complete top-level ACL file safe for direct paste.
// When full is false, it returns only the "derpMap" object.
func GenerateACLJSON(cfg *config.DERPConfig, full bool) (string, error) {
	if cfg == nil {
		return "", errors.New("尚未配置 DERP 中继服务端")
	}
	node := aclDERPNode{
		Name:     fmt.Sprintf("%da", cfg.RegionID),
		RegionID: cfg.RegionID,
		HostName: cfg.Host,
		DERPPort: cfg.DERPPort,
		STUNPort: cfg.STUNPort,
	}
	if cfg.IPv4 != "" {
		node.IPv4 = cfg.IPv4
	}
	if cfg.IPv6 != "" {
		node.IPv6 = cfg.IPv6
	} else {
		node.IPv6 = "none"
	}
	if cfg.Mode == config.ModeIP && cfg.CertSHA256 != "" {
		node.CertName = "sha256-raw:" + cfg.CertSHA256
	}

	regionKey := fmt.Sprintf("%d", cfg.RegionID)
	dm := aclDERPMap{
		OmitDefaultRegions: cfg.OmitDefaultRegions,
		Regions: map[string]aclDERPRegion{
			regionKey: {
				RegionID:   cfg.RegionID,
				RegionCode: cfg.RegionCode,
				RegionName: cfg.RegionName,
				Nodes:      []aclDERPNode{node},
			},
		},
	}

	if !full {
		wrapper := map[string]any{"derpMap": dm}
		b, err := json.MarshalIndent(wrapper, "", "  ")
		return string(b), err
	}

	doc := struct {
		TagOwners     map[string][]string `json:"tagOwners"`
		AutoApprovers struct {
			Routes   map[string][]string `json:"routes"`
			ExitNode []string            `json:"exitNode"`
		} `json:"autoApprovers"`
		ACLs    []map[string]any `json:"acls"`
		DERPMap aclDERPMap       `json:"derpMap"`
	}{
		TagOwners: map[string][]string{
			"tag:server": {"autogroup:admin"},
		},
		ACLs: []map[string]any{
			{
				"action": "accept",
				"src":    []string{"*"},
				"dst":    []string{"*:*"},
			},
		},
		DERPMap: dm,
	}
	approvers := []string{"autogroup:admin", "tag:server"}
	doc.AutoApprovers.Routes = map[string][]string{
		"10.0.0.0/8":     approvers,
		"172.16.0.0/12":  approvers,
		"192.168.0.0/16": approvers,
	}
	doc.AutoApprovers.ExitNode = approvers
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func emit(fn func(string), msg string) {
	if fn != nil {
		fn(msg)
	}
}
