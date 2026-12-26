package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	DefaultConfigDir   = "/etc/tailscale-hub"
	DefaultCertDir     = "/etc/tailscale-hub/certs"
	DefaultBinDir      = "/usr/local/bin"
	DefaultDERPPort    = 33445
	DefaultSTUNPort    = 3478
	DefaultRegionID    = 900
	DefaultRegionCode  = "myderp"
	DefaultRegionName  = "My Custom DERP"
	ModeIP             = "ip"
	ModeDomain         = "domain"
	configFileName     = "config.json"
)

var (
	regionCodeRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	domainRe     = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)
)

type Settings struct {
	Mirror string        `json:"mirror,omitempty"`
	DERP   *DERPConfig   `json:"derp,omitempty"`
	Client *ClientConfig `json:"client,omitempty"`
}

type DERPConfig struct {
	Enabled            bool   `json:"enabled"`
	Mode               string `json:"mode"` // "ip" or "domain"
	Host               string `json:"host"` // IPv4 or domain
	IPv4               string `json:"ipv4,omitempty"`
	IPv6               string `json:"ipv6,omitempty"`
	DERPPort           int    `json:"derp_port"`
	STUNPort           int    `json:"stun_port"`
	HTTPPort           int    `json:"http_port"` // -1 disables HTTP
	RegionID           int    `json:"region_id"`
	RegionCode         string `json:"region_code"`
	RegionName         string `json:"region_name"`
	CertDir            string `json:"cert_dir"`
	CertSHA256         string `json:"cert_sha256,omitempty"`
	VerifyClients      bool   `json:"verify_clients"`
	OmitDefaultRegions bool   `json:"omit_default_regions"`
}

type ClientConfig struct {
	Enabled           bool     `json:"enabled"`
	Hostname          string   `json:"hostname,omitempty"`
	Userspace         bool     `json:"userspace,omitempty"`
	TagServer         bool     `json:"tag_server,omitempty"`
	AdvertiseRoutes   []string `json:"advertise_routes,omitempty"`
	AdvertiseExitNode bool     `json:"advertise_exit_node,omitempty"`
	AcceptRoutes      bool     `json:"accept_routes,omitempty"`
	AcceptDNS         bool     `json:"accept_dns,omitempty"`
}

type Store struct {
	Dir string
}

func NewStore(dir string) *Store {
	if strings.TrimSpace(dir) == "" {
		dir = DefaultConfigDir
	}
	return &Store{Dir: dir}
}

func (s *Store) Path() string {
	return filepath.Join(s.Dir, configFileName)
}

func (s *Store) Load() (*Settings, error) {
	data, err := os.ReadFile(s.Path())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &Settings{}, nil
		}
		return nil, fmt.Errorf("读取配置失败: %w", err)
	}
	var cfg Settings
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("解析配置文件失败: %w", err)
	}
	return &cfg, nil
}

func (s *Store) Save(cfg *Settings) error {
	if cfg == nil {
		cfg = &Settings{}
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return fmt.Errorf("创建配置目录失败: %w", err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化配置失败: %w", err)
	}
	data = append(data, '\n')
	tmpPath := s.Path() + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o600); err != nil {
		return fmt.Errorf("写入配置失败: %w", err)
	}
	if err := os.Rename(tmpPath, s.Path()); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("保存配置失败: %w", err)
	}
	return nil
}

func ValidatePort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("端口号必须在 1-65535 之间，当前为 %d", port)
	}
	return nil
}

func ValidateRegionID(id int) error {
	if id < 900 || id > 999 {
		return fmt.Errorf("自定义区域编号必须在 900-999 之间，当前为 %d", id)
	}
	return nil
}

func ValidateRegionCode(code string) error {
	code = strings.TrimSpace(code)
	if !regionCodeRe.MatchString(code) {
		return errors.New("区域代号仅支持小写字母、数字和连字符，且以字母或数字开头")
	}
	return nil
}

func ValidateIPv4(raw string) error {
	raw = strings.TrimSpace(raw)
	addr, err := netip.ParseAddr(raw)
	if err != nil || !addr.Is4() {
		return fmt.Errorf("请输入有效的 IPv4 地址（例如 1.2.3.4）")
	}
	return nil
}

func ValidateDomain(raw string) error {
	raw = strings.TrimSpace(raw)
	if !domainRe.MatchString(raw) {
		return errors.New("请输入有效的域名（例如 derp.example.com）")
	}
	return nil
}

func ParseCIDRs(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == ';'
	})
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		prefix, err := netip.ParsePrefix(p)
		if err != nil {
			return nil, fmt.Errorf("无效网段 %q（示例: 192.168.1.0/24）", p)
		}
		norm := prefix.Masked().String()
		if _, ok := seen[norm]; ok {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out, nil
}

func NormalizeMirror(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("加速地址需以 http:// 或 https:// 开头并包含有效域名")
	}
	return strings.TrimRight(raw, "/"), nil
}
