package probe

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	stunMagicCookie     uint32 = 0x2112A442
	stunBindingRequest  uint16 = 0x0001
	stunBindingResponse uint16 = 0x0101
	stunAttrSoftware    uint16 = 0x8022
	stunAttrFingerprint uint16 = 0x8028
	stunAttrXorMapped   uint16 = 0x0020
	stunFingerprintXOR  uint32 = 0x5354554e
)

var ipv4Endpoints = []string{
	"https://api4.ipify.org",
	"https://ipv4.icanhazip.com",
	"https://ifconfig.me/ip",
}

var ipv6Endpoints = []string{
	"https://api6.ipify.org",
	"https://ipv6.icanhazip.com",
}

// PublicIPResult describes the auto-detected public IPv4 and whether a transparent proxy TUN is active.
type PublicIPResult struct {
	IP          string
	FromHTTP    bool
	ProxyIfaces []string
}

// LikelyProxied reports true when the IP came from an external HTTP check while a proxy TUN interface is up.
func (r PublicIPResult) LikelyProxied() bool {
	return r.FromHTTP && len(r.ProxyIfaces) > 0
}

func DetectPublicIPv4(ctx context.Context) string {
	return DetectPublicIPv4Detailed(ctx).IP
}

// DetectPublicIPv4Detailed prefers local physical-interface public IPv4 or SSH_CONNECTION server IP
// before falling back to external HTTP probes, and reports active proxy TUN interfaces.
func DetectPublicIPv4Detailed(ctx context.Context) PublicIPResult {
	proxyIfaces := DetectProxyInterfaces()
	if ip := DetectLocalPublicIPv4(); ip != "" {
		return PublicIPResult{IP: ip, FromHTTP: false, ProxyIfaces: proxyIfaces}
	}
	if ip := parseSSHConnectionServerIP(os.Getenv("SSH_CONNECTION")); ip != "" {
		return PublicIPResult{IP: ip, FromHTTP: false, ProxyIfaces: proxyIfaces}
	}
	ip := detectPublicIP(ctx, ipv4Endpoints, true)
	return PublicIPResult{IP: ip, FromHTTP: ip != "", ProxyIfaces: proxyIfaces}
}

// DetectLocalPublicIPv4 returns the first global public IPv4 bound directly to a non-virtual interface.
func DetectLocalPublicIPv4() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var ips []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isVirtualInterface(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP.To4())
			if !ok || !isGlobalPublicIPv4(addr) {
				continue
			}
			ips = append(ips, addr.String())
		}
	}
	if len(ips) == 0 {
		return ""
	}
	sort.Strings(ips)
	return ips[0]
}

func parseSSHConnectionServerIP(sshConn string) string {
	fields := strings.Fields(strings.TrimSpace(sshConn))
	if len(fields) < 3 {
		return ""
	}
	addr, err := netip.ParseAddr(fields[2])
	if err != nil || !isGlobalPublicIPv4(addr) {
		return ""
	}
	return addr.String()
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isGlobalPublicIPv4(addr netip.Addr) bool {
	if !addr.Is4() || !addr.IsGlobalUnicast() || addr.IsPrivate() || cgnatPrefix.Contains(addr) {
		return false
	}
	return true
}

// DetectProxyInterfaces returns names of active transparent proxy TUN interfaces (excluding tailscale).
func DetectProxyInterfaces() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		if isProxyInterface(iface.Name) {
			out = append(out, iface.Name)
		}
	}
	sort.Strings(out)
	return out
}

func isProxyInterface(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" || strings.HasPrefix(lower, "tailscale") {
		return false
	}
	prefixes := []string{"singtun", "mihomo", "clash", "metacube", "v2ray", "xray", "tun", "utun"}
	for _, p := range prefixes {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}

func DetectPublicIPv6(ctx context.Context) string {
	return detectPublicIP(ctx, ipv6Endpoints, false)
}

func detectPublicIP(ctx context.Context, endpoints []string, wantV4 bool) string {
	network := "tcp4"
	if !wantV4 {
		network = "tcp6"
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, addr string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dctx, network, addr)
			},
		},
	}
	for _, ep := range endpoints {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "tailscale-hub")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(string(body)))
		if err != nil {
			continue
		}
		if wantV4 && addr.Is4() && !addr.IsPrivate() {
			return addr.String()
		}
		if !wantV4 && addr.Is6() && !addr.IsPrivate() && !addr.IsLinkLocalUnicast() {
			return addr.String()
		}
	}
	return ""
}

// DetectLocalLANSubnets returns non-virtual private IPv4 subnets attached to local interfaces.
func DetectLocalLANSubnets() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isVirtualInterface(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP.To4())
			if !ok || !addr.IsPrivate() {
				continue
			}
			ones, bits := ipNet.Mask.Size()
			if bits != 32 || ones < 8 || ones > 30 {
				continue
			}
			prefix := netip.PrefixFrom(addr, ones).Masked().String()
			if _, exists := seen[prefix]; !exists {
				seen[prefix] = struct{}{}
				out = append(out, prefix)
			}
		}
	}
	sort.Strings(out)
	return out
}

func isVirtualInterface(name string) bool {
	prefixes := []string{"lo", "docker", "br-", "veth", "virbr", "tailscale", "tun", "tap", "wg", "singtun", "cni", "flannel", "cali"}
	lower := strings.ToLower(name)
	for _, p := range prefixes {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}

// IsPortAvailable checks if a local TCP or UDP port can be bound on all interfaces.
func IsPortAvailable(network string, port int) bool {
	addr := fmt.Sprintf(":%d", port)
	switch network {
	case "tcp":
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return false
		}
		_ = ln.Close()
		return true
	case "udp":
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return false
		}
		_ = pc.Close()
		return true
	default:
		return false
	}
}

type DERPCheckResult struct {
	Latency    time.Duration
	CertSHA256 string
	StatusCode int
}

// CheckDERPHTTPS connects to a DERP HTTPS endpoint, checks GET /generate_204,
// and optionally verifies the peer certificate SHA-256 fingerprint.
func CheckDERPHTTPS(ctx context.Context, host string, port int, expectedSHA256 string) (*DERPCheckResult, error) {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config: &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: expectedSHA256 != "",
		},
	}

	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("TLS 连接失败: %w", err)
	}
	defer conn.Close()

	tlsConn := conn.(*tls.Conn)
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, errors.New("服务端未返回 TLS 证书")
	}
	sum := sha256.Sum256(state.PeerCertificates[0].Raw)
	gotSHA := hex.EncodeToString(sum[:])
	if expectedSHA256 != "" && !strings.EqualFold(gotSHA, expectedSHA256) {
		return nil, fmt.Errorf("证书指纹不匹配: 期望 %s，实际 %s", expectedSHA256, gotSHA)
	}

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	reqStr := fmt.Sprintf("GET /generate_204 HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
	if _, err := io.WriteString(conn, reqStr); err != nil {
		return nil, fmt.Errorf("发送探测请求失败: %w", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return nil, fmt.Errorf("读取探测响应失败: %w", err)
	}
	_ = resp.Body.Close()

	return &DERPCheckResult{
		Latency:    time.Since(start),
		CertSHA256: gotSHA,
		StatusCode: resp.StatusCode,
	}, nil
}

type STUNCheckResult struct {
	Latency    time.Duration
	MappedAddr string
}

// BuildTailscaleSTUNRequest builds a Tailscale-compatible 40-byte STUN Binding Request
// including SOFTWARE("tailnode") and RFC 5389 FINGERPRINT attributes.
func BuildTailscaleSTUNRequest(txID [12]byte) []byte {
	// Header (20 bytes) + SOFTWARE attr (4 + 8 = 12 bytes) + FINGERPRINT attr (4 + 4 = 8 bytes) = 40 bytes.
	pkt := make([]byte, 40)
	binary.BigEndian.PutUint16(pkt[0:2], stunBindingRequest)
	binary.BigEndian.PutUint16(pkt[2:4], 20) // attributes length (12 + 8)
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	copy(pkt[8:20], txID[:])

	// SOFTWARE attribute ("tailnode", 8 bytes, already 4-byte aligned)
	binary.BigEndian.PutUint16(pkt[20:22], stunAttrSoftware)
	binary.BigEndian.PutUint16(pkt[22:24], 8)
	copy(pkt[24:32], "tailnode")

	// FINGERPRINT attribute (CRC32 over preceding 32 bytes XOR 0x5354554e)
	binary.BigEndian.PutUint16(pkt[32:34], stunAttrFingerprint)
	binary.BigEndian.PutUint16(pkt[34:36], 4)
	fp := crc32.ChecksumIEEE(pkt[:32]) ^ stunFingerprintXOR
	binary.BigEndian.PutUint32(pkt[36:40], fp)
	return pkt
}

// CheckSTUN sends a Tailscale-compatible STUN Binding Request and parses the mapped address.
func CheckSTUN(ctx context.Context, host string, port int) (*STUNCheckResult, error) {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, fmt.Errorf("连接 STUN 失败: %w", err)
	}
	defer conn.Close()

	var txID [12]byte
	if _, err := rand.Read(txID[:]); err != nil {
		return nil, err
	}
	req := BuildTailscaleSTUNRequest(txID)

	start := time.Now()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("发送 STUN 包失败: %w", err)
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("等待 STUN 响应超时（请检查防火墙/安全组是否放行 UDP %d）: %w", port, err)
	}
	mapped, err := parseSTUNResponse(buf[:n], txID)
	if err != nil {
		return nil, err
	}
	return &STUNCheckResult{
		Latency:    time.Since(start),
		MappedAddr: mapped,
	}, nil
}

func parseSTUNResponse(pkt []byte, expectedTx [12]byte) (string, error) {
	if len(pkt) < 20 {
		return "", errors.New("STUN 响应包过短")
	}
	msgType := binary.BigEndian.Uint16(pkt[0:2])
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	cookie := binary.BigEndian.Uint32(pkt[4:8])
	if msgType != stunBindingResponse || cookie != stunMagicCookie {
		return "", fmt.Errorf("非预期的 STUN 响应类型 0x%04x", msgType)
	}
	if string(pkt[8:20]) != string(expectedTx[:]) {
		return "", errors.New("STUN 事务 ID 不匹配")
	}
	if 20+msgLen > len(pkt) {
		return "", errors.New("STUN 响应长度截断")
	}
	pos := 20
	end := 20 + msgLen
	for pos+4 <= end {
		attrType := binary.BigEndian.Uint16(pkt[pos : pos+2])
		attrLen := int(binary.BigEndian.Uint16(pkt[pos+2 : pos+4]))
		pos += 4
		if pos+attrLen > end {
			break
		}
		if attrType == stunAttrXorMapped && attrLen >= 8 {
			family := pkt[pos+1]
			xPort := binary.BigEndian.Uint16(pkt[pos+2:pos+4]) ^ uint16(stunMagicCookie>>16)
			if family == 0x01 && attrLen >= 8 {
				var ip [4]byte
				binary.BigEndian.PutUint32(ip[:], binary.BigEndian.Uint32(pkt[pos+4:pos+8])^stunMagicCookie)
				return fmt.Sprintf("%s:%d", net.IP(ip[:]).String(), xPort), nil
			}
		}
		pad := (4 - (attrLen % 4)) % 4
		pos += attrLen + pad
	}
	return "", nil
}
