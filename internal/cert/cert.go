package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

type SelfSignedResult struct {
	CertPath string
	KeyPath  string
	SHA256   string
}

// EnsureSelfSignedIP ensures a 10-year self-signed TLS certificate for the given IPv4/IPv6
// exists at <certDir>/<ip>.crt and <certDir>/<ip>.key. If force is false and a valid
// matching certificate already exists, it is reused.
func EnsureSelfSignedIP(certDir, ipStr string, force bool) (*SelfSignedResult, error) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return nil, fmt.Errorf("无效 IP 地址: %q", ipStr)
	}
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		return nil, fmt.Errorf("创建证书目录失败: %w", err)
	}

	certPath := filepath.Join(certDir, ipStr+".crt")
	keyPath := filepath.Join(certDir, ipStr+".key")

	if !force {
		if sha, err := verifyExistingIPCert(certPath, keyPath, ip); err == nil {
			return &SelfSignedResult{CertPath: certPath, KeyPath: keyPath, SHA256: sha}, nil
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("生成密钥失败: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("生成证书序列号失败: %w", err)
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: ipStr,
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{ip},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("生成自签证书失败: %w", err)
	}

	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("编码私钥失败: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})

	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("写入私钥文件失败: %w", err)
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return nil, fmt.Errorf("写入证书文件失败: %w", err)
	}

	sum := sha256.Sum256(derBytes)
	return &SelfSignedResult{
		CertPath: certPath,
		KeyPath:  keyPath,
		SHA256:   hex.EncodeToString(sum[:]),
	}, nil
}

func ReadCertSHA256(certPath string) (string, error) {
	data, err := os.ReadFile(certPath)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", errors.New("证书文件不是有效的 PEM 格式")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return "", fmt.Errorf("解析证书失败: %w", err)
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:]), nil
}

func verifyExistingIPCert(certPath, keyPath string, ip net.IP) (string, error) {
	if _, err := os.Stat(keyPath); err != nil {
		return "", err
	}
	data, err := os.ReadFile(certPath)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", errors.New("invalid pem")
	}
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", err
	}
	if time.Now().After(parsed.NotAfter.Add(-30 * 24 * time.Hour)) {
		return "", errors.New("cert expiring soon")
	}
	matched := false
	for _, cip := range parsed.IPAddresses {
		if cip.Equal(ip) {
			matched = true
			break
		}
	}
	if !matched {
		return "", errors.New("ip mismatch")
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:]), nil
}
