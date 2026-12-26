package installer

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/yellowdking/tailscale-hub/internal/config"
)

const (
	HubRepo          = "yellowdking/tailscale-hub"
	tailscaleBaseURL = "https://pkgs.tailscale.com/stable"
	downloadTimeout  = 5 * time.Minute
	metadataTimeout  = 20 * time.Second
	userAgent        = "tailscale-hub"
)

var (
	githubAPIBase = "https://api.github.com"
	pkgsBaseURL   = tailscaleBaseURL
)

type githubRelease struct {
	TagName string `json:"tag_name"`
	Assets  []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

type tailscaleStableMeta struct {
	Version  string            `json:"Version"`
	Tarballs map[string]string `json:"Tarballs"`
}

func BinPath(binDir, name string) string {
	if strings.TrimSpace(binDir) == "" {
		binDir = config.DefaultBinDir
	}
	return filepath.Join(binDir, name)
}

func TailscalePath(binDir string) string  { return BinPath(binDir, "tailscale") }
func TailscaledPath(binDir string) string { return BinPath(binDir, "tailscaled") }
func DerperPath(binDir string) string     { return BinPath(binDir, "derper") }

func IsTailscaleInstalled(binDir string) bool {
	_, err1 := os.Stat(TailscalePath(binDir))
	_, err2 := os.Stat(TailscaledPath(binDir))
	return err1 == nil && err2 == nil
}

func IsDerperInstalled(binDir string) bool {
	_, err := os.Stat(DerperPath(binDir))
	return err == nil
}

func InstalledTailscaleVersion(binDir string) (string, error) {
	p := TailscalePath(binDir)
	if _, err := os.Stat(p); err != nil {
		return "", err
	}
	out, err := exec.Command(p, "version").CombinedOutput()
	if err != nil {
		return "", err
	}
	line := strings.TrimSpace(string(out))
	if idx := strings.IndexByte(line, '\n'); idx >= 0 {
		line = strings.TrimSpace(line[:idx])
	}
	if idx := strings.IndexByte(line, ' '); idx >= 0 {
		line = strings.TrimSpace(line[:idx])
	}
	return line, nil
}

func InstalledDerperVersion(binDir string) (string, error) {
	p := DerperPath(binDir)
	if _, err := os.Stat(p); err != nil {
		return "", err
	}
	info, err := buildinfo.ReadFile(p)
	if err != nil {
		return "已安装", nil
	}
	if info.Main.Path == "tailscale.com" && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version, nil
	}
	for _, dep := range info.Deps {
		if dep.Path == "tailscale.com" && dep.Version != "" {
			return dep.Version, nil
		}
	}
	return "已安装", nil
}

func LinuxArch(goarch string) (string, error) {
	switch goarch {
	case "amd64", "arm64":
		return goarch, nil
	default:
		return "", fmt.Errorf("不支持的 CPU 架构: %s（当前支持 amd64 / arm64）", goarch)
	}
}

func InstallTailscale(ctx context.Context, version, mirror, binDir string, progress func(string)) (string, error) {
	if strings.TrimSpace(binDir) == "" {
		binDir = config.DefaultBinDir
	}
	arch, err := LinuxArch(runtime.GOARCH)
	if err != nil {
		return "", err
	}

	version = strings.TrimSpace(version)
	wantLatest := version == "" || version == "latest"
	mirror = strings.TrimSpace(mirror)

	// When a GitHub mirror (such as hubproxy) is configured and installing latest,
	// prefer the mirrored Tailscale tarball published in our GitHub Release because
	// GitHub proxies typically do not proxy pkgs.tailscale.com.
	if wantLatest && mirror != "" {
		if ver, err := installTailscaleFromGitHubRelease(ctx, mirror, arch, binDir, progress); err == nil {
			return ver, nil
		}
		emit(progress, "镜像源未获取到 Tailscale 包，尝试直连官方源...")
	}

	ver, err := installTailscaleFromOfficial(ctx, version, arch, binDir, progress)
	if err == nil {
		return ver, nil
	}
	if wantLatest && mirror == "" {
		emit(progress, "官方源下载失败，尝试从 GitHub Release 镜像包安装...")
		if mver, merr := installTailscaleFromGitHubRelease(ctx, "", arch, binDir, progress); merr == nil {
			return mver, nil
		}
	}
	return "", err
}

func installTailscaleFromOfficial(ctx context.Context, version, arch, binDir string, progress func(string)) (string, error) {
	var tarballName, resolvedVer string
	if version == "" || version == "latest" {
		emit(progress, "查询 Tailscale 最新稳定版本...")
		meta, err := fetchTailscaleStableMeta(ctx, "")
		if err != nil {
			return "", err
		}
		tarballName = meta.Tarballs[arch]
		resolvedVer = meta.Version
		if tarballName == "" {
			return "", fmt.Errorf("官方发布列表缺少 %s 架构包", arch)
		}
	} else {
		resolvedVer = strings.TrimPrefix(version, "v")
		tarballName = fmt.Sprintf("tailscale_%s_%s.tgz", resolvedVer, arch)
	}

	rawURL := fmt.Sprintf("%s/%s", strings.TrimRight(pkgsBaseURL, "/"), tarballName)
	tmpDir, err := os.MkdirTemp("", "tailscale-install-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmpDir)

	tgzPath := filepath.Join(tmpDir, tarballName)
	emit(progress, fmt.Sprintf("下载 Tailscale %s (%s) ...", resolvedVer, arch))
	if err := downloadFile(ctx, rawURL, tgzPath); err != nil {
		return "", fmt.Errorf("下载 Tailscale 失败: %w", err)
	}

	emit(progress, "解压并安装 tailscale 与 tailscaled ...")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return "", err
	}
	if err := extractTailscaleTarball(tgzPath, binDir); err != nil {
		return "", err
	}
	return resolvedVer, nil
}

func installTailscaleFromGitHubRelease(ctx context.Context, mirror, arch, binDir string, progress func(string)) (string, error) {
	if mirror != "" {
		emit(progress, "通过加速源查询 Tailscale 核心包 ("+mirror+") ...")
	} else {
		emit(progress, "从 GitHub Release 查询 Tailscale 核心包...")
	}
	rel, err := fetchGitHubRelease(ctx, HubRepo, "latest", mirror)
	if err != nil {
		return "", err
	}
	assetName := fmt.Sprintf("tailscale-linux-%s.tgz", arch)
	var assetURL, sumsURL string
	for _, a := range rel.Assets {
		switch a.Name {
		case assetName:
			assetURL = applyMirror(a.BrowserDownloadURL, mirror)
		case "SHA256SUMS":
			sumsURL = applyMirror(a.BrowserDownloadURL, mirror)
		}
	}
	if assetURL == "" {
		return "", fmt.Errorf("Release %s 中未包含 %s", rel.TagName, assetName)
	}

	tmpDir, err := os.MkdirTemp("", "tailscale-release-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmpDir)

	tgzPath := filepath.Join(tmpDir, assetName)
	emit(progress, fmt.Sprintf("下载 %s (%s) ...", assetName, rel.TagName))
	if err := downloadFile(ctx, assetURL, tgzPath); err != nil {
		return "", err
	}
	if sumsURL != "" {
		emit(progress, "校验文件完整性...")
		if err := verifyChecksum(ctx, sumsURL, assetName, tgzPath); err != nil {
			return "", err
		}
	}
	emit(progress, "解压并安装 tailscale 与 tailscaled ...")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return "", err
	}
	if err := extractTailscaleTarball(tgzPath, binDir); err != nil {
		return "", err
	}
	if v, err := InstalledTailscaleVersion(binDir); err == nil && v != "" {
		return v, nil
	}
	return rel.TagName, nil
}

func InstallDerper(ctx context.Context, version, mirror, binDir string, progress func(string)) (string, error) {
	if strings.TrimSpace(binDir) == "" {
		binDir = config.DefaultBinDir
	}
	if strings.TrimSpace(version) == "" {
		version = "latest"
	}
	arch, err := LinuxArch(runtime.GOARCH)
	if err != nil {
		return "", err
	}

	emit(progress, "查询 DERP 中继核心版本...")
	rel, err := fetchGitHubRelease(ctx, HubRepo, version, mirror)
	if err != nil {
		return "", err
	}

	assetName := fmt.Sprintf("derper-linux-%s", arch)
	var assetURL, sumsURL string
	for _, a := range rel.Assets {
		switch a.Name {
		case assetName:
			assetURL = applyMirror(a.BrowserDownloadURL, mirror)
		case "SHA256SUMS":
			sumsURL = applyMirror(a.BrowserDownloadURL, mirror)
		}
	}
	if assetURL == "" {
		return "", fmt.Errorf("Release %s 中未找到 %s", rel.TagName, assetName)
	}

	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return "", err
	}

	dstPath := DerperPath(binDir)
	tmp, err := os.CreateTemp(binDir, ".derper-install-*")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	emit(progress, fmt.Sprintf("下载 %s (%s) ...", assetName, rel.TagName))
	if err := downloadFile(ctx, assetURL, tmpPath); err != nil {
		return "", fmt.Errorf("下载 derper 失败: %w", err)
	}
	if sumsURL != "" {
		emit(progress, "校验文件完整性...")
		if err := verifyChecksum(ctx, sumsURL, assetName, tmpPath); err != nil {
			return "", err
		}
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return "", err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return "", fmt.Errorf("安装 derper 失败: %w", err)
	}
	cleanup = false

	if v, err := InstalledDerperVersion(binDir); err == nil && v != "" {
		return v, nil
	}
	return rel.TagName, nil
}

func SelfUpdate(ctx context.Context, version, mirror string, progress func(string)) (string, error) {
	if strings.TrimSpace(version) == "" {
		version = "latest"
	}
	arch, err := LinuxArch(runtime.GOARCH)
	if err != nil {
		return "", err
	}
	execPath, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("定位当前程序路径失败: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(execPath); err == nil {
		execPath = resolved
	}

	emit(progress, "查询 tailscale-hub 最新版本...")
	rel, err := fetchGitHubRelease(ctx, HubRepo, version, mirror)
	if err != nil {
		return "", err
	}

	assetName := fmt.Sprintf("tailscale-hub-linux-%s", arch)
	var assetURL, sumsURL string
	for _, a := range rel.Assets {
		switch a.Name {
		case assetName:
			assetURL = applyMirror(a.BrowserDownloadURL, mirror)
		case "SHA256SUMS":
			sumsURL = applyMirror(a.BrowserDownloadURL, mirror)
		}
	}
	if assetURL == "" {
		return "", fmt.Errorf("Release %s 中未找到 %s", rel.TagName, assetName)
	}

	tmp, err := os.CreateTemp(filepath.Dir(execPath), ".tshub-update-*")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	emit(progress, fmt.Sprintf("下载 %s (%s) ...", assetName, rel.TagName))
	if err := downloadFile(ctx, assetURL, tmpPath); err != nil {
		return "", fmt.Errorf("下载失败: %w", err)
	}
	if sumsURL != "" {
		emit(progress, "校验文件完整性...")
		if err := verifyChecksum(ctx, sumsURL, assetName, tmpPath); err != nil {
			return "", err
		}
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return "", err
	}
	if err := os.Rename(tmpPath, execPath); err != nil {
		return "", fmt.Errorf("替换程序失败: %w", err)
	}
	cleanup = false
	return rel.TagName, nil
}

func fetchTailscaleStableMeta(ctx context.Context, mirror string) (*tailscaleStableMeta, error) {
	rawURL := fmt.Sprintf("%s/?mode=json", strings.TrimRight(pkgsBaseURL, "/"))
	meta, err := fetchTailscaleStableMetaURL(ctx, rawURL)
	if err == nil {
		return meta, nil
	}
	if strings.TrimSpace(mirror) != "" {
		if m, merr := fetchTailscaleStableMetaURL(ctx, applyMirror(rawURL, mirror)); merr == nil {
			return m, nil
		}
	}
	return nil, err
}

func fetchTailscaleStableMetaURL(ctx context.Context, endpoint string) (*tailscaleStableMeta, error) {
	reqCtx, cancel := context.WithTimeout(ctx, metadataTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求 Tailscale 版本信息失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Tailscale 官方源返回 HTTP %d", resp.StatusCode)
	}
	var meta tailscaleStableMeta
	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
		return nil, fmt.Errorf("解析 Tailscale 版本元数据失败: %w", err)
	}
	if meta.Version == "" {
		return nil, errors.New("未获取到有效 Tailscale 版本号")
	}
	return &meta, nil
}

func fetchGitHubRelease(ctx context.Context, repo, version, mirror string) (*githubRelease, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/releases/latest", strings.TrimRight(githubAPIBase, "/"), repo)
	if version != "" && version != "latest" {
		if !strings.HasPrefix(version, "v") {
			version = "v" + version
		}
		endpoint = fmt.Sprintf("%s/repos/%s/releases/tags/%s", strings.TrimRight(githubAPIBase, "/"), repo, version)
	}
	if strings.TrimSpace(mirror) != "" {
		if rel, err := fetchGitHubReleaseURL(ctx, applyMirror(endpoint, mirror)); err == nil {
			return rel, nil
		}
	}
	return fetchGitHubReleaseURL(ctx, endpoint)
}

func fetchGitHubReleaseURL(ctx context.Context, endpoint string) (*githubRelease, error) {
	reqCtx, cancel := context.WithTimeout(ctx, metadataTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求 GitHub Release 失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("GitHub API 返回 %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var rel githubRelease
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return nil, fmt.Errorf("解析 Release 信息失败: %w", err)
	}
	if rel.TagName == "" {
		return nil, errors.New("未获取到有效版本号")
	}
	return &rel, nil
}

func downloadFile(ctx context.Context, rawURL, dstPath string) error {
	reqCtx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d (%s)", resp.StatusCode, rawURL)
	}
	f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := io.Copy(f, resp.Body); err != nil {
		return err
	}
	return f.Sync()
}

func verifyChecksum(ctx context.Context, checksumURL, assetName, filePath string) error {
	reqCtx, cancel := context.WithTimeout(ctx, metadataTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, checksumURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("下载 SHA256SUMS 失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("获取 SHA256SUMS 返回 HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	expected := ParseSHA256Sums(data, assetName)
	if expected == "" {
		return nil
	}
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	actual := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(actual, expected) {
		return fmt.Errorf("SHA256 校验不匹配: 期望 %s，实际 %s", expected, actual)
	}
	return nil
}

func ParseSHA256Sums(content []byte, targetName string) string {
	scanner := bufio.NewScanner(bytes.NewReader(content))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		if filepath.Base(name) == targetName {
			return fields[0]
		}
	}
	return ""
}

func extractTailscaleTarball(tgzPath, binDir string) error {
	f, err := os.Open(tgzPath)
	if err != nil {
		return err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("解压 gzip 失败: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	wanted := map[string]bool{
		"tailscale":  false,
		"tailscaled": false,
	}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("读取 tar 包失败: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		base := filepath.Base(hdr.Name)
		if _, ok := wanted[base]; !ok {
			continue
		}
		if err := writeExecutableAtomically(tr, filepath.Join(binDir, base)); err != nil {
			return err
		}
		wanted[base] = true
	}
	for name, ok := range wanted {
		if !ok {
			return fmt.Errorf("安装包中缺少 %s", name)
		}
	}
	return nil
}

func writeExecutableAtomically(r io.Reader, dstPath string) error {
	tmp, err := os.CreateTemp(filepath.Dir(dstPath), ".extract-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := io.Copy(tmp, r); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func applyMirror(rawURL, mirror string) string {
	mirror = strings.TrimSpace(mirror)
	if mirror == "" {
		return rawURL
	}
	if !strings.HasSuffix(mirror, "/") {
		mirror += "/"
	}
	if strings.HasPrefix(rawURL, mirror) {
		return rawURL
	}
	return mirror + rawURL
}

func emit(fn func(string), msg string) {
	if fn != nil {
		fn(msg)
	}
}
