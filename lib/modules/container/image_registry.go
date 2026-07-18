// Package container 实现 GOSM 容器安全模块。
//
// image_registry.go 实现镜像仓库安全检测：未授权访问、镜像泄露、敏感信息暴露。
package container

import (
	"context"
	"time"
)

// RegistryType 表示镜像仓库的类型。
type RegistryType int

const (
	// RegistryDocker 表示 Docker Hub 官方仓库。
	RegistryDocker RegistryType = iota
	// RegistryHarbor 表示 Harbor 私有仓库。
	RegistryHarbor
	// RegistryGitlab 表示 GitLab Container Registry。
	RegistryGitlab
	// RegistryNexus 表示 Nexus 仓库。
	RegistryNexus
	// RegistryUnknown 表示未知类型。
	RegistryUnknown
)

// RegistryImage 表示镜像仓库中发现的单个镜像。
type RegistryImage struct {
	// Name 镜像名称（如 library/nginx）。
	Name string
	// Tag 镜像标签（如 latest）。
	Tag string
	// Digest 镜像摘要（sha256:...）。
	Digest string
	// Size 镜像大小（字节）。
	Size int64
	// PulledBy 拉取过的用户列表（用于泄露分析）。
	PulledBy []string
}

// ImageRegistryScanner 镜像仓库安全扫描器，实现 ContainerScanner 接口。
type ImageRegistryScanner struct {
	// Target 仓库地址（如 registry.example.com）。
	Target string
	// Port 仓库端口（默认 5000/443）。
	Port int
	// UseTLS 是否启用 TLS。
	UseTLS bool
	// Username 登录账号（已授权检测）。
	Username string
	// Password 登录密码。
	Password string
	// AnonymousTry 是否先尝试匿名访问。
	AnonymousTry bool
	// Timeout 单次检测超时。
	Timeout time.Duration
	// ctx 用于取消与超时控制。
	ctx context.Context
}

// NewImageRegistryScanner 创建镜像仓库扫描器实例。
func NewImageRegistryScanner(target string, port int) *ImageRegistryScanner {
	// TODO: 初始化 ImageRegistryScanner，设置默认 Port/Timeout
	if port == 0 {
		port = 5000
	}
	return &ImageRegistryScanner{
		Target:       target,
		Port:         port,
		AnonymousTry: true,
		Timeout:      10 * time.Second,
		ctx:          context.Background(),
	}
}

// Name 返回扫描器名称 "image_registry_scan"。
func (s *ImageRegistryScanner) Name() string { return "image_registry_scan" }

// Scan 执行镜像仓库安全扫描，返回检查项列表。
// 实现 container.ContainerScanner 接口。
func (s *ImageRegistryScanner) Scan(ctx context.Context) ([]ContainerCheckItem, error) {
	// TODO: 调用 checkUnauth / listImages / scanSensitiveInfo / checkPublicLeak
	_ = ctx
	return nil, nil
}

// checkUnauth 检测镜像仓库匿名未授权访问。
func (s *ImageRegistryScanner) checkUnauth() ([]ContainerCheckItem, error) {
	// TODO: GET /v2/ 测试是否允许匿名访问
	// TODO: 匿名访问成功且能列出镜像则记录严重漏洞
	return nil, nil
}

// identifyRegistry 识别镜像仓库类型（Harbor/Nexus/GitLab/...）。
func (s *ImageRegistryScanner) identifyRegistry() (RegistryType, error) {
	// TODO: GET /api/v2.0/health（Harbor）、/service/rest/（Nexus）等特征路径
	// TODO: 根据响应判断仓库类型
	return RegistryUnknown, nil
}

// listImages 列出仓库中所有镜像。
func (s *ImageRegistryScanner) listImages() ([]RegistryImage, error) {
	// TODO: 调用 /v2/_catalog 获取镜像列表
	// TODO: 对每个镜像调用 /v2/<name>/tags/list 获取标签
	return nil, nil
}

// scanSensitiveInfo 扫描镜像配置中的敏感信息（密码、Token、私钥）。
func (s *ImageRegistryScanner) scanSensitiveInfo(images []RegistryImage) ([]ContainerCheckItem, error) {
	// TODO: GET /v2/<name>/manifests/<tag> 获取镜像层信息
	// TODO: 拉取镜像层 blob 扫描配置文件中的敏感信息
	_ = images
	return nil, nil
}

// checkPublicLeak 检测镜像是否被意外公开（如内网镜像暴露到公网）。
func (s *ImageRegistryScanner) checkPublicLeak(images []RegistryImage) ([]ContainerCheckItem, error) {
	// TODO: 检查镜像访问权限是否设置为 public
	// TODO: 内网镜像若可公开拉取则记录中危项
	_ = images
	return nil, nil
}

// WithContext 注入 context 用于取消与超时控制。
func (s *ImageRegistryScanner) WithContext(ctx context.Context) *ImageRegistryScanner {
	// TODO: 替换内部 ctx 并返回 s
	if ctx == nil {
		return s
	}
	s.ctx = ctx
	return s
}

