// Package container 实现 GOSM 容器安全模块。
//
// docker_scan.go 实现 Docker 安全扫描：未授权访问、守护进程配置风险、镜像漏洞。
// 同时定义本包统一的 ContainerScanner 接口与共享类型。
package container

import (
	"context"
	"time"
)

// ContainerCheckSeverity 表示容器安全检查项的严重程度。
type ContainerCheckSeverity int

const (
	// ContainerSeverityInfo 表示信息级。
	ContainerSeverityInfo ContainerCheckSeverity = iota
	// ContainerSeverityLow 表示低危。
	ContainerSeverityLow
	// ContainerSeverityMedium 表示中危。
	ContainerSeverityMedium
	// ContainerSeverityHigh 表示高危。
	ContainerSeverityHigh
	// ContainerSeverityCritical 表示严重。
	ContainerSeverityCritical
)

// ContainerCheckItem 表示单个容器安全检查项与结果。
type ContainerCheckItem struct {
	// ID 检查项编号。
	ID string
	// Category 检查分类（daemon/image/container/network）。
	Category string
	// Severity 严重程度。
	Severity ContainerCheckSeverity
	// Title 检查项标题。
	Title string
	// Description 详细描述与风险说明。
	Description string
	// Remedy 修复建议。
	Remedy string
	// Passed 是否通过检查。
	Passed bool
	// Evidence 检查证据。
	Evidence string
}

// ContainerScanner 是容器安全扫描器的统一接口。
// 本包所有具体扫描器（Docker/K8s/Registry）均实现该接口。
type ContainerScanner interface {
	// Scan 执行容器安全扫描，返回检查项列表。
	Scan(ctx context.Context) ([]ContainerCheckItem, error)
	// Name 返回扫描器名称。
	Name() string
}

// DockerScanner Docker 安全扫描器，实现 ContainerScanner 接口。
type DockerScanner struct {
	// Target 目标主机 IP 或域名。
	Target string
	// Port Docker 守护进程端口（默认 2375 明文，2376 TLS）。
	Port int
	// UseTLS 是否启用 TLS 连接。
	UseTLS bool
	// Timeout 单次检测超时。
	Timeout time.Duration
	// ctx 用于取消与超时控制。
	ctx context.Context
}

// NewDockerScanner 创建 Docker 扫描器实例。
func NewDockerScanner(target string, port int) *DockerScanner {
	// TODO: 初始化 DockerScanner，设置默认 Port/Timeout
	if port == 0 {
		port = 2375
	}
	return &DockerScanner{
		Target:  target,
		Port:    port,
		Timeout: 10 * time.Second,
		ctx:     context.Background(),
	}
}

// Name 返回扫描器名称 "docker_scan"。
func (s *DockerScanner) Name() string { return "docker_scan" }

// Scan 执行 Docker 安全扫描，返回检查项列表。
// 实现 container.ContainerScanner 接口。
func (s *DockerScanner) Scan(ctx context.Context) ([]ContainerCheckItem, error) {
	// TODO: 调用 checkUnauth / checkDaemonConfig / checkImageVulns / checkContainerPrivilege
	_ = ctx
	return nil, nil
}

// checkUnauth 检测 Docker 守护进程未授权访问。
func (s *DockerScanner) checkUnauth() ([]ContainerCheckItem, error) {
	// TODO: GET /info 接口测试是否无需认证可访问
	// TODO: 若可访问则记录为严重漏洞
	return nil, nil
}

// checkDaemonConfig 检测守护进程配置风险。
func (s *DockerScanner) checkDaemonConfig() ([]ContainerCheckItem, error) {
	// TODO: GET /info 检查是否启用 user namespace remap
	// TODO: 检查 live-restore、icc、userland-proxy 等配置
	return nil, nil
}

// checkImageVulns 检测镜像漏洞（依赖外部漏洞库）。
func (s *DockerScanner) checkImageVulns() ([]ContainerCheckItem, error) {
	// TODO: GET /images/json 列出所有镜像
	// TODO: 调用 Trivy/Clair 漏洞数据库查询每个镜像的漏洞
	return nil, nil
}

// checkContainerPrivilege 检测容器特权配置风险。
func (s *DockerScanner) checkContainerPrivilege() ([]ContainerCheckItem, error) {
	// TODO: GET /containers/json 列出运行中容器
	// TODO: 检查 --privileged、--cap-add、--net=host 等危险配置
	return nil, nil
}

// WithContext 注入 context 用于取消与超时控制。
func (s *DockerScanner) WithContext(ctx context.Context) *DockerScanner {
	// TODO: 替换内部 ctx 并返回 s
	if ctx == nil {
		return s
	}
	s.ctx = ctx
	return s
}

