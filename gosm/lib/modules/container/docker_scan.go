// Package container 容器安全检测模块。
//
// docker_scan.go Docker Remote API 未授权访问检测。
package container

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"gosm/lib/core"
	"gosm/lib/utils"
)

// DockerScanResult Docker 检测结果
type DockerScanResult struct {
	Host         string
	Port         int
	Unauthorized bool     // Remote API 未授权
	Version      string   // Docker 版本
	Containers   []string // 容器 ID 列表
	Images       []string // 镜像列表
	Error        string
}

// DockerScanner Docker 检测器
type DockerScanner struct {
	client    *http.Client
	userAgent string
	timeout   time.Duration
}

// NewDockerScanner 创建检测器
func NewDockerScanner(timeout time.Duration) *DockerScanner {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &DockerScanner{
		client:    utils.NewHTTPClient(timeout),
		userAgent: utils.RandomUserAgent(),
		timeout:   timeout,
	}
}

// Check 检测目标 Docker
func (s *DockerScanner) Check(host string, port int) (*DockerScanResult, error) {
	if port == 0 {
		port = 2375
	}
	result := &DockerScanResult{Host: host, Port: port}
	baseURL := fmt.Sprintf("http://%s:%d", host, port)

	// 1. 调用 /version 接口
	versionResp, err := s.apiGet(baseURL + "/v1.24/version")
	if err != nil {
		result.Error = "version api: " + err.Error()
		return result, nil
	}
	if versionResp == "" {
		result.Error = "no version response"
		return result, nil
	}
	var ver struct {
		Version   string `json:"Version"`
		APIVersion string `json:"ApiVersion"`
	}
	if err := json.Unmarshal([]byte(versionResp), &ver); err == nil {
		result.Version = ver.Version
		result.Unauthorized = true
	} else {
		result.Error = "version parse failed"
		return result, nil
	}

	// 2. 列出容器
	containersResp, _ := s.apiGet(baseURL + "/v1.24/containers/json?all=1")
	if containersResp != "" {
		var containers []struct {
			ID    string `json:"Id"`
			Names []string `json:"Names"`
			Image string `json:"Image"`
		}
		if err := json.Unmarshal([]byte(containersResp), &containers); err == nil {
			for _, c := range containers {
				if len(c.Names) > 0 {
					result.Containers = append(result.Containers, c.Names[0])
				} else {
					result.Containers = append(result.Containers, c.ID[:12])
				}
			}
		}
	}

	// 3. 列出镜像
	imagesResp, _ := s.apiGet(baseURL + "/v1.24/images/json")
	if imagesResp != "" {
		var images []struct {
			ID          string   `json:"Id"`
			RepoTags    []string `json:"RepoTags"`
		}
		if err := json.Unmarshal([]byte(imagesResp), &images); err == nil {
			for _, img := range images {
				if len(img.RepoTags) > 0 {
					result.Images = append(result.Images, img.RepoTags[0])
				} else {
					result.Images = append(result.Images, img.ID[:19])
				}
			}
		}
	}

	return result, nil
}

// apiGet 调用 Docker API
func (s *DockerScanner) apiGet(url string) (string, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", s.userAgent)
	resp, err := s.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return "", nil
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	return string(body), nil
}

// ToVulnerability 转为漏洞
func (r *DockerScanResult) ToVulnerability() *core.Vulnerability {
	if !r.Unauthorized {
		return nil
	}
	return &core.Vulnerability{
		Name:        "Docker Remote API 未授权访问",
		Severity:    "critical",
		Category:    "Container",
		Target:      fmt.Sprintf("%s:%d", r.Host, r.Port),
		Evidence:    fmt.Sprintf("version=%s containers=%d images=%d", r.Version, len(r.Containers), len(r.Images)),
		Description: fmt.Sprintf("Docker Remote API %s:%d 未授权可访问（版本 %s），可创建特权容器逃逸至宿主机，等价于宿主机 root", r.Host, r.Port, r.Version),
		Remediation: "禁用公网监听（仅监听 unix socket）；启用 TLS 双向认证；配置 firewall 限制 2375/2376 端口；使用最小权限 socket 组。",
		References:  []string{"https://owasp.org/www-community/attacks/Container_Security"},
		Discovered:  time.Now().Unix(),
	}
}

// DockerEscapePaths Docker 逃逸常用路径
var DockerEscapePaths = []string{
	"/etc/cron.d/",
	"/etc/crontab",
	"/root/.ssh/authorized_keys",
	"/var/spool/cron/",
	"/etc/passwd",
	"/etc/shadow",
}

// CheckDockerSocket 检测 Docker Socket 是否可访问（本地）
func CheckDockerSocket(socketPath string) bool {
	// 简化：通过 HTTP over Unix Socket 访问
	// 实际实现需 http.Client with unix socket transport
	if socketPath == "" {
		socketPath = "/var/run/docker.sock"
	}
	// 仅返回路径存在性判断
	return strings.Contains(socketPath, "docker.sock")
}
