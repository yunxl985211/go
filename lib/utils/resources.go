// Package utils 封装全项目复用的公共工具方法。
// 包含 HTTP 工具、网络工具、密码学工具、字典管理、静态资源嵌入等，
// 同时包含主动与被动扫描的调度入口（stlsa.go / bedong.go）。
package utils

import (
	"embed"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
)

//go:embed assets/*
var assetsFS embed.FS

// 静态资源在编译时嵌入二进制，运行时无需外部文件。
// data 目录通过符号链接或拷贝到 utils/assets 下，便于 embed 路径统一。
// 这里我们直接 embed assets 子目录。

// portServicesData 端口-服务映射数据结构。
type portServicesData struct {
	Ports []PortService `json:"ports"`
}

// PortService 端口与服务映射条目。
type PortService struct {
	Port    int    `json:"port"`
	Service string `json:"service"`
	Name    string `json:"name"`
}

// httpFingerprintsData HTTP 指纹库数据结构。
type httpFingerprintsData struct {
	Fingerprints []HTTPFingerprintRaw `json:"fingerprints"`
}

// HTTPFingerprintRaw 原始 HTTP 指纹数据（来自 http.json）。
type HTTPFingerprintRaw struct {
	Name           string            `json:"name"`
	Headers        map[string]string `json:"headers"`
	BannerKeywords []string          `json:"banner_keywords"`
}

var (
	resMu          sync.RWMutex
	portServices   []PortService
	httpFingerprints []HTTPFingerprintRaw
	userAgents     []string
	loaded         bool
)

// LoadEmbeddedResources 加载所有嵌入的静态资源：指纹、字典、POC 规则等。
// 由 main.go 在启动时调用一次。
func LoadEmbeddedResources() error {
	resMu.Lock()
	defer resMu.Unlock()
	if loaded {
		return nil
	}

	// 端口-服务映射
	psData, err := assetsFS.ReadFile("assets/port_services.json")
	if err != nil {
		return fmt.Errorf("读取 port_services.json 失败: %w", err)
	}
	var ps portServicesData
	if err := json.Unmarshal(psData, &ps); err != nil {
		return fmt.Errorf("解析 port_services.json 失败: %w", err)
	}
	portServices = ps.Ports

	// HTTP 指纹库
	hfData, err := assetsFS.ReadFile("assets/http.json")
	if err != nil {
		return fmt.Errorf("读取 http.json 失败: %w", err)
	}
	var hf httpFingerprintsData
	if err := json.Unmarshal(hfData, &hf); err != nil {
		return fmt.Errorf("解析 http.json 失败: %w", err)
	}
	httpFingerprints = hf.Fingerprints

	// User-Agent 列表
	uaData, err := assetsFS.ReadFile("assets/user-agent.txt")
	if err != nil {
		return fmt.Errorf("读取 user-agent.txt 失败: %w", err)
	}
	for _, line := range strings.Split(string(uaData), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			userAgents = append(userAgents, line)
		}
	}

	loaded = true
	return nil
}

// PortServices 返回端口-服务映射表。
func PortServices() []PortService {
	resMu.RLock()
	defer resMu.RUnlock()
	out := make([]PortService, len(portServices))
	copy(out, portServices)
	return out
}

// HTTPFingerprintCount 返回 HTTP 指纹数量。
func HTTPFingerprintCount() int {
	resMu.RLock()
	defer resMu.RUnlock()
	return len(httpFingerprints)
}

// UACount 返回 User-Agent 数量。
func UACount() int {
	resMu.RLock()
	defer resMu.RUnlock()
	return len(userAgents)
}

// PortServiceCount 返回端口服务映射数量。
func PortServiceCount() int {
	resMu.RLock()
	defer resMu.RUnlock()
	return len(portServices)
}

// LookupService 根据端口号查服务名。未命中返回 ("", "")。
func LookupService(port int) (service, name string) {
	resMu.RLock()
	defer resMu.RUnlock()
	for _, ps := range portServices {
		if ps.Port == port {
			return ps.Service, ps.Name
		}
	}
	return "", ""
}

// RandomUA 返回一个随机 User-Agent（简单轮询，避免引入随机包依赖）。
func RandomUA(idx int) string {
	resMu.RLock()
	defer resMu.RUnlock()
	if len(userAgents) == 0 {
		return "Mozilla/5.0"
	}
	return userAgents[idx%len(userAgents)]
}

// HTTPFingerprintsRaw 返回原始 HTTP 指纹数据。
func HTTPFingerprintsRaw() []HTTPFingerprintRaw {
	resMu.RLock()
	defer resMu.RUnlock()
	out := make([]HTTPFingerprintRaw, len(httpFingerprints))
	copy(out, httpFingerprints)
	return out
}
