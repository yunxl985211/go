package utils

import (
	"context"
	"fmt"

	"gosm/lib/config"
)

// ActiveScanDispatcher (stlsa.go) 主动式漏洞扫描调度器。
// 统筹各类主动探测逻辑，构造定向请求向目标发起漏洞验证与检测，
// 协调各漏洞检测模块的执行顺序与参数传递。
//
// 在当前分层中，它作为 controller 与 engine 之间的薄层：把用户的扫描意图
// 翻译为标准 Task 并交由 engine 调度执行，同时负责默认参数填充。
type ActiveScanDispatcher struct {
	cfg        *config.Config
	submitFn   func(kind string, name string, targets []string, opts map[string]any) (string, error)
}

// NewActiveScanDispatcher 构造主动扫描调度器。
// submitFn 由 controller 注入，负责实际提交任务到 engine。
func NewActiveScanDispatcher(cfg *config.Config, submitFn func(kind, name string, targets []string, opts map[string]any) (string, error)) *ActiveScanDispatcher {
	return &ActiveScanDispatcher{cfg: cfg, submitFn: submitFn}
}

// DispatchDiscovery 发起一次资产发现扫描。
// targets 用户原始输入（IP / CIDR / 主机名）；opts 来自前端的可选参数。
func (a *ActiveScanDispatcher) DispatchDiscovery(ctx context.Context, name string, targets []string, opts map[string]any) (string, error) {
	expanded, err := ExpandTargets(targets)
	if err != nil {
		return "", err
	}
	if len(expanded) == 0 {
		return "", fmt.Errorf("未解析到有效目标")
	}
	// 合并默认配置与用户覆盖
	disc := a.cfg.Snapshot().Discovery
	merged := map[string]any{
		"top_ports":           disc.PortScanTopPorts,
		"concurrency":         disc.PortScanConcurrency,
		"timeout_sec":         disc.PortScanTimeoutMs / 1000,
		"service_fingerprint": disc.ServiceFingerprint,
		"os_fingerprint":      disc.OSFingerprint,
	}
	for k, v := range opts {
		merged[k] = v
	}
	return a.submitFn("discovery", name, expanded, merged)
}
