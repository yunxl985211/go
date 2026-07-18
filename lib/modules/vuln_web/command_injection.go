// Package vuln_web 实现 GOSM Web 漏洞扫描模块。
//
// command_injection.go 实现命令/代码注入检测：回显型、延时盲注型，
// 适配 Windows/Linux 平台，依赖 rce.go 中定义的共享类型。
package vuln_web

import (
	"context"
	"time"
)

// CommandInjectionDetector 命令/代码注入检测器，实现 Detector 接口。
// 同时支持系统命令注入与代码执行（eval/assert 类）两类。
type CommandInjectionDetector struct {
	// TargetURL 目标 URL。
	TargetURL string
	// Params 待测试的参数列表。
	Params []Input
	// Payloads 命令注入测试 Payload 列表。
	Payloads []RCEPayload
	// OS 适配的目标操作系统（linux/windows/auto）。
	OS string
	// Timeout 单次测试超时（延时盲注需更长）。
	Timeout time.Duration
	// WAFAdapter WAF 绕过适配器，nil 表示不应用绕过策略。
	WAFAdapter *WAFAdapter
	// Concurrency 并发 Payload 测试数。
	Concurrency int
	// ctx 用于取消与超时控制。
	ctx context.Context
}

// NewCommandInjectionDetector 创建命令注入检测器实例。
func NewCommandInjectionDetector(targetURL string, params []Input, os string) *CommandInjectionDetector {
	// TODO: 初始化 CommandInjectionDetector，加载内置 Payload 库
	if os == "" {
		os = "auto"
	}
	return &CommandInjectionDetector{
		TargetURL:   targetURL,
		Params:      params,
		Payloads:    loadRCEPayloads(),
		OS:          os,
		Timeout:     15 * time.Second,
		Concurrency: 5,
		ctx:         context.Background(),
	}
}

// Name 返回检测器名称 "command_injection"。
func (d *CommandInjectionDetector) Name() string { return "command_injection" }

// Detect 执行命令/代码注入检测，返回发现的漏洞列表。
// 实现 vuln_web.Detector 接口。
func (d *CommandInjectionDetector) Detect(ctx context.Context) ([]WebVulnerability, error) {
	// TODO: 遍历 Params，对每个参数注入 Payload
	// TODO: 按 Payload.Type 分派到 echo / blind / code-exec 检测
	_ = ctx
	return nil, nil
}

// detectEcho 执行回显型命令注入检测。
func (d *CommandInjectionDetector) detectEcho(param Input) ([]WebVulnerability, error) {
	// TODO: 注入 "echo marker" 类 Payload
	// TODO: 在响应中查找 marker 字符串确认命中
	_ = param
	return nil, nil
}

// detectBlind 执行延时盲注型命令注入检测。
func (d *CommandInjectionDetector) detectBlind(param Input) ([]WebVulnerability, error) {
	// TODO: 注入 "sleep 5" 或 "timeout /T 5" 类 Payload
	// TODO: 通过响应耗时差异判断是否执行成功
	_ = param
	return nil, nil
}

// detectCodeExec 执行代码执行（PHP eval/assert 等）检测。
func (d *CommandInjectionDetector) detectCodeExec(param Input) ([]WebVulnerability, error) {
	// TODO: 注入 PHP/JSP/ASP 代码执行 Payload
	// TODO: 根据目标框架选用对应 Payload
	_ = param
	return nil, nil
}

// selectOSPayloads 根据 d.OS 字段筛选适用 Payload。
func (d *CommandInjectionDetector) selectOSPayloads() []RCEPayload {
	// TODO: 若 OS=auto，先发送探测包识别目标 OS
	// TODO: 返回与 OS 匹配的 Payload 子集
	return d.Payloads
}

// sendPayload 发送单个命令注入 Payload 并返回响应与耗时。
func (d *CommandInjectionDetector) sendPayload(param Input, payload string) (string, time.Duration, error) {
	// TODO: 通过 WAFAdapter 应用绕过策略（若启用）
	// TODO: 使用 fasthttp 发送请求并记录耗时
	_ = param
	_ = payload
	return "", 0, nil
}

// WithContext 注入 context 用于取消与超时控制。
func (d *CommandInjectionDetector) WithContext(ctx context.Context) *CommandInjectionDetector {
	// TODO: 替换内部 ctx 并返回 d
	if ctx == nil {
		return d
	}
	d.ctx = ctx
	return d
}

