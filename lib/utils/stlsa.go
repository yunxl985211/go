// Package utils 中的 stlsa.go 文件实现主动式漏洞扫描调度器。
// 统筹各类主动探测逻辑，根据扫描配置构造定向 HTTP/TCP 请求，
// 按既定顺序调用各漏洞检测模块（POC），收集并汇总检测结果。
package utils

import (
	"context"
	"time"
)

// ScanConfig 表示主动扫描的配置参数。
type ScanConfig struct {
	Target         string            // 目标 URL 或 IP
	Modules        []string          // 启用的检测模块列表
	Concurrency    int               // 并发数
	Timeout        time.Duration     // 单次请求超时
	RetryCount     int               // 失败重试次数
	Intensity      string            // 扫描强度：low/medium/high
	FollowRedirect bool              // 是否跟随重定向
	UserAgent      string            // 自定义 UA
	Cookies        []string          // 预置 Cookie
	Headers        map[string]string // 自定义请求头
}

// VulnerabilityResult 表示一次漏洞检测结果。
type VulnerabilityResult struct {
	Module      string    // 检测模块名
	Target      string    // 目标地址
	Type        string    // 漏洞类型
	Severity    string    // 风险等级：critical/high/medium/low/info
	Detail      string    // 漏洞详情
	Evidence    string    // 请求/响应证据
	Remediation string    // 修复建议
	DetectedAt  time.Time // 检测时间
}

// ScanModule 表示一个主动检测模块接口。
type ScanModule interface {
	// Name 返回模块名称。
	Name() string
	// Description 返回模块描述。
	Description() string
	// Detect 在指定配置下执行检测，返回漏洞结果。
	Detect(ctx context.Context, cfg *ScanConfig) ([]VulnerabilityResult, error)
}

// ActiveScheduler 主动式漏洞扫描调度器。
type ActiveScheduler struct {
	modules []ScanModule           // 已注册的检测模块
	cfg     *ScanConfig            // 当前扫描配置
	results []VulnerabilityResult  // 累积扫描结果
}

// NewActiveScheduler 创建主动式扫描调度器实例。
func NewActiveScheduler(cfg *ScanConfig) *ActiveScheduler {
	// TODO: 初始化调度器，加载默认检测模块列表
	return nil
}

// RegisterModule 注册一个主动检测模块。
func (s *ActiveScheduler) RegisterModule(m ScanModule) {
	// TODO: 将模块追加到 modules 列表
}

// Run 按顺序执行所有已注册模块的主动检测。
func (s *ActiveScheduler) Run(ctx context.Context) ([]VulnerabilityResult, error) {
	// TODO: 遍历 modules，依次调用 Detect，
	//  汇总结果到 results，处理模块间错误隔离
	return nil, nil
}

// RunParallel 并发执行所有已注册模块的主动检测。
func (s *ActiveScheduler) RunParallel(ctx context.Context, concurrency int) ([]VulnerabilityResult, error) {
	// TODO: 使用 ants 协程池并发执行 Detect，
	//  控制最大并发，聚合结果
	return nil, nil
}

// BuildRequest 根据扫描配置构造定向请求参数。
func (s *ActiveScheduler) BuildRequest(target string) *HTTPRequest {
	// TODO: 将 ScanConfig 中的 UA/Cookie/Headers 等
	//  注入 HTTPRequest 返回
	return nil
}

// AppendResult 追加单次检测结果到调度器。
func (s *ActiveScheduler) AppendResult(r VulnerabilityResult) {
	// TODO: 加锁追加结果到 results 切片
}

// Results 返回当前累积的全部检测结果。
func (s *ActiveScheduler) Results() []VulnerabilityResult {
	// TODO: 返回 results 副本
	return nil
}

// Stop 停止调度器，取消所有进行中的检测任务。
func (s *ActiveScheduler) Stop() {
	// TODO: 调用 context.CancelFunc 终止所有任务
}
