// context.go 定义扫描上下文 ScanContext,封装插件执行期间所需的目标信息、
// 共享资源(日志、拨号器、HTTP 客户端)、规避流水线与并发/超时控制等。
//
// ScanContext 是 Plugin.Check 的唯一参数,通过它插件可访问目标 URL/端口/服务、
// 提交日志、检查取消信号等。所有字段均为只读,ScanContext 本身可被并发引用
// 但不应被插件修改。
package scanner

import (
	"context"
	"net/http"
	"time"

	"shadowless/backend/logger"
	"shadowless/backend/network"
	"shadowless/backend/types"
)

// ScanContext 描述单次扫描任务的执行上下文,封装了插件执行所需的
// 目标信息、HTTP 客户端、日志中心、拨号器、规避流水线等资源,
// 以及取消信号与并发/超时控制参数。每个 Plugin.Check 调用会
// 接收一个 ScanContext,可通过它访问目标与共享资源。
type ScanContext struct {
	// ScanID 关联的扫描任务唯一标识。
	ScanID string
	// Target 目标主机名或 IP 地址。
	Target string
	// Port 目标端口。
	Port int
	// Service 目标服务名(http/https/ftp/...),由指纹识别阶段确定。
	Service string
	// URL 目标完整 URL,若 Service 为 http/https 则非空。
	URL string
	// HTTPClient 共享的 HTTP 客户端,带有代理/超时配置。
	// 对于非 HTTP 服务,该字段可能为 nil,插件需自行判断。
	HTTPClient *http.Client
	// Logger 统一日志中心,严禁使用 log.Printf。
	Logger *logger.Hub
	// Dialer 共享的网络拨号器,供需要原始 socket 的插件使用。
	Dialer *network.Dialer
	// Ctx 取消上下文,用于感知扫描任务的取消/超时。
	Ctx context.Context
	// EvasionPipeline WAF 规避流水线,可为空(无规避)。
	EvasionPipeline *types.EvasionPipeline
	// Concurrency 单目标最大并发请求数。
	Concurrency int
	// Timeout 单次请求超时。
	Timeout time.Duration
	// Strategy 扫描策略(safe/normal/aggressive)。
	Strategy string
}

// NewScanContext 创建一个新的 ScanContext 实例,所有字段由调用方提供。
// Ctx 为 nil 时使用 context.Background();Logger 为 nil 时使用 logger.Default()。
func NewScanContext(
	scanID string,
	target string,
	port int,
	service string,
	urlStr string,
	httpClient *http.Client,
	log *logger.Hub,
	dialer *network.Dialer,
	ctx context.Context,
	evasion *types.EvasionPipeline,
	concurrency int,
	timeout time.Duration,
	strategy string,
) *ScanContext {
	if ctx == nil {
		ctx = context.Background()
	}
	if log == nil {
		log = logger.Default()
	}
	return &ScanContext{
		ScanID:          scanID,
		Target:          target,
		Port:            port,
		Service:         service,
		URL:             urlStr,
		HTTPClient:      httpClient,
		Logger:          log,
		Dialer:          dialer,
		Ctx:             ctx,
		EvasionPipeline: evasion,
		Concurrency:     concurrency,
		Timeout:         timeout,
		Strategy:        strategy,
	}
}

// IsCancelled 返回扫描上下文是否已被取消或超时。
// 插件在长时间运行的任务中应周期性检查此方法以尽早退出。
// ScanContext 为 nil 或 Ctx 为 nil 时返回 false。
func (c *ScanContext) IsCancelled() bool {
	if c == nil || c.Ctx == nil {
		return false
	}
	select {
	case <-c.Ctx.Done():
		return true
	default:
		return false
	}
}

// Sleep 在当前扫描上下文中暂停 d 时间,期间尊重取消信号。
// 若上下文已被取消,立即返回 ctx.Err() 不再等待。
// 返回 nil 表示正常等到 d 结束,返回 ctx.Err() 表示被取消打断。
// d <= 0 时立即返回 nil。
func (c *ScanContext) Sleep(d time.Duration) error {
	if c == nil || c.Ctx == nil || d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-c.Ctx.Done():
		return c.Ctx.Err()
	}
}
