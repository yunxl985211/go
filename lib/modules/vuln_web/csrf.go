// Package vuln_web 实现 GOSM Web 漏洞扫描模块。
//
// csrf.go 实现 CSRF 漏洞检测：验证表单与接口是否存在跨站请求伪造风险。
package vuln_web

import (
	"context"
	"time"
)

// CSRFDetector CSRF 漏洞检测器，实现 Detector 接口。
// 通过分析表单/接口是否包含 CSRF Token 与 SameSite Cookie 判断风险。
type CSRFDetector struct {
	// TargetURL 目标 URL。
	TargetURL string
	// Forms 待检测的表单列表（来自爬虫）。
	Forms []Form
	// APIs 待检测的接口列表（来自爬虫）。
	APIs []string
	// Cookies 当前会话 Cookie 列表。
	Cookies []string
	// Timeout 单次检测超时。
	Timeout time.Duration
	// ctx 用于取消与超时控制。
	ctx context.Context
}

// NewCSRFDetector 创建 CSRF 检测器实例。
func NewCSRFDetector(targetURL string, forms []Form, apis []string) *CSRFDetector {
	// TODO: 初始化 CSRFDetector
	return &CSRFDetector{
		TargetURL: targetURL,
		Forms:     forms,
		APIs:      apis,
		Timeout:   10 * time.Second,
		ctx:       context.Background(),
	}
}

// Name 返回检测器名称 "csrf"。
func (d *CSRFDetector) Name() string { return "csrf" }

// Detect 执行 CSRF 检测，返回发现的漏洞列表。
// 实现 vuln_web.Detector 接口。
func (d *CSRFDetector) Detect(ctx context.Context) ([]WebVulnerability, error) {
	// TODO: 对每个表单调用 checkFormCSRF
	// TODO: 对每个 API 调用 checkAPICSRF
	// TODO: 检测 SameSite Cookie 属性
	_ = ctx
	return nil, nil
}

// checkFormCSRF 检查单个表单是否存在 CSRF 风险。
func (d *CSRFDetector) checkFormCSRF(form Form) (*WebVulnerability, error) {
	// TODO: 判断 form.HasCSRFToken 字段
	// TODO: 若无 Token 且 Method=POST，则判定存在 CSRF
	// TODO: 构造 PoC 跨域请求验证可伪造性
	_ = form
	return nil, nil
}

// checkAPICSRF 检查单个接口是否存在 CSRF 风险。
func (d *CSRFDetector) checkAPICSRF(api string) (*WebVulnerability, error) {
	// TODO: 检查接口是否要求自定义 Header（如 X-Requested-With）
	// TODO: 检查接口是否要求 Content-Type 校验
	// TODO: 若均可绕过则判定存在 CSRF
	_ = api
	return nil, nil
}

// checkSameSiteCookie 检测会话 Cookie 的 SameSite 属性。
func (d *CSRFDetector) checkSameSiteCookie() ([]string, error) {
	// TODO: 遍历 Cookies 检查 SameSite 属性
	// TODO: 返回未设置 SameSite=Strict/Lax 的 Cookie 名称
	return nil, nil
}

// WithContext 注入 context 用于取消与超时控制。
func (d *CSRFDetector) WithContext(ctx context.Context) *CSRFDetector {
	// TODO: 替换内部 ctx 并返回 d
	if ctx == nil {
		return d
	}
	d.ctx = ctx
	return d
}

