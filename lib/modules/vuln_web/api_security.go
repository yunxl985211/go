// Package vuln_web 实现 GOSM Web 漏洞扫描模块。
//
// api_security.go 实现 API 安全检测：越权访问、参数污染、未授权接口、敏感信息泄露。
package vuln_web

import (
	"context"
	"time"
)

// APISecurityType 表示 API 安全漏洞的具体子类型。
type APISecurityType int

const (
	// APISecIDOR 表示越权访问（IDOR / 水平越权）。
	APISecIDOR APISecurityType = iota
	// APISecVerticalPrivilege 表示垂直越权（普通用户访问管理员接口）。
	APISecVerticalPrivilege
	// APISecParamPollution 表示参数污染（HTTP Parameter Pollution）。
	APISecParamPollution
	// APISecUnauth 表示未授权接口访问。
	APISecUnauth
	// APISecSensitiveLeak 表示敏感信息泄露（响应中包含手机号/身份证/密钥等）。
	APISecSensitiveLeak
)

// APIEndpoint 表示待检测的 API 端点信息。
type APIEndpoint struct {
	// URL 接口完整 URL（含路径与查询参数）。
	URL string
	// Method HTTP 方法（GET/POST/PUT/DELETE）。
	Method string
	// RequiresAuth 是否需要登录态访问（来自爬虫阶段判断）。
	RequiresAuth bool
	// RoleRequired 访问该接口所需的角色（如 admin/user）。
	RoleRequired string
	// Params 接口参数列表。
	Params []Input
}

// APISecurityDetector API 安全检测器，实现 Detector 接口。
type APISecurityDetector struct {
	// TargetURL 目标 API 基础 URL。
	TargetURL string
	// Endpoints 待检测的 API 端点列表。
	Endpoints []APIEndpoint
	// LowPrivToken 低权限用户会话 Token（用于越权测试）。
	LowPrivToken string
	// HighPrivToken 高权限用户会话 Token（用于基准请求）。
	HighPrivToken string
	// AnonymousToken 空会话（用于未授权访问测试）。
	AnonymousToken string
	// SensitivePatterns 敏感信息泄露匹配正则列表。
	SensitivePatterns []string
	// Timeout 单次测试超时。
	Timeout time.Duration
	// Concurrency 并发测试数。
	Concurrency int
	// ctx 用于取消与超时控制。
	ctx context.Context
}

// NewAPISecurityDetector 创建 API 安全检测器实例。
func NewAPISecurityDetector(targetURL string, endpoints []APIEndpoint) *APISecurityDetector {
	// TODO: 初始化 APISecurityDetector，加载敏感信息特征库
	return &APISecurityDetector{
		TargetURL:   targetURL,
		Endpoints:   endpoints,
		Timeout:     10 * time.Second,
		Concurrency: 5,
		ctx:         context.Background(),
	}
}

// Name 返回检测器名称 "api_security"。
func (d *APISecurityDetector) Name() string { return "api_security" }

// Detect 执行 API 安全检测，返回发现的漏洞列表。
// 实现 vuln_web.Detector 接口。
func (d *APISecurityDetector) Detect(ctx context.Context) ([]WebVulnerability, error) {
	// TODO: 遍历 Endpoints，调用对应检测方法
	// TODO: 汇总所有命中的 WebVulnerability 返回
	_ = ctx
	return nil, nil
}

// detectIDOR 执行越权访问（IDOR）检测。
func (d *APISecurityDetector) detectIDOR(ep APIEndpoint) ([]WebVulnerability, error) {
	// TODO: 使用 LowPrivToken 访问 HighPrivToken 的接口
	// TODO: 对比返回数据判断是否越权成功
	_ = ep
	return nil, nil
}

// detectVerticalPrivilege 执行垂直越权检测。
func (d *APISecurityDetector) detectVerticalPrivilege(ep APIEndpoint) ([]WebVulnerability, error) {
	// TODO: 使用 LowPrivToken 调用管理员接口
	// TODO: 若返回 200 而非 403 则判定垂直越权
	_ = ep
	return nil, nil
}

// detectParamPollution 执行参数污染检测。
func (d *APISecurityDetector) detectParamPollution(ep APIEndpoint) ([]WebVulnerability, error) {
	// TODO: 在同一参数名后追加第二个值（如 a=1&a=2）
	// TODO: 判断服务端是否对参数处理异常
	_ = ep
	return nil, nil
}

// detectUnauth 执行未授权接口访问检测。
func (d *APISecurityDetector) detectUnauth(ep APIEndpoint) ([]WebVulnerability, error) {
	// TODO: 使用 AnonymousToken（无 Cookie）访问接口
	// TODO: 若返回敏感数据则判定未授权访问
	_ = ep
	return nil, nil
}

// detectSensitiveLeak 执行敏感信息泄露检测。
func (d *APISecurityDetector) detectSensitiveLeak(ep APIEndpoint, response string) (*WebVulnerability, error) {
	// TODO: 遍历 SensitivePatterns 检测响应中是否包含敏感数据
	_ = ep
	_ = response
	return nil, nil
}

// WithContext 注入 context 用于取消与超时控制。
func (d *APISecurityDetector) WithContext(ctx context.Context) *APISecurityDetector {
	// TODO: 替换内部 ctx 并返回 d
	if ctx == nil {
		return d
	}
	d.ctx = ctx
	return d
}

