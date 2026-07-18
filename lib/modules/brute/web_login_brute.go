// Package brute 中的 web_login_brute.go 实现 Web 登录爆破。
//
// 主要职责：
//   - 支持验证码识别与 Token 处理
//   - 支持失败重试与限流规避
//   - 对外暴露 Brute 接口，对目标登录接口进行批量验证
package brute

// WebLoginBrute 是 Web 登录爆破器，对目标登录接口进行用户名与口令的批量认证尝试。
type WebLoginBrute struct {
	// timeout 表示单次请求超时时间（毫秒）。
	timeout int
	// concurrency 表示并发爆破数。
	concurrency int
	// captchaSolver 表示是否启用验证码识别。
	captchaSolver bool
}

// NewWebLoginBrute 创建并返回一个新的 Web 登录爆破器实例。
func NewWebLoginBrute() *WebLoginBrute {
	return &WebLoginBrute{
		timeout:       10000,
		concurrency:   5,
		captchaSolver: false,
	}
}

// Brute 对指定登录 URL 使用给定用户名与口令列表进行爆破，返回成功结果列表。
func (b *WebLoginBrute) Brute(loginURL string, users, passwords []string) ([]BruteResult, error) {
	// 骨架实现：返回空结果。
	_ = loginURL
	_ = users
	_ = passwords
	return nil, nil
}
