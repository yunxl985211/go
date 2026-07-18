// Package brute 实现 GOSM 暴力破解模块。
//
// web_login_brute.go 实现 Web 登录爆破：适配各类 Web 登录接口，
// 支持验证码识别、Token 处理、失败重试。
package brute

import (
	"context"
	"time"
)

// WebLoginType 表示 Web 登录接口的鉴权方式。
type WebLoginType int

const (
	// WebLoginBasic 表示 HTTP Basic 认证登录。
	WebLoginBasic WebLoginType = iota
	// WebLoginForm 表示传统表单登录。
	WebLoginForm
	// WebLoginJSON 表示 JSON API 登录。
	WebLoginJSON
	// WebLoginJWT 表示 JWT Token 登录。
	WebLoginJWT
)

// WebLoginBruter Web 登录爆破器，实现 Bruter 接口。
type WebLoginBruter struct {
	// TargetURL 登录接口 URL。
	TargetURL string
	// LoginType 登录鉴权方式。
	LoginType WebLoginType
	// UserField 用户名字段名。
	UserField string
	// PassField 密码字段名。
	PassField string
	// ExtraFields 额外表单字段（如 csrf_token、固定 token）。
	ExtraFields map[string]string
	// Credentials 待尝试的凭据列表。
	Credentials []Credential
	// UsernameDict 用户名字典。
	UsernameDict []string
	// PasswordDict 密码字典。
	PasswordDict []string
	// Timeout 单次登录尝试超时。
	Timeout time.Duration
	// Concurrency 并发尝试数。
	Concurrency int
	// MaxRetries 单次登录失败后的重试次数。
	MaxRetries int
	// NeedCaptcha 是否需要处理验证码。
	NeedCaptcha bool
	// CaptchaSolver 验证码识别函数（输入图片字节，返回识别结果）。
	CaptchaSolver func(image []byte) (string, error)
	// SuccessIndicator 登录成功响应特征（如 Location、Set-Cookie、JSON 字段）。
	SuccessIndicator string
	// FailureIndicator 登录失败响应特征（如 "用户名或密码错误"）。
	FailureIndicator string
	// ctx 用于取消与超时控制。
	ctx context.Context
}

// NewWebLoginBruter 创建 Web 登录爆破器实例。
func NewWebLoginBruter(targetURL string, loginType WebLoginType) *WebLoginBruter {
	// TODO: 初始化 WebLoginBruter，设置默认 Timeout/Concurrency
	return &WebLoginBruter{
		TargetURL:   targetURL,
		LoginType:   loginType,
		Timeout:     8 * time.Second,
		Concurrency: 5,
		MaxRetries:  1,
		ctx:         context.Background(),
	}
}

// Name 返回爆破器名称 "web_login_brute"。
func (b *WebLoginBruter) Name() string { return "web_login_brute" }

// Brute 执行 Web 登录暴力破解，返回结果。
// 实现 brute.Bruter 接口。
func (b *WebLoginBruter) Brute(ctx context.Context) (BruteResult, error) {
	// TODO: 笛卡尔积展开字典生成 Credentials
	// TODO: 使用 ants 协程池并发调用 tryWebLogin
	// TODO: 根据 SuccessIndicator / FailureIndicator 判断结果
	_ = ctx
	return BruteResult{Service: "web", Target: b.TargetURL}, nil
}

// tryWebLogin 尝试一次 Web 登录。
func (b *WebLoginBruter) tryWebLogin(cred Credential) (bool, error) {
	// TODO: 提取 csrf_token / 动态 token（若存在）
	// TODO: 必要时获取并识别验证码
	// TODO: 按 LoginType 构造请求体（form/json/basic）
	// TODO: 解析响应判断登录结果
	_ = cred
	return false, nil
}

// fetchCSRFToken 从登录页面提取 CSRF Token。
func (b *WebLoginBruter) fetchCSRFToken() (string, error) {
	// TODO: GET 登录页面
	// TODO: 解析 csrf_token / __RequestVerificationToken 字段
	return "", nil
}

// solveCaptcha 获取并识别验证码。
func (b *WebLoginBruter) solveCaptcha() (string, error) {
	// TODO: 获取验证码图片字节
	// TODO: 调用 CaptchaSolver 识别
	// TODO: 返回识别结果，处理失败重试
	return "", nil
}

// WithContext 注入 context 用于取消与超时控制。
func (b *WebLoginBruter) WithContext(ctx context.Context) *WebLoginBruter {
	// TODO: 替换内部 ctx 并返回 b
	if ctx == nil {
		return b
	}
	b.ctx = ctx
	return b
}

