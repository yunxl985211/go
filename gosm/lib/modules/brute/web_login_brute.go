// Package brute: web_login_brute.go Web 登录表单爆破。
// 自动分析登录表单字段，并发提交用户名/密码组合，支持常见验证码识别占位。
package brute

import (
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"

	"gosm/lib/config"
	"gosm/lib/core"
	"gosm/lib/utils"
)

// WebLoginBruteResult Web 登录爆破结果
type WebLoginBruteResult struct {
	URL      string
	Username string
	Password string
	Success  bool
	Cookie   string
	Banner   string
	Error    string
}

// WebLoginBruter Web 登录爆破器
type WebLoginBruter struct {
	client       *http.Client
	userAgent    string
	concurrency  int
	timeout      time.Duration
	logger       *core.MemoryLogger
	userField    string
	passwordField string
	successIndicators []string
	failureIndicators []string
}

// NewWebLoginBruter 创建 Web 登录爆破器
func NewWebLoginBruter(concurrency int, timeout time.Duration, logger *core.MemoryLogger) *WebLoginBruter {
	if concurrency <= 0 {
		concurrency = 5
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	jar, _ := cookiejar.New(nil)
	client := utils.NewHTTPClient(timeout)
	client.Jar = jar
	return &WebLoginBruter{
		client:       client,
		userAgent:    utils.RandomUserAgent(),
		concurrency:  concurrency,
		timeout:      timeout,
		logger:       logger,
		userField:    "username",
		passwordField: "password",
		successIndicators: config.LoginSuccessIndicators,
		failureIndicators: config.LoginFailureIndicators,
	}
}

// SetFieldNames 设置表单字段名
func (b *WebLoginBruter) SetFieldNames(userField, passwordField string) {
	if userField != "" {
		b.userField = userField
	}
	if passwordField != "" {
		b.passwordField = passwordField
	}
}

// Brute 对登录 URL 执行爆破
func (b *WebLoginBruter) Brute(loginURL string, users, passwords []string) ([]WebLoginBruteResult, error) {
	var (
		results   []WebLoginBruteResult
		resultsMu sync.Mutex
		wg        sync.WaitGroup
	)
	type task struct {
		user string
		pwd  string
	}
	tasks := make(chan task, b.concurrency)
	stop := make(chan struct{})

	for i := 0; i < b.concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range tasks {
				select {
				case <-stop:
					return
				default:
				}
				res := b.tryLogin(loginURL, t.user, t.pwd)
				resultsMu.Lock()
				results = append(results, res)
				resultsMu.Unlock()
				if res.Success {
					if b.logger != nil {
						b.logger.Infof("Web login brute success: %s %s/%s", loginURL, t.user, t.pwd)
					}
					close(stop)
					return
				}
			}
		}()
	}

	go func() {
		for _, u := range users {
			for _, p := range passwords {
				select {
				case <-stop:
					close(tasks)
					return
				case tasks <- task{user: u, pwd: p}:
				}
			}
		}
		close(tasks)
	}()

	wg.Wait()
	return results, nil
}

// tryLogin 尝试单次登录
func (b *WebLoginBruter) tryLogin(loginURL, user, pwd string) WebLoginBruteResult {
	form := url.Values{}
	form.Set(b.userField, user)
	form.Set(b.passwordField, pwd)
	// 添加常见隐藏字段（CSRF token 占位）
	form.Set("submit", "Login")

	req, err := http.NewRequest("POST", loginURL, strings.NewReader(form.Encode()))
	if err != nil {
		return WebLoginBruteResult{URL: loginURL, Username: user, Password: pwd, Error: err.Error()}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", b.userAgent)

	resp, err := b.client.Do(req)
	if err != nil {
		return WebLoginBruteResult{URL: loginURL, Username: user, Password: pwd, Error: err.Error()}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	bodyStr := string(body)
	lower := strings.ToLower(bodyStr)

	// 302 跳转通常表示登录成功
	if resp.StatusCode == 302 {
		// 检查是否跳转到错误页面
		loc := resp.Header.Get("Location")
		if loc != "" && !strings.Contains(strings.ToLower(loc), "error") &&
			!strings.Contains(strings.ToLower(loc), "login") {
			return WebLoginBruteResult{
				URL:      loginURL,
				Username: user,
				Password: pwd,
				Success:  true,
				Cookie:   collectCookies(resp),
			}
		}
	}

	// 检查成功标志
	for _, ind := range b.successIndicators {
		if strings.Contains(lower, strings.ToLower(ind)) {
			// 确认不在失败标志中
			isFailure := false
			for _, find := range b.failureIndicators {
				if strings.Contains(lower, strings.ToLower(find)) {
					isFailure = true
					break
				}
			}
			if !isFailure {
				return WebLoginBruteResult{
					URL:      loginURL,
					Username: user,
					Password: pwd,
					Success:  true,
					Cookie:   collectCookies(resp),
				}
			}
		}
	}

	return WebLoginBruteResult{
		URL:      loginURL,
		Username: user,
		Password: pwd,
		Success:  false,
		Error:    "login failed",
	}
}

// collectCookies 收集响应中的 Cookie
func collectCookies(resp *http.Response) string {
	var cookies []string
	for _, c := range resp.Cookies() {
		cookies = append(cookies, c.Name+"="+c.Value)
	}
	return strings.Join(cookies, "; ")
}

// ToVulnerability 将爆破成功结果转为漏洞
func (r *WebLoginBruteResult) ToVulnerability() *core.Vulnerability {
	if !r.Success {
		return nil
	}
	return &core.Vulnerability{
		Name:        "Web 弱口令",
		Severity:    "high",
		Category:    "WeakCredential",
		Target:      r.URL,
		Evidence:    fmt.Sprintf("user=%s password=%s cookie=%s", r.Username, r.Password, r.Cookie),
		Description: fmt.Sprintf("登录端点 %s 接受弱口令 %s/%s，可被未授权访问", r.URL, r.Username, r.Password),
		Remediation: "强制密码复杂度；部署 CAPTCHA 与账号锁定；引入多因素认证。",
		References:  []string{"https://owasp.org/www-community/attacks/Brute_force_attack"},
		Discovered:  time.Now().Unix(),
	}
}

// DetectCaptcha 检测页面是否含验证码（基于 HTML 特征）
// 真实 OCR 识别需调用外部服务，此处仅返回是否需要识别
func DetectCaptcha(htmlContent string) (bool, string) {
	lower := strings.ToLower(htmlContent)
	// HTML 特征：img 标签含 captcha 关键字
	if strings.Contains(lower, "captcha") || strings.Contains(lower, "verifycode") ||
		strings.Contains(lower, "vcode") || strings.Contains(lower, "验证码") {
		// 提取图片 URL
		idx := strings.Index(lower, "<img")
		for idx >= 0 {
			end := strings.Index(lower[idx:], ">")
			if end < 0 {
				break
			}
			imgTag := lower[idx : idx+end]
			srcIdx := strings.Index(imgTag, "src=")
			if srcIdx >= 0 {
				rest := imgTag[srcIdx+5:]
				quoteEnd := strings.IndexAny(rest, "\"'")
				if quoteEnd > 0 {
					src := rest[:quoteEnd]
					if strings.Contains(src, "captcha") || strings.Contains(src, "vcode") {
						return true, src
					}
				}
			}
			nextIdx := strings.Index(lower[idx+1:], "<img")
			if nextIdx < 0 {
				break
			}
			idx = idx + 1 + nextIdx
		}
		return true, ""
	}
	return false, ""
}
