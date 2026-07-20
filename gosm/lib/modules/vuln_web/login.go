// Package vuln_web: login.go 登录安全检测（弱口令试探/枚举/会话固定）。
// 检测登录端点是否缺乏防爆破机制、是否使用不安全会话管理。
package vuln_web

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"gosm/lib/config"
	"gosm/lib/core"
	"gosm/lib/utils"
)

// LoginSecurityScanner 登录安全扫描器
type LoginSecurityScanner struct {
	client    *http.Client
	userAgent string
	timeout   time.Duration
}

// NewLoginSecurityScanner 创建扫描器
func NewLoginSecurityScanner(timeout time.Duration) *LoginSecurityScanner {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &LoginSecurityScanner{
		client:    utils.NewHTTPClient(timeout),
		userAgent: utils.RandomUserAgent(),
		timeout:   timeout,
	}
}

// Scan 对登录端点执行安全检测
// loginURL：登录接口；userField/passwordField：表单字段名
func (l *LoginSecurityScanner) Scan(loginURL, userField, passwordField string) ([]core.Vulnerability, error) {
	if userField == "" {
		userField = "username"
	}
	if passwordField == "" {
		passwordField = "password"
	}
	var vulns []core.Vulnerability

	// 1. 弱口令试探
	if v := l.detectWeakCredential(loginURL, userField, passwordField); v != nil {
		vulns = append(vulns, *v)
	}

	// 2. 用户枚举（基于响应差异）
	if v := l.detectUserEnumeration(loginURL, userField, passwordField); v != nil {
		vulns = append(vulns, *v)
	}

	// 3. 缺乏防爆破（连续 5 次失败后仍可继续）
	if v := l.detectNoRateLimit(loginURL, userField, passwordField); v != nil {
		vulns = append(vulns, *v)
	}

	// 4. 会话固定（登录前后 Cookie 是否变更）
	if v := l.detectSessionFixation(loginURL, userField, passwordField); v != nil {
		vulns = append(vulns, *v)
	}

	return vulns, nil
}

// detectWeakCredential 弱口令试探
func (l *LoginSecurityScanner) detectWeakCredential(loginURL, userField, passwordField string) *core.Vulnerability {
	for _, cred := range config.DefaultCredentials {
		// 尝试常见默认账号
		for _, user := range []string{cred.User, "admin", "root"} {
			for _, pwd := range []string{cred.Pass, "123456", "admin", "password"} {
				body, status, _ := l.tryLogin(loginURL, userField, passwordField, user, pwd)
				if body == "" {
					continue
				}
				// 判断登录是否成功
				if isLoginSuccess(body, status) {
					return &core.Vulnerability{
						Name:        "弱口令/默认凭据",
						Severity:    "high",
						Category:    "WeakCredential",
						Target:      loginURL,
						Evidence:    fmt.Sprintf("user=%s password=%s status=%d", user, pwd, status),
						Description: fmt.Sprintf("登录端点 %s 接受弱口令 %s/%s，攻击者可直接登录", loginURL, user, pwd),
						Remediation: "强制用户修改默认密码；密码复杂度要求至少 8 位含大小写数字符号；部署账号锁定/CAPTCHA。",
						References:  []string{"https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password"},
						Discovered:  time.Now().Unix(),
					}
				}
			}
		}
	}
	return nil
}

// detectUserEnumeration 用户枚举
func (l *LoginSecurityScanner) detectUserEnumeration(loginURL, userField, passwordField string) *core.Vulnerability {
	body1, _, _ := l.tryLogin(loginURL, userField, passwordField, "admin", "wrongpwd12345")
	body2, _, _ := l.tryLogin(loginURL, userField, passwordField, "nonexistentuser99999", "wrongpwd12345")
	if body1 == "" || body2 == "" {
		return nil
	}
	// 响应内容不同可能提示用户枚举
	if body1 != body2 {
		// 排除只是时间戳/CSRF token 不同的情形
		if !similarBody(body1, body2, 0.95) {
			return &core.Vulnerability{
				Name:        "用户枚举",
				Severity:    "medium",
				Category:    "UserEnum",
				Target:      loginURL,
				Evidence:    fmt.Sprintf("admin_resp=%dB nonexistent_resp=%dB", len(body1), len(body2)),
				Description: fmt.Sprintf("登录端点 %s 对存在/不存在用户返回不同响应，可枚举有效用户名", loginURL),
				Remediation: "对存在/不存在的用户返回相同的错误信息（如统一返回 \"用户名或密码错误\"）；统一响应时间；统一响应码。",
				References:  []string{"https://owasp.org/www-community/attacks/Username_enumeration"},
				Discovered:  time.Now().Unix(),
			}
		}
	}
	return nil
}

// detectNoRateLimit 检测缺乏防爆破
func (l *LoginSecurityScanner) detectNoRateLimit(loginURL, userField, passwordField string) *core.Vulnerability {
	// 连续 5 次错误登录后仍可继续尝试
	for i := 0; i < 5; i++ {
		body, status, _ := l.tryLogin(loginURL, userField, passwordField, "admin", "wrongpwd"+fmt.Sprintf("%d", i))
		// 检查是否被锁定（429 或 403）
		if status == 429 || status == 403 {
			return nil // 有防爆破
		}
		// 检查响应是否提示锁定
		lower := strings.ToLower(body)
		if strings.Contains(lower, "locked") || strings.Contains(lower, "锁定") ||
			strings.Contains(lower, "too many") || strings.Contains(lower, "尝试") {
			return nil
		}
	}
	// 第 6 次仍可提交：无防爆破
	body, status, _ := l.tryLogin(loginURL, userField, passwordField, "admin", "wrongpwd6")
	if status != 429 && status != 403 {
		_ = body
		return &core.Vulnerability{
			Name:        "缺乏防爆破机制",
			Severity:    "medium",
			Category:    "BruteForce",
			Target:      loginURL,
			Evidence:    fmt.Sprintf("6 attempts no lockout last_status=%d", status),
			Description: fmt.Sprintf("登录端点 %s 连续 6 次错误登录后仍未触发锁定/速率限制，可被暴力破解", loginURL),
			Remediation: "部署账号锁定（5 次错误后锁定 15 分钟）；启用 CAPTCHA；引入速率限制（如 1 次/秒）。",
			References:  []string{"https://owasp.org/www-community/controls/Blocking_Brute_Force_Attacks"},
			Discovered:  time.Now().Unix(),
		}
	}
	return nil
}

// detectSessionFixation 会话固定检测
func (l *LoginSecurityScanner) detectSessionFixation(loginURL, userField, passwordField string) *core.Vulnerability {
	// 1. 登录前获取 Cookie
	req1, _ := http.NewRequest("GET", loginURL, nil)
	req1.Header.Set("User-Agent", l.userAgent)
	resp1, err := l.client.Do(req1)
	if err != nil {
		return nil
	}
	preCookies := resp1.Cookies()
	_ = resp1.Body.Close()

	// 2. 携带登录前 Cookie 提交登录
	form := url.Values{}
	form.Set(userField, "admin")
	form.Set(passwordField, "wrongpwd")
	req2, _ := http.NewRequest("POST", loginURL, strings.NewReader(form.Encode()))
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req2.Header.Set("User-Agent", l.userAgent)
	for _, c := range preCookies {
		req2.AddCookie(c)
	}
	resp2, err := l.client.Do(req2)
	if err != nil {
		return nil
	}
	postCookies := resp2.Cookies()
	_ = resp2.Body.Close()

	// 比较 session ID 是否变更
	if len(preCookies) > 0 && len(postCookies) > 0 {
		preSession := getSessionCookieValue(preCookies)
		postSession := getSessionCookieValue(postCookies)
		if preSession != "" && preSession == postSession {
			return &core.Vulnerability{
				Name:        "会话固定",
				Severity:    "medium",
				Category:    "SessionFixation",
				Target:      loginURL,
				Evidence:    fmt.Sprintf("pre_session=%s post_session=%s unchanged", preSession, postSession),
				Description: fmt.Sprintf("登录端点 %s 登录前后会话 ID 未变更，存在会话固定攻击风险", loginURL),
				Remediation: "登录成功后强制重新生成会话 ID；设置 HttpOnly、Secure、SameSite 属性；使用 CSRF token。",
				References:  []string{"https://owasp.org/www-community/attacks/Session_fixation"},
				Discovered:  time.Now().Unix(),
			}
		}
	}
	return nil
}

// tryLogin 尝试登录
func (l *LoginSecurityScanner) tryLogin(loginURL, userField, passwordField, user, pwd string) (string, int, error) {
	form := url.Values{}
	form.Set(userField, user)
	form.Set(passwordField, pwd)
	req, err := http.NewRequest("POST", loginURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", l.userAgent)
	resp, err := l.client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", resp.StatusCode, err
	}
	return string(body), resp.StatusCode, nil
}

// isLoginSuccess 判断登录是否成功
func isLoginSuccess(body string, status int) bool {
	if status == 0 {
		return false
	}
	// 状态码 302 通常表示登录成功跳转
	if status == 302 {
		return true
	}
	lower := strings.ToLower(body)
	for _, indicator := range config.LoginSuccessIndicators {
		if strings.Contains(lower, strings.ToLower(indicator)) {
			return true
		}
	}
	return false
}

// similarBody 判断两个响应是否高度相似（阈值 0-1，1 表示完全相同）
func similarBody(a, b string, threshold float64) bool {
	if a == b {
		return true
	}
	// 简化：基于长度差异
	la, lb := len(a), len(b)
	if la == 0 || lb == 0 {
		return false
	}
	ratio := float64(min(la, lb)) / float64(max(la, lb))
	return ratio >= threshold
}

// getSessionCookieValue 获取会话 Cookie 值
func getSessionCookieValue(cookies []*http.Cookie) string {
	for _, c := range cookies {
		lower := strings.ToLower(c.Name)
		if strings.Contains(lower, "session") || strings.Contains(lower, "jsession") ||
			strings.Contains(lower, "phpsessid") || strings.Contains(lower, "aspnet") ||
			strings.Contains(lower, "sid") {
			return c.Value
		}
	}
	if len(cookies) > 0 {
		return cookies[0].Value
	}
	return ""
}
