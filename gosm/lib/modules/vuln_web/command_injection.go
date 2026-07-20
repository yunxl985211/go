// Package vuln_web: command_injection.go 命令注入主检测。
// 通过注入 shell 元字符判断目标是否执行了系统命令（基于回显、时间、OOB）。
package vuln_web

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"gosm/lib/config"
	"gosm/lib/core"
	"gosm/lib/utils"
)

// CommandInjectionScanner 命令注入扫描器
type CommandInjectionScanner struct {
	client    *http.Client
	userAgent string
	timeout   time.Duration
}

// NewCommandInjectionScanner 创建扫描器
func NewCommandInjectionScanner(timeout time.Duration) *CommandInjectionScanner {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &CommandInjectionScanner{
		client:    utils.NewHTTPClient(timeout),
		userAgent: utils.RandomUserAgent(),
		timeout:   timeout,
	}
}

// Scan 对目标 URL 执行命令注入检测
func (c *CommandInjectionScanner) Scan(target string) ([]core.Vulnerability, error) {
	u, err := url.Parse(target)
	if err != nil {
		return nil, err
	}
	params := u.Query()
	if len(params) == 0 {
		return nil, nil
	}

	var vulns []core.Vulnerability
	for param := range params {
		if v := c.detectEchoBased(target, param); v != nil {
			vulns = append(vulns, *v)
		}
		if v := c.detectTimeBased(target, param); v != nil {
			vulns = append(vulns, *v)
		}
	}
	return vulns, nil
}

// detectEchoBased 基于回显的命令注入检测
func (c *CommandInjectionScanner) detectEchoBased(target, param string) *core.Vulnerability {
	// 使用唯一 marker 通过 echo 命令回显
	marker := "gosm" + fmt.Sprintf("%d", time.Now().UnixNano())
	echoPayloads := []string{
		";echo " + marker + "$",
		"|echo " + marker,
		"&&echo " + marker,
		"&echo " + marker,
		"`echo " + marker + "`",
		"$(echo " + marker + ")",
		";printf " + marker,
		"|printf " + marker,
	}

	for _, payload := range echoPayloads {
		body, _, err := c.inject(target, param, payload)
		if err != nil || body == "" {
			continue
		}
		if strings.Contains(body, marker) {
			return &core.Vulnerability{
				Name:        "命令注入（基于回显）",
				Severity:    "critical",
				Category:    "RCE",
				Target:      target,
				Evidence:    fmt.Sprintf("param=%s payload=%s marker=%s reflected", param, payload, marker),
				Description: fmt.Sprintf("参数 %s 存在命令注入：注入 echo 命令后响应中回显了 marker，可执行任意系统命令", param),
				Remediation: "避免使用 shell 调用外部命令；使用参数化 API（如 exec.Command 的 args 数组）；对输入做严格白名单校验。",
				References:  []string{"https://owasp.org/www-community/attacks/Command_Injection"},
				Discovered:  time.Now().Unix(),
			}
		}
	}
	return nil
}

// detectTimeBased 基于时间的命令注入检测
func (c *CommandInjectionScanner) detectTimeBased(target, param string) *core.Vulnerability {
	// 基准时间
	baseStart := time.Now()
	_, _, _ = c.inject(target, param, "1")
	baseElapsed := time.Since(baseStart)

	for _, payload := range config.CommandInjectionPayloads {
		if !isTimePayload(payload) {
			continue
		}
		start := time.Now()
		_, _, err := c.inject(target, param, payload)
		elapsed := time.Since(start)
		if err != nil {
			continue
		}
		if elapsed > baseElapsed+4*time.Second {
			return &core.Vulnerability{
				Name:        "命令注入（基于时间）",
				Severity:    "critical",
				Category:    "RCE",
				Target:      target,
				Evidence:    fmt.Sprintf("param=%s payload=%s delay=%s", param, payload, elapsed),
				Description: fmt.Sprintf("参数 %s 存在命令注入：注入 sleep/ping 命令后响应延迟 %v", param, elapsed),
				Remediation: "避免使用 shell 调用外部命令；使用参数化 API；对输入做白名单校验。",
				References:  []string{"https://owasp.org/www-community/attacks/Command_Injection"},
				Discovered:  time.Now().Unix(),
			}
		}
	}
	return nil
}

// isTimePayload 判断 payload 是否为时间型
func isTimePayload(p string) bool {
	return strings.Contains(p, "sleep") || strings.Contains(p, "ping") || strings.Contains(p, "timeout") || strings.Contains(p, "DELAY")
}

// inject 注入并获取响应
func (c *CommandInjectionScanner) inject(target, param, payload string) (string, int, error) {
	u, err := url.Parse(target)
	if err != nil {
		return "", 0, err
	}
	q := u.Query()
	q.Set(param, payload)
	u.RawQuery = q.Encode()

	req, err := http.NewRequest("GET", u.String(), nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.client.Do(req)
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

// HasCommandResult 检查响应中是否包含命令执行结果特征
func HasCommandResult(body string) bool {
	patterns := []string{
		`(?i)uid=\d+.*gid=\d+`,
		`(?i)Linux\s+\S+\s+\d+\.\d+\.\d+`,
		`(?i)Windows\s+\[Version`,
		`(?i)Microsoft Windows`,
		`(?i)total\s+\d+\s+drwx`,
		`(?i)Directory of\\`,
		`(?i)Volume in drive`,
		`(?i)root:.*:0:0:`,
		`(?i)/bin/(ba)?sh`,
		`(?i)C:\\Windows\\System32`,
	}
	for _, p := range patterns {
		re, err := regexp.Compile(p)
		if err != nil {
			continue
		}
		if re.MatchString(body) {
			return true
		}
	}
	return false
}
