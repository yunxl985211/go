// command_injection.go 实现操作系统命令注入检测插件。
//
// 检测原理: 向查询参数注入 shell 元字符 + 命令的分号/管道/反引号等组合
// (如 ;id、|whoami、`id`、%0Awhoami),检查响应中是否包含命令执行结果
// (uid=、gid=、root:、Administrator、Windows 路径等)。
//
// 由于命令注入可直接导致 RCE,严重等级为 Critical。
package plugins

import (
	"fmt"
	"net/http"

	"shadowless/backend/core/scanner"
	"shadowless/backend/types"
)

// CommandInjectionPlugin 是命令注入检测插件。
type CommandInjectionPlugin struct{}

// cmdInjectionSignatures 是命令执行结果的特征关键字,大小写不敏感匹配。
var cmdInjectionSignatures = []string{
	// Unix id/whoami 输出
	"uid=", "gid=", "groups=", "euid=",
	// /etc/passwd 关键行
	"root:x:0:0:", "root:0:0:", "daemon:x:",
	// whoami/uname 等输出
	"Linux", "Darwin", "GNU/Linux",
	"Linux version", "x86_64", "i686",
	// Windows 命令输出
	"Administrator", "WIN-", "Windows NT",
	"Volume Serial Number", "Directory of",
	"\\Windows\\System32", "C:\\Windows",
	// 通用环境变量泄露
	"/bin/sh", "/bin/bash", "/usr/bin/",
	"PATH=/", "USER=",
	// hostname / IP
	"inet addr:", "ether ",
	// 任务列表
	"System Idle Process", "svchost.exe",
}

// cmdFallbackPayloads 是从内嵌字典加载失败时的回退 payload。
var cmdFallbackPayloads = []string{
	";id",
	"|id",
	"&&id",
	"||id",
	"`id`",
	"$(id)",
	";whoami",
	"|whoami",
	";uname -a",
	"|cat /etc/passwd",
	";ipconfig",
	"|dir",
}

// cmdMaxPayloads 限制单参数测试 payload 数量上限。
const cmdMaxPayloads = 10

// init 注册命令注入插件。
func init() {
	Register(&CommandInjectionPlugin{})
}

// Name 返回插件唯一名称。
func (p *CommandInjectionPlugin) Name() string { return "command-injection" }

// Description 返回插件的可读描述。
func (p *CommandInjectionPlugin) Description() string {
	return "向查询参数注入 ;id、|whoami、`id`、$(id) 等命令注入 payload,检查响应中是否包含命令执行结果。"
}

// Category 返回插件分类。
func (p *CommandInjectionPlugin) Category() string { return "CmdInjection" }

// Severity 返回默认严重等级。
func (p *CommandInjectionPlugin) Severity() types.Severity { return types.SeverityCritical }

// SupportedServices 返回支持的服务列表。
func (p *CommandInjectionPlugin) SupportedServices() []string { return []string{"http", "https"} }

// Check 对当前目标执行命令注入检测。
func (p *CommandInjectionPlugin) Check(ctx *scanner.ScanContext) ([]types.Vulnerability, error) {
	if !supportsHTTP(ctx) {
		return nil, nil
	}
	params := queryParamValues(ctx.URL)
	if len(params) == 0 {
		return nil, nil
	}
	payloads := p.selectPayloads()
	logDebug(ctx, p.Name(), fmt.Sprintf("已加载 %d 条命令注入 payload,将测试 %d 个参数", len(payloads), len(params)))

	var vulns []types.Vulnerability
	seen := make(map[string]bool)
	headers := map[string]string{"Accept": "text/html,application/json;q=0.9"}

	for key, vals := range params {
		if ctx.IsCancelled() {
			break
		}
		if len(vals) == 0 {
			vals = []string{""}
		}
		for _, val := range vals {
			found := false
			for _, payload := range payloads {
				if ctx.IsCancelled() {
					break
				}
				injected := withQueryParam(ctx.URL, key, val+payload)
				resp, body, err := sendRequest(ctx, http.MethodGet, injected, "", headers)
				if err != nil {
					logDebug(ctx, p.Name(), fmt.Sprintf("请求失败 %s=%s: %v", key, payload, err))
					continue
				}
				if !containsAnyFold(body, cmdInjectionSignatures) {
					continue
				}
				sig := fmt.Sprintf("%s|%s", key, payload)
				if seen[sig] {
					continue
				}
				seen[sig] = true
				idx := indexOfAnyFold(body, cmdInjectionSignatures)
				snippet := ""
				if idx >= 0 {
					start := idx - 40
					if start < 0 {
						start = 0
					}
					end := idx + 100
					if end > len(body) {
						end = len(body)
					}
					snippet = truncateString(body[start:end], 200)
				}
				evidence := fmt.Sprintf("参数 %q 注入 %q 后响应(状态码 %d)包含命令执行结果: %s",
					key, payload, resp.StatusCode, snippet)
				vulns = append(vulns, newVuln(ctx, p.Name(),
					"操作系统命令注入 (参数: "+key+")",
					"目标参数被拼接进 shell 命令并执行,可被利用以运行任意系统命令,可能导致服务器被完全接管。",
					evidence,
					"GET "+injected,
					truncateString(body, 500),
					"使用参数化 API 调用命令;严禁拼接 shell 字符串;对所有输入做严格白名单校验;以最小权限运行服务进程。",
					types.SeverityCritical))
				found = true
				break
			}
			if found {
				break
			}
		}
	}
	return vulns, nil
}

// selectPayloads 从内嵌字典加载命令注入 payload,失败时回退到内置集合。
func (p *CommandInjectionPlugin) selectPayloads() []string {
	loaded := getGenerator().GetPayloads("CmdInjection")
	if len(loaded) == 0 {
		return cmdFallbackPayloads
	}
	if len(loaded) > cmdMaxPayloads {
		return loaded[:cmdMaxPayloads]
	}
	return loaded
}
