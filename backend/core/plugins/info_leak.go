// info_leak.go 实现信息泄露检测插件。
//
// 检测原理:
//  1. 检查响应头中是否泄露版本信息(Server、X-Powered-By、X-AspNet-Version、
//     X-Runtime、Via 等);
//  2. 探测常见敏感路径是否可访问(如 /.git/config、/.env、/backup.zip、
//     /phpinfo.php、/server-status、/.svn/entries、/.DS_Store 等)。
//
// 检测到的项目按 Low 严重级别上报。
package plugins

import (
	"fmt"
	"net/http"
	"strings"

	"shadowless/backend/core/scanner"
	"shadowless/backend/types"
)

// InfoLeakPlugin 是信息泄露检测插件。
type InfoLeakPlugin struct{}

// infoLeakHeaderKeys 是泄露版本/技术栈信息的响应头。
var infoLeakHeaderKeys = []string{
	"Server",
	"X-Powered-By",
	"X-AspNet-Version",
	"X-AspNetMvc-Version",
	"X-Runtime",
	"X-Version",
	"Via",
	"X-Generator",
	"X-Framework",
	"X-Drupal-Cache",
}

// infoLeakPaths 是探测的敏感路径及其判定特征。
var infoLeakPaths = []struct {
	Path      string
	Signatures []string
}{
	{"/.git/config", []string{"[core]", "[remote", "repositoryformatversion"}},
	{"/.git/HEAD", []string{"ref: refs/"}},
	{"/.env", []string{"APP_KEY=", "DB_PASSWORD=", "DATABASE_URL=", "SECRET_KEY=", "AWS_SECRET_ACCESS_KEY="}},
	{"/.env.local", []string{"APP_KEY=", "DB_PASSWORD=", "SECRET_KEY="}},
	{"/backup.zip", []string{"PK\x03\x04", "application/zip"}},
	{"/backup.sql", []string{"CREATE TABLE", "INSERT INTO", "DROP TABLE"}},
	{"/db.sql", []string{"CREATE TABLE", "INSERT INTO"}},
	{"/dump.sql", []string{"CREATE TABLE", "INSERT INTO"}},
	{"/phpinfo.php", []string{"PHP Version", "phpinfo()", "PHP License"}},
	{"/info.php", []string{"PHP Version", "phpinfo()"}},
	{"/server-status", []string{"Apache Server Status", "Server uptime"}},
	{"/server-info", []string{"Server Settings", "Apache Server Information"}},
	{"/.svn/entries", []string{"svn:entries", "dir\n"}},
	{"/.svn/wc.db", []string{"SQLite format", "PRAGMA"}},
	{"/.DS_Store", []string{"Bud1"}},
	{"/wp-config.php.bak", []string{"DB_PASSWORD", "DB_USER"}},
	{"/wp-config.php", []string{"DB_PASSWORD", "DB_USER"}},
	{"/config.php.bak", []string{"DB_PASSWORD", "DB_PASS"}},
	{"/.htaccess", []string{"RewriteEngine", "Options -Indexes"}},
	{"/web.config", []string{"<configuration", "<system.webServer"}},
	{"/WEB-INF/web.xml", []string{"<web-app", "<servlet"}},
	{"/package.json", []string{"\"dependencies\"", "\"name\"", "\"version\""}},
	{"/composer.json", []string{"\"require\"", "\"autoload\""}},
	{"/debug", []string{"\"trace\"", "\"stack_trace\"", "\"debug\""}},
	{"/trace", []string{"\"trace\"", "\"stack\""}},
	{"/actuator/env", []string{"\"propertySources\"", "\"activeProfiles\""}},
	{"/metrics", []string{"\"mem\"", "\"heap"}},
}

// infoLeakMinSize 排除过小的响应(404 空响应常见)。
const infoLeakMinSize = 4

// init 注册信息泄露插件。
func init() {
	Register(&InfoLeakPlugin{})
}

// Name 返回插件唯一名称。
func (p *InfoLeakPlugin) Name() string { return "info-leak" }

// Description 返回插件的可读描述。
func (p *InfoLeakPlugin) Description() string {
	return "检查响应头中是否泄露版本信息,以及常见敏感路径(.git/config、.env、backup.zip、phpinfo.php 等)是否可访问。"
}

// Category 返回插件分类。
func (p *InfoLeakPlugin) Category() string { return "InfoLeak" }

// Severity 返回默认严重等级。
func (p *InfoLeakPlugin) Severity() types.Severity { return types.SeverityLow }

// SupportedServices 返回支持的服务列表。
func (p *InfoLeakPlugin) SupportedServices() []string { return []string{"http", "https"} }

// Check 对当前目标执行信息泄露检测。
func (p *InfoLeakPlugin) Check(ctx *scanner.ScanContext) ([]types.Vulnerability, error) {
	if !supportsHTTP(ctx) {
		return nil, nil
	}
	headers := map[string]string{"Accept": "text/html,application/json;q=0.9"}
	var vulns []types.Vulnerability

	// 1. 检查响应头版本信息泄露。
	resp, body, err := sendRequest(ctx, http.MethodGet, ctx.URL, "", headers)
	if err != nil {
		logDebug(ctx, p.Name(), fmt.Sprintf("基线请求失败: %v", err))
	} else {
		for _, key := range infoLeakHeaderKeys {
			val := headerValue(resp, key)
			if val == "" {
				continue
			}
			evidence := fmt.Sprintf("响应头 %s: %s", key, val)
			vulns = append(vulns, newVuln(ctx, p.Name(),
				"响应头信息泄露 ("+key+")",
				"目标响应头暴露了服务端软件/框架/版本信息,可被攻击者用于精准匹配已知漏洞利用。",
				evidence,
				"GET "+ctx.URL,
				truncateString(body, 200),
				"移除 Server、X-Powered-By 等版本相关响应头;在反向代理层覆盖或屏蔽版本信息;启用产品默认的安全配置。",
				types.SeverityLow))
		}
	}

	// 2. 探测敏感路径。
	baseURL := p.originBase(ctx.URL)
	if baseURL == "" {
		return vulns, nil
	}
	seen := make(map[string]bool)
	for _, item := range infoLeakPaths {
		if ctx.IsCancelled() {
			break
		}
		full := strings.TrimRight(baseURL, "/") + item.Path
		if seen[full] {
			continue
		}
		resp, b, err := sendRequest(ctx, http.MethodGet, full, "", headers)
		if err != nil {
			continue
		}
		if resp.StatusCode == 404 || resp.StatusCode == 405 {
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			continue
		}
		if len(b) < infoLeakMinSize {
			continue
		}
		if !containsAnyFold(b, item.Signatures) {
			continue
		}
		seen[full] = true
		idx := indexOfAnyFold(b, item.Signatures)
		snippet := ""
		if idx >= 0 {
			start := idx - 30
			if start < 0 {
				start = 0
			}
			end := idx + 120
			if end > len(b) {
				end = len(b)
			}
			snippet = truncateString(b[start:end], 200)
		}
		evidence := fmt.Sprintf("敏感路径 %s 可访问(状态码 %d),响应特征: %s",
			full, resp.StatusCode, snippet)
		vulns = append(vulns, newVuln(ctx, p.Name(),
			"敏感路径信息泄露 ("+item.Path+")",
			"目标暴露了不应公开的敏感路径(版本控制元数据、配置文件、备份、调试页等),可泄露凭据、源码或服务配置。",
			evidence,
			"GET "+full,
			truncateString(b, 500),
			"删除或限制访问 .git/.env/.svn 等敏感文件;在反向代理或 Web 服务器配置中明确 deny 这些路径;备份文件不存放在 Web 根目录。",
			types.SeverityLow))
	}
	return vulns, nil
}

// originBase 提取 URL 的协议+主机部分。
func (p *InfoLeakPlugin) originBase(rawURL string) string {
	idx := strings.Index(rawURL, "://")
	if idx < 0 {
		return ""
	}
	rest := rawURL[idx+3:]
	slash := strings.Index(rest, "/")
	if slash < 0 {
		return rawURL
	}
	return rawURL[:idx+3+slash]
}
