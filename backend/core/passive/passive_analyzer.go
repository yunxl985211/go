// passive_analyzer.go 实现无影扫描器的被动分析规则引擎,
// 对捕获的 HTTPTransaction 运行一组内置规则(反射 XSS、信息泄露、
// 敏感 Cookie、密码明文传输、JWT 泄露、错误信息、未授权访问、
// 弱密码学、调试接口、命令注入、SQL 错误、路径穿越、开放重定向、
// CORS 配置错误、CSRF token 缺失)发现潜在漏洞。
//
// 规则支持两种匹配方式:
//   - 简单正则匹配: 通过 Pattern + CheckField 在请求/响应/参数/头部中匹配
//   - 自定义函数: 通过 Check 字段实现跨字段关联检查(优先于 Pattern)
package passive

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"shadowless/backend/types"
)

// CheckField 取值常量,描述规则匹配的目标字段。
const (
	// CheckFieldRequest 表示在请求(URL + Body + Method)中匹配。
	CheckFieldRequest = "request"
	// CheckFieldResponse 表示在响应(Body + Status)中匹配。
	CheckFieldResponse = "response"
	// CheckFieldParameters 表示在每个参数值中匹配。
	CheckFieldParameters = "parameters"
	// CheckFieldHeaders 表示在请求/响应头(Key: Value)中匹配。
	CheckFieldHeaders = "headers"
)

// PassiveRule 描述一条被动分析规则。
//
// 简单规则通过 Pattern + CheckField 实现:Analyze 会根据 CheckField
// 从事务中提取目标字符串,运行 Pattern 进行匹配。
//
// 复杂规则(跨字段关联、需要解析等)通过 Check 函数实现,
// Check 非 nil 时优先调用 Check,Pattern 字段在此情况下可留空。
type PassiveRule struct {
	// Name 规则唯一名称,如 "reflected-xss"。
	Name string
	// Description 规则的可读描述。
	Description string
	// Pattern 简单规则的正则表达式,Check 为 nil 时使用。
	Pattern *regexp.Regexp
	// Severity 命中后的严重等级(info/low/medium/high/critical)。
	Severity string
	// Category 规则分类(XSS/InfoLeak/Cookie/Crypto 等)。
	Category string
	// CheckField 简单规则的目标字段(request/response/parameters/headers)。
	CheckField string
	// Check 可选的自定义检查函数,非空时优先于 Pattern 调用。
	// 参数为事务与其参数映射,返回非空 Vulnerability 表示命中。
	Check func(tx *types.HTTPTransaction, params map[string]string) *types.Vulnerability
}

// PassiveAnalyzer 是被动分析规则引擎,持有一组 PassiveRule 与
// 共享的 TrafficParser,对单个 HTTPTransaction 运行所有规则以发现漏洞。
//
// PassiveAnalyzer 自身不可变(规则列表在构造时确定),可被并发调用 Analyze。
type PassiveAnalyzer struct {
	rules  []PassiveRule
	parser *TrafficParser
}

// NewPassiveAnalyzer 创建一个新的 PassiveAnalyzer,使用默认内置规则集。
// parser 为 nil 时内部创建一个默认 TrafficParser。
func NewPassiveAnalyzer(parser *TrafficParser) *PassiveAnalyzer {
	if parser == nil {
		parser = NewTrafficParser()
	}
	return &PassiveAnalyzer{
		rules:  DefaultPassiveRules(),
		parser: parser,
	}
}

// NewPassiveAnalyzerWithRules 创建一个使用自定义规则集的 PassiveAnalyzer。
// 通常用于测试或扩展规则。parser 为 nil 时内部创建一个默认 TrafficParser。
func NewPassiveAnalyzerWithRules(rules []PassiveRule, parser *TrafficParser) *PassiveAnalyzer {
	if parser == nil {
		parser = NewTrafficParser()
	}
	return &PassiveAnalyzer{
		rules:  rules,
		parser: parser,
	}
}

// Rules 返回当前规则集的副本,调用方可安全修改。
func (a *PassiveAnalyzer) Rules() []PassiveRule {
	out := make([]PassiveRule, len(a.rules))
	copy(out, a.rules)
	return out
}

// AddRule 向分析器追加一条规则,主要供测试与动态扩展使用。
// 一般场景应通过 NewPassiveAnalyzerWithRules 在构造时确定规则集。
func (a *PassiveAnalyzer) AddRule(rule PassiveRule) {
	a.rules = append(a.rules, rule)
}

// Analyze 对单个 HTTPTransaction 运行所有规则,返回命中的漏洞列表。
// 规则之间相互独立,每条规则最多产生一条漏洞记录(避免单事务刷屏)。
// tx 为 nil 或无响应数据时返回 nil。
func (a *PassiveAnalyzer) Analyze(tx *types.HTTPTransaction) []types.Vulnerability {
	if tx == nil {
		return nil
	}
	params := a.parser.ExtractParameters(tx)
	var vulns []types.Vulnerability
	for _, rule := range a.rules {
		var vuln *types.Vulnerability
		if rule.Check != nil {
			vuln = rule.Check(tx, params)
		} else if rule.Pattern != nil {
			vuln = a.matchPattern(tx, params, rule)
		}
		if vuln != nil {
			fillVulnDefaults(vuln, tx, rule)
			vulns = append(vulns, *vuln)
		}
	}
	return vulns
}

// matchPattern 根据 CheckField 从事务中提取目标字符串,运行规则的正则。
// 命中返回填充好的 Vulnerability 指针,否则返回 nil。
func (a *PassiveAnalyzer) matchPattern(tx *types.HTTPTransaction, params map[string]string, rule PassiveRule) *types.Vulnerability {
	var targets []string
	switch rule.CheckField {
	case CheckFieldRequest:
		targets = append(targets, tx.Method+" "+tx.URL)
		if len(tx.Body) > 0 {
			targets = append(targets, string(tx.Body))
		}
	case CheckFieldResponse:
		if len(tx.ResponseBody) > 0 {
			targets = append(targets, string(tx.ResponseBody))
		}
		targets = append(targets, fmt.Sprintf("%d %s", tx.StatusCode, tx.Response))
	case CheckFieldParameters:
		for k, v := range params {
			targets = append(targets, k+"="+v)
		}
	case CheckFieldHeaders:
		for k, v := range tx.Headers {
			targets = append(targets, k+": "+v)
		}
		for k, v := range tx.ResponseHeaders {
			targets = append(targets, k+": "+v)
		}
	default:
		return nil
	}
	for _, t := range targets {
		if loc := rule.Pattern.FindStringSubmatchIndex(t); loc != nil {
			snippet := extractSnippet(t, loc, 200)
			return &types.Vulnerability{
				PluginName: rule.Name,
				Severity:   rule.Severity,
				Title:      rule.Name,
				Description: rule.Description,
				Evidence:   snippet,
				Request:    tx.Method + " " + tx.URL,
				Response:   truncateForVuln(string(tx.ResponseBody), 500),
				Remediation: defaultRemediation(rule.Category),
			}
		}
	}
	return nil
}

// fillVulnDefaults 填充漏洞记录的 ID、ScanID、Target、DiscoveredAt 等通用字段。
// 优先保留 Check 函数已设置的值。
func fillVulnDefaults(v *types.Vulnerability, tx *types.HTTPTransaction, rule PassiveRule) {
	if v.ID == "" {
		v.ID = uuid.NewString()
	}
	if v.ScanID == "" {
		v.ScanID = "passive"
	}
	if v.Target == "" {
		v.Target = tx.URL
	}
	if v.PluginName == "" {
		v.PluginName = rule.Name
	}
	if v.Severity == "" {
		v.Severity = rule.Severity
	}
	if v.Title == "" {
		v.Title = rule.Name
	}
	if v.Description == "" {
		v.Description = rule.Description
	}
	if v.Remediation == "" {
		v.Remediation = defaultRemediation(rule.Category)
	}
	if v.Request == "" {
		v.Request = tx.Method + " " + tx.URL
	}
	if v.Response == "" && len(tx.ResponseBody) > 0 {
		v.Response = truncateForVuln(string(tx.ResponseBody), 500)
	}
	if v.DiscoveredAt.IsZero() {
		v.DiscoveredAt = time.Now()
	}
}

// extractSnippet 从匹配位置附近截取一段上下文,长度上限为 maxLen。
func extractSnippet(s string, loc []int, maxLen int) string {
	if len(loc) < 4 {
		return s
	}
	start := loc[2]
	end := loc[3]
	if start < 0 || end < 0 || start > len(s) || end > len(s) || start > end {
		return s
	}
	ctx := 60
	if start-ctx < 0 {
		ctx = start
	}
	snippetStart := start - ctx
	if snippetStart < 0 {
		snippetStart = 0
	}
	snippetEnd := end + ctx
	if snippetEnd > len(s) {
		snippetEnd = len(s)
	}
	snippet := s[snippetStart:snippetEnd]
	return truncateForVuln(snippet, maxLen)
}

// truncateForVuln 将字符串截断到指定长度,超出以 "..." 标记。
// max <= 0 时不截断。
func truncateForVuln(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	if max < 4 {
		return s[:max]
	}
	return s[:max-3] + "..."
}

// defaultRemediation 按规则分类返回通用修复建议。
func defaultRemediation(category string) string {
	switch strings.ToLower(category) {
	case "xss":
		return "对所有用户可控输入做 HTML 上下文编码,使用安全模板引擎,启用 CSP。"
	case "infoleak":
		return "移除响应中的版本/技术栈信息,关闭调试与默认错误页。"
	case "cookie":
		return "为敏感 Cookie 设置 HttpOnly、Secure、SameSite 属性。"
	case "creds":
		return "登录表单与密码字段必须仅通过 HTTPS 传输,启用 HSTS。"
	case "jwt":
		return "JWT 不应通过 URL/查询参数传递,改用 Authorization 头并设置短过期时间。"
	case "error":
		return "生产环境关闭详细错误输出,统一返回通用错误页并记录到服务端日志。"
	case "unauth":
		return "对敏感接口强制鉴权,默认拒绝,按最小权限原则配置。"
	case "crypto":
		return "升级到推荐算法(AES-GCM、SHA-256/384、TLS 1.2+),移除遗留弱算法。"
	case "debug":
		return "生产环境屏蔽 /debug、/actuator、/swagger 等调试与文档接口。"
	case "cmdi":
		return "避免直接拼接执行用户输入,使用参数化 API 与白名单校验。"
	case "sqli":
		return "使用参数化查询与 ORM,启用 WAF 规则拦截 SQL 错误回显。"
	case "lfi":
		return "对路径输入做白名单校验,使用 chroot 或 abs 校验防止越界访问。"
	case "redirect":
		return "重定向目标必须做白名单校验,禁止重定向到外部域。"
	case "cors":
		return "Access-Control-Allow-Origin 不要反射 Origin,使用静态白名单并配合 credentials 校验。"
	case "csrf":
		return "为状态变更请求添加 CSRF token,验证 SameSite 与 Referer/Origin。"
	default:
		return "请根据具体漏洞类型采取相应缓解措施。"
	}
}

// DefaultPassiveRules 返回内置的被动分析规则集(15+ 条)。
// 调用方可在此基础上追加自定义规则。
func DefaultPassiveRules() []PassiveRule {
	return []PassiveRule{
		// 1. 反射 XSS: 请求参数值在响应中反射且未 HTML 编码。
		{
			Name:        "reflected-xss",
			Description: "请求参数在响应中反射且未 HTML 编码,可能存在反射型 XSS。",
			Severity:    string(types.SeverityHigh),
			Category:    "XSS",
			CheckField:  CheckFieldResponse,
			Check:       checkReflectedXSS,
		},
		// 2. 信息泄露: 响应头暴露服务端版本/技术栈信息。
		{
			Name:        "info-leak-headers",
			Description: "响应头暴露服务端软件/框架/版本信息,可被用于精准匹配已知漏洞利用。",
			Pattern:     regexp.MustCompile(`(?i)^(Server|X-Powered-By|X-AspNet-Version|X-AspNetMvc-Version|X-Runtime|X-Version|Via|X-Generator|X-Framework|X-Drupal-Cache):\s*.+`),
			Severity:    string(types.SeverityLow),
			Category:    "InfoLeak",
			CheckField:  CheckFieldHeaders,
		},
		// 3. 敏感 Cookie 缺少 HttpOnly 或 Secure 属性。
		{
			Name:        "cookie-missing-flags",
			Description: "Set-Cookie 缺少 HttpOnly 或 Secure 属性,可能被脚本读取或在不安全信道传输。",
			Severity:    string(types.SeverityMedium),
			Category:    "Cookie",
			CheckField:  CheckFieldHeaders,
			Check:       checkCookieFlags,
		},
		// 4. 密码字段明文传输: 非 HTTPS 页面包含 password/passwd 字段。
		{
			Name:        "password-over-http",
			Description: "非 HTTPS 页面提交密码字段,密码可能被中间人嗅探。",
			Severity:    string(types.SeverityHigh),
			Category:    "Creds",
			CheckField:  CheckFieldRequest,
			Check:       checkPasswordOverHTTP,
		},
		// 5. JWT 在 URL 中传递。
		{
			Name:        "jwt-in-url",
			Description: "JWT 出现在 URL 查询参数中,可能被 Referer/日志泄露。",
			Pattern:     regexp.MustCompile(`(?i)[?&](?:jwt|token|access_token|id_token|auth)=ey[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`),
			Severity:    string(types.SeverityMedium),
			Category:    "JWT",
			CheckField:  CheckFieldRequest,
		},
		// 6. 错误信息泄露: 响应含 stack trace / 异常信息。
		{
			Name:        "error-message-leak",
			Description: "响应包含异常堆栈或错误信息,可泄露代码路径与技术栈。",
			Pattern: regexp.MustCompile(`(?i)(stack\s+trace|traceback|at\s+(?:org\.|com\.|sun\.|java\.|python\.)|SQL\s+error|PHP\s+(?:Fatal\s+|Warning)|java\.lang\.(?:NullPointer|IllegalState|ClassCast)Exception|System\.NullReferenceException)`),
			Severity:    string(types.SeverityMedium),
			Category:    "Error",
			CheckField:  CheckFieldResponse,
		},
		// 7. 未授权访问: 敏感接口返回 200 且无认证头。
		{
			Name:        "unauthorized-access",
			Description: "敏感接口在无 Authorization/Cookie 头的情况下返回 200,可能存在未授权访问。",
			Severity:    string(types.SeverityHigh),
			Category:    "Unauth",
			CheckField:  CheckFieldRequest,
			Check:       checkUnauthorizedAccess,
		},
		// 8. 弱密码学: 响应含弱加密算法关键字。
		{
			Name:        "weak-crypto",
			Description: "响应中提及弱加密算法(DES/3DES/RC4/MD4/MD5/SHA1),可能使用了不安全的密码学。",
			Pattern:     regexp.MustCompile(`(?i)\b(?:DES|3DES|RC4|MD4|MD5|SHA-?1|ECB\s+mode)\b`),
			Severity:    string(types.SeverityMedium),
			Category:    "Crypto",
			CheckField:  CheckFieldResponse,
		},
		// 9. 调试接口暴露: URL 含 /debug、/actuator、/swagger 等路径。
		{
			Name:        "debug-endpoint-exposed",
			Description: "URL 路径指向调试/监控/文档接口,可能泄露内部信息或控制面板。",
			Pattern:     regexp.MustCompile(`(?i)/(?:debug|actuator|swagger|api-docs|metrics|trace|console|druid|phpinfo|server-status)(?:/|$|\?|\.([a-z]+))`),
			Severity:    string(types.SeverityMedium),
			Category:    "Debug",
			CheckField:  CheckFieldRequest,
		},
		// 10. 命令注入特征: 响应含 uid=/gid= 或 root: 等命令执行结果。
		{
			Name:        "command-injection-signature",
			Description: "响应包含命令执行回显(uid=/root: 等),疑似存在命令注入漏洞。",
			Pattern:     regexp.MustCompile(`uid=\d+\([^)]+\)\s+gid=\d+|root:[x*]?:\d+:\d+:|/bin/(?:ba)?sh|Linux\s+\S+\s+\d+\.\d+\.\d+-\d+`),
			Severity:    string(types.SeverityCritical),
			Category:    "CmdI",
			CheckField:  CheckFieldResponse,
		},
		// 11. SQL 错误泄露: 响应含 SQL 错误信息。
		{
			Name:        "sql-error-leak",
			Description: "响应包含 SQL 错误信息,可泄露数据库结构与查询逻辑。",
			Pattern:     regexp.MustCompile(`(?i)(SQL\s+syntax|MySQL\s+error|sqlite3\.(?:OperationalError|ProgrammingError)|Unclosed quotation mark|PG::SyntaxError|ORA-\d{5}|Microsoft\s+SQL\s+Server|You have an error in your SQL syntax)`),
			Severity:    string(types.SeverityMedium),
			Category:    "SQLi",
			CheckField:  CheckFieldResponse,
		},
		// 12. 路径穿越特征: URL 或参数含 ../ 等穿越序列。
		{
			Name:        "path-traversal-signature",
			Description: "请求 URL 或参数包含路径穿越序列,可能存在目录穿越漏洞。",
			Pattern:     regexp.MustCompile(`(?i)(?:\.\./|\.\.\\|%2e%2e(?:%2f|%5c|%2f|%5c)|\.\.%2f|\.\.%5c)`),
			Severity:    string(types.SeverityHigh),
			Category:    "LFI",
			CheckField:  CheckFieldRequest,
		},
		// 13. 开放重定向: Location 响应头指向外部域。
		{
			Name:        "open-redirect",
			Description: "响应 Location 头指向外部域且与请求主机不同,可能存在开放重定向漏洞。",
			Severity:    string(types.SeverityMedium),
			Category:    "Redirect",
			CheckField:  CheckFieldHeaders,
			Check:       checkOpenRedirect,
		},
		// 14. CORS 错误配置: Access-Control-Allow-Origin 反射 Origin。
		{
			Name:        "cors-misconfig",
			Description: "Access-Control-Allow-Origin 反射请求 Origin,允许任意源跨域访问,可能造成敏感数据泄露。",
			Severity:    string(types.SeverityMedium),
			Category:    "CORS",
			CheckField:  CheckFieldHeaders,
			Check:       checkCORSMisconfig,
		},
		// 15. CSRF token 缺失: 状态变更请求(POST/PUT/DELETE)无 CSRF token。
		{
			Name:        "csrf-token-missing",
			Description: "状态变更请求(POST/PUT/DELETE)的 body 或 cookie 中未发现 CSRF token,可能存在 CSRF 漏洞。",
			Severity:    string(types.SeverityMedium),
			Category:    "CSRF",
			CheckField:  CheckFieldRequest,
			Check:       checkCSRFTokenMissing,
		},
		// 16. 异常长的 Authorization 头(可能是基础认证或弱凭据)。
		{
			Name:        "basic-auth-over-http",
			Description: "HTTP(非 HTTPS) 请求使用 Basic 认证,凭据可能被嗅探。",
			Pattern:     regexp.MustCompile(`(?i)^Authorization:\s*Basic\s+[A-Za-z0-9+/=]+`),
			Severity:    string(types.SeverityMedium),
			Category:    "Creds",
			CheckField:  CheckFieldHeaders,
		},
		// 17. 内部 IP 泄露: 响应体含内网 IP(10.x/172.16-31.x/192.168.x)。
		{
			Name:        "internal-ip-leak",
			Description: "响应体包含内网 IP 地址,可能泄露网络拓扑。",
			Pattern:     regexp.MustCompile(`(?:^|[^\d.])(?:(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3})|(?:172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})|(?:192\.168\.\d{1,3}\.\d{1,3}))(?:[^\d.]|$)`),
			Severity:    string(types.SeverityLow),
			Category:    "InfoLeak",
			CheckField:  CheckFieldResponse,
		},
	}
}

// checkReflectedXSS 检查请求参数值是否在响应中反射且未 HTML 编码。
// 仅当参数值长度 >= 4 且响应中以原始形式出现时命中。
func checkReflectedXSS(tx *types.HTTPTransaction, params map[string]string) *types.Vulnerability {
	if len(tx.ResponseBody) == 0 {
		return nil
	}
	respBody := string(tx.ResponseBody)
	for name, val := range params {
		if len(val) < 4 {
			continue
		}
		// 跳过明显是哈希/UUID 等无意义值。
		if isLikelyHash(val) {
			continue
		}
		if strings.Contains(respBody, val) {
			return &types.Vulnerability{
				PluginName:  "reflected-xss",
				Severity:    string(types.SeverityHigh),
				Title:       "反射型 XSS",
				Description: "请求参数 " + name + " 的值在响应中以原始形式出现,未做 HTML 编码,可能存在反射型 XSS。",
				Evidence:    fmt.Sprintf("参数 %s=%q 在响应中反射", name, truncateForVuln(val, 80)),
				Request:     tx.Method + " " + tx.URL,
				Response:    truncateForVuln(respBody, 500),
				Remediation: "对所有用户可控输入做 HTML 上下文编码,使用安全模板引擎,启用 CSP。",
			}
		}
	}
	return nil
}

// checkCookieFlags 检查 Set-Cookie 头是否缺少 HttpOnly 或 Secure 属性。
func checkCookieFlags(tx *types.HTTPTransaction, _ map[string]string) *types.Vulnerability {
	if len(tx.ResponseHeaders) == 0 {
		return nil
	}
	var missing []string
	for k, v := range tx.ResponseHeaders {
		if !strings.EqualFold(k, "Set-Cookie") {
			continue
		}
		flags := strings.ToLower(v)
		if !strings.Contains(flags, "httponly") {
			missing = append(missing, v+" (missing HttpOnly)")
		}
		if !strings.Contains(flags, "secure") {
			missing = append(missing, v+" (missing Secure)")
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return &types.Vulnerability{
		PluginName:  "cookie-missing-flags",
		Severity:    string(types.SeverityMedium),
		Title:       "敏感 Cookie 缺少 HttpOnly/Secure 属性",
		Description: "Set-Cookie 响应头缺少 HttpOnly 或 Secure 属性,可能被脚本读取或在不安全信道传输。",
		Evidence:    "缺失属性的 Cookie: " + strings.Join(missing, "; "),
		Request:     tx.Method + " " + tx.URL,
		Response:    truncateForVuln(string(tx.ResponseBody), 500),
		Remediation: "为敏感 Cookie 设置 HttpOnly、Secure、SameSite 属性。",
	}
}

// checkPasswordOverHTTP 检查非 HTTPS 请求中是否含 password/passwd 字段。
func checkPasswordOverHTTP(tx *types.HTTPTransaction, params map[string]string) *types.Vulnerability {
	if strings.HasPrefix(strings.ToLower(tx.URL), "https://") {
		return nil
	}
	for name := range params {
		lower := strings.ToLower(name)
		if strings.Contains(lower, "password") || strings.Contains(lower, "passwd") ||
			strings.Contains(lower, "pwd") || strings.Contains(lower, "secret") {
			return &types.Vulnerability{
				PluginName:  "password-over-http",
				Severity:    string(types.SeverityHigh),
				Title:       "密码字段明文传输(非 HTTPS)",
				Description: "非 HTTPS 页面提交密码字段 " + name + ",密码可能被中间人嗅探。",
				Evidence:    fmt.Sprintf("URL=%s 含敏感字段 %s", tx.URL, name),
				Request:     tx.Method + " " + tx.URL,
				Response:    truncateForVuln(string(tx.ResponseBody), 200),
				Remediation: "登录表单与密码字段必须仅通过 HTTPS 传输,启用 HSTS。",
			}
		}
	}
	return nil
}

// checkUnauthorizedAccess 检查敏感接口在无认证头情况下返回 200。
func checkUnauthorizedAccess(tx *types.HTTPTransaction, params map[string]string) *types.Vulnerability {
	if tx.StatusCode != 200 {
		return nil
	}
	// 敏感路径特征。
	sensitivePattern := regexp.MustCompile(`(?i)/(?:admin|manage|console|dashboard|internal|api/(?:user|admin|config|setting)|/wp-admin|/phpmyadmin)`)
	if !sensitivePattern.MatchString(tx.URL) {
		return nil
	}
	// 无 Authorization 与 Cookie 头。
	authHeader := headerGet(tx.Headers, "Authorization")
	cookieHeader := headerGet(tx.Headers, "Cookie")
	if authHeader != "" || cookieHeader != "" {
		return nil
	}
	return &types.Vulnerability{
		PluginName:  "unauthorized-access",
		Severity:    string(types.SeverityHigh),
		Title:       "敏感接口未授权访问",
		Description: "敏感接口在无 Authorization/Cookie 头的情况下返回 200,可能存在未授权访问。",
		Evidence:    fmt.Sprintf("URL=%s 状态码=%d 无认证头", tx.URL, tx.StatusCode),
		Request:     tx.Method + " " + tx.URL,
		Response:    truncateForVuln(string(tx.ResponseBody), 500),
		Remediation: "对敏感接口强制鉴权,默认拒绝,按最小权限原则配置。",
	}
}

// checkOpenRedirect 检查 Location 响应头是否指向外部域。
func checkOpenRedirect(tx *types.HTTPTransaction, _ map[string]string) *types.Vulnerability {
	if tx.StatusCode < 300 || tx.StatusCode >= 400 {
		return nil
	}
	location := headerGet(tx.ResponseHeaders, "Location")
	if location == "" {
		return nil
	}
	// 解析请求与 Location 的 host。
	reqHost := hostFromURL(tx.URL)
	locHost := hostFromURL(location)
	if locHost == "" {
		// 相对路径或同源重定向,不报告。
		return nil
	}
	if reqHost != "" && strings.EqualFold(reqHost, locHost) {
		return nil
	}
	// 部分场景下 Location 是 //host/path 形式,需补全 scheme 判断。
	if strings.HasPrefix(location, "//") {
		return &types.Vulnerability{
			PluginName:  "open-redirect",
			Severity:    string(types.SeverityMedium),
			Title:       "开放重定向",
			Description: "响应 Location 头指向外部域,可能被钓鱼或 SSRF 利用。",
			Evidence:    fmt.Sprintf("请求 host=%s Location=%s", reqHost, location),
			Request:     tx.Method + " " + tx.URL,
			Response:    truncateForVuln(string(tx.ResponseBody), 200),
			Remediation: "重定向目标必须做白名单校验,禁止重定向到外部域。",
		}
	}
	return &types.Vulnerability{
		PluginName:  "open-redirect",
		Severity:    string(types.SeverityMedium),
		Title:       "开放重定向",
		Description: "响应 Location 头指向外部域,可能被钓鱼或 SSRF 利用。",
		Evidence:    fmt.Sprintf("请求 host=%s Location host=%s", reqHost, locHost),
		Request:     tx.Method + " " + tx.URL,
		Response:    truncateForVuln(string(tx.ResponseBody), 200),
		Remediation: "重定向目标必须做白名单校验,禁止重定向到外部域。",
	}
}

// checkCORSMisconfig 检查 ACAO 是否反射 Origin。
func checkCORSMisconfig(tx *types.HTTPTransaction, _ map[string]string) *types.Vulnerability {
	acao := headerGet(tx.ResponseHeaders, "Access-Control-Allow-Origin")
	if acao == "" || acao == "*" {
		// "*" 严格说也允许任意源,但需配合 credentials 才是高危;此处只在反射 Origin 时报告。
		return nil
	}
	origin := headerGet(tx.Headers, "Origin")
	if origin == "" {
		return nil
	}
	if strings.EqualFold(acao, origin) {
		return &types.Vulnerability{
			PluginName:  "cors-misconfig",
			Severity:    string(types.SeverityMedium),
			Title:       "CORS 错误配置(反射 Origin)",
			Description: "Access-Control-Allow-Origin 反射请求 Origin,允许任意源跨域访问,可能造成敏感数据泄露。",
			Evidence:    fmt.Sprintf("Origin=%s ACAO=%s", origin, acao),
			Request:     tx.Method + " " + tx.URL,
			Response:    truncateForVuln(string(tx.ResponseBody), 200),
			Remediation: "Access-Control-Allow-Origin 不要反射 Origin,使用静态白名单并配合 credentials 校验。",
		}
	}
	return nil
}

// checkCSRFTokenMissing 检查状态变更请求是否缺少 CSRF token。
func checkCSRFTokenMissing(tx *types.HTTPTransaction, params map[string]string) *types.Vulnerability {
	method := strings.ToUpper(tx.Method)
	if method != "POST" && method != "PUT" && method != "DELETE" && method != "PATCH" {
		return nil
	}
	// 排除 JSON API 场景(带 Authorization 头)。
	if headerGet(tx.Headers, "Authorization") != "" {
		return nil
	}
	// 检查 body 与 cookie 中是否含常见 CSRF token 字段名。
	csrfKeys := []string{"csrf", "csrftoken", "csrf_token", "_csrf", "token",
		"authenticity_token", "_token", "xsrf", "xsrf-token", "anticsrf"}
	cookieHeader := strings.ToLower(headerGet(tx.Headers, "Cookie"))
	for name := range params {
		lower := strings.ToLower(name)
		for _, k := range csrfKeys {
			if strings.Contains(lower, k) {
				return nil
			}
		}
	}
	// 检查 cookie 中是否含 CSRF token。
	for _, k := range csrfKeys {
		if strings.Contains(cookieHeader, k) {
			return nil
		}
	}
	// 检查自定义请求头(常见于 AJAX 场景)。
	for h := range tx.Headers {
		lower := strings.ToLower(h)
		if strings.Contains(lower, "x-csrf") || strings.Contains(lower, "x-xsrf") {
			return nil
		}
	}
	return &types.Vulnerability{
		PluginName:  "csrf-token-missing",
		Severity:    string(types.SeverityMedium),
		Title:       "CSRF token 缺失",
		Description: "状态变更请求(" + method + ")的 body、cookie 与自定义头中均未发现 CSRF token,可能存在 CSRF 漏洞。",
		Evidence:    fmt.Sprintf("URL=%s 方法=%s 无 CSRF token", tx.URL, method),
		Request:     tx.Method + " " + tx.URL,
		Response:    truncateForVuln(string(tx.ResponseBody), 200),
		Remediation: "为状态变更请求添加 CSRF token,验证 SameSite 与 Referer/Origin。",
	}
}

// hostFromURL 从 URL 中提取 host 部分(不含端口)。
// 解析失败或 URL 无 host 时返回空字符串。
func hostFromURL(rawURL string) string {
	// 简化处理:不引入 net/url 以避免循环依赖风险。
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return ""
	}
	// 去掉 scheme。
	if i := strings.Index(rawURL, "://"); i >= 0 {
		rawURL = rawURL[i+3:]
	}
	// 去掉 path/query/fragment。
	for _, sep := range []string{"/", "?", "#"} {
		if i := strings.Index(rawURL, sep); i >= 0 {
			rawURL = rawURL[:i]
		}
	}
	// 去掉 userinfo。
	if i := strings.Index(rawURL, "@"); i >= 0 {
		rawURL = rawURL[i+1:]
	}
	// 去掉 port。
	if i := strings.LastIndex(rawURL, ":"); i >= 0 {
		rawURL = rawURL[:i]
	}
	return strings.ToLower(strings.TrimSpace(rawURL))
}

// isLikelyHash 判断字符串是否疑似哈希/UUID 等无业务意义的值。
// 这类值在响应中反射也不构成 XSS 风险,跳过可减少误报。
func isLikelyHash(s string) bool {
	if len(s) < 8 {
		return false
	}
	// 全是十六进制字符且长度为 32/40/64(MD5/SHA1/SHA256)。
	if len(s) == 32 || len(s) == 40 || len(s) == 64 {
		for _, c := range s {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		return true
	}
	// UUID 形式。
	if strings.Contains(s, "-") && (len(s) == 36 || len(s) == 32+4) {
		hasDash := strings.Count(s, "-") == 4
		if hasDash {
			return true
		}
	}
	return false
}
