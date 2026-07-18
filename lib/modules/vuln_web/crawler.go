// Package vuln_web 实现 GOSM Web 漏洞扫描模块。
//
// crawler.go 实现 Web 爬虫引擎：广度优先爬取，支持 URL 去重、参数提取、表单识别、
// 接口爬取，生成站点拓扑与参数字典；支持被动爬虫模式。
// 同时定义本包统一的 WebVulnerability 类型与 Detector 接口。
package vuln_web

import (
	"context"
	"net/url"
	"time"
)

// VulnType 表示 Web 漏洞类型。
type VulnType int

const (
	// VulnTypeSQLi 表示 SQL 注入漏洞。
	VulnTypeSQLi VulnType = iota
	// VulnTypeXSS 表示跨站脚本漏洞。
	VulnTypeXSS
	// VulnTypeCSRF 表示跨站请求伪造漏洞。
	VulnTypeCSRF
	// VulnTypeSSRF 表示服务端请求伪造漏洞。
	VulnTypeSSRF
	// VulnTypeFileUpload 表示文件上传漏洞。
	VulnTypeFileUpload
	// VulnTypeCmdInjection 表示命令/代码注入漏洞。
	VulnTypeCmdInjection
	// VulnTypeXXE 表示 XXE 注入漏洞。
	VulnTypeXXE
	// VulnTypeAPIAbuse 表示 API 安全漏洞。
	VulnTypeAPIAbuse
	// VulnTypeAuthBypass 表示未授权访问漏洞。
	VulnTypeAuthBypass
)

// VulnSeverity 表示 Web 漏洞严重程度。
type VulnSeverity int

const (
	// VulnSeverityInfo 表示信息级。
	VulnSeverityInfo VulnSeverity = iota
	// VulnSeverityLow 表示低危。
	VulnSeverityLow
	// VulnSeverityMedium 表示中危。
	VulnSeverityMedium
	// VulnSeverityHigh 表示高危。
	VulnSeverityHigh
	// VulnSeverityCritical 表示严重。
	VulnSeverityCritical
)

// WebVulnerability 表示检测到的一个 Web 漏洞实例。
// 本包所有 Detector 实现统一返回该类型以保持扫描结果格式一致。
type WebVulnerability struct {
	// Type 漏洞类型。
	Type VulnType
	// Severity 严重程度。
	Severity VulnSeverity
	// URL 受影响的 URL（含注入点参数）。
	URL string
	// Parameter 注入点参数名（如适用）。
	Parameter string
	// Method HTTP 方法（GET/POST/...）。
	Method string
	// Payload 命中的 Payload。
	Payload string
	// Evidence 验证证据（响应摘要、命中特征等）。
	Evidence string
	// Description 漏洞描述。
	Description string
	// Remedy 修复建议。
	Remedy string
}

// Detector 是 Web 漏洞检测器的统一接口。
// 本包所有具体检测器（SQL/XSS/CSRF/...）均实现该接口。
type Detector interface {
	// Detect 对目标执行漏洞检测，返回发现的漏洞列表。
	Detect(ctx context.Context) ([]WebVulnerability, error)
	// Name 返回检测器名称。
	Name() string
}

// CrawledPage 表示爬取到的单个页面信息。
type CrawledPage struct {
	// URL 页面完整 URL。
	URL string
	// StatusCode HTTP 响应状态码。
	StatusCode int
	// Title 页面标题（<title> 内容）。
	Title string
	// Forms 页面中识别到的表单列表。
	Forms []Form
	// Inputs 页面中识别到的参数列表（query/body 参数）。
	Inputs []Input
	// APIs 抓取到的 API 端点（如 /api/xxx）。
	APIs []string
	// Links 页面中的外链与内链。
	Links []string
	// Depth 在 BFS 中的层级深度。
	Depth int
}

// Form 表示页面中识别到的表单。
type Form struct {
	// Action 表单提交目标 URL。
	Action string
	// Method 表单提交方法（GET/POST）。
	Method string
	// Fields 表单字段列表。
	Fields []Input
	// HasCSRFToken 是否包含 CSRF Token 字段。
	HasCSRFToken bool
}

// Input 表示页面中的一个输入字段或 URL 参数。
type Input struct {
	// Name 参数名。
	Name string
	// Type 参数类型（text/password/hidden/...）。
	Type string
	// Value 参数默认值。
	Value string
	// In 来源（query/body/header/cookie）。
	In string
}

// Crawler Web 爬虫引擎，广度优先爬取目标站点。
type Crawler struct {
	// SeedURLs 爬取起点 URL 列表。
	SeedURLs []string
	// AllowedDomains 允许爬取的域名白名单（空表示同源限制）。
	AllowedDomains []string
	// MaxDepth 最大爬取深度。
	MaxDepth int
	// MaxPages 最大爬取页面数（防失控）。
	MaxPages int
	// PassiveMode 是否启用被动爬虫模式（仅记录不主动请求）。
	PassiveMode bool
	// Timeout 单次请求超时。
	Timeout time.Duration
	// Concurrency 并发爬取数。
	Concurrency int
	// visited 已爬取 URL 去重集合。
	visited map[string]bool
	// ctx 用于取消与超时控制。
	ctx context.Context
}

// NewCrawler 创建 Web 爬虫实例。
func NewCrawler(seeds []string) *Crawler {
	// TODO: 初始化 Crawler，设置默认 MaxDepth/MaxPages/Timeout
	return &Crawler{
		SeedURLs:     seeds,
		MaxDepth:     3,
		MaxPages:     200,
		Timeout:      10 * time.Second,
		Concurrency:  10,
		visited:      make(map[string]bool),
		ctx:          context.Background(),
	}
}

// Crawl 执行广度优先爬取，返回全部已爬取页面与站点拓扑。
func (c *Crawler) Crawl() ([]CrawledPage, error) {
	// TODO: BFS 遍历 SeedURLs，按 MaxDepth 限制展开
	// TODO: 使用 ants 协程池并发请求页面
	// TODO: 提取表单/参数/API/外链，写入 visited 去重
	// TODO: PassiveMode 下仅解析已有响应不主动请求
	return nil, nil
}

// extractForms 从 HTML 中提取所有表单与字段信息。
func (c *Crawler) extractForms(html string) []Form {
	// TODO: 使用 HTML 解析器遍历 <form> 与 <input> 节点
	// TODO: 识别 csrf_token / csrfmiddlewaretoken 字段
	_ = html
	return nil
}

// extractParams 从 URL 与 HTML 中提取参数到 Input 列表。
func (c *Crawler) extractParams(u *url.URL, html string) []Input {
	// TODO: 解析 URL.Query 作为 query 来源参数
	// TODO: 从 HTML 表单字段补充 body 来源参数
	_ = u
	_ = html
	return nil
}

// extractAPIs 从 HTML/JS 中提取 API 端点路径。
func (c *Crawler) extractAPIs(html string) []string {
	// TODO: 使用正则匹配 fetch/ajax/url 调用中的 /api/... 路径
	_ = html
	return nil
}

// isAllowedDomain 判断 URL 是否在允许的域名白名单内。
func (c *Crawler) isAllowedDomain(u *url.URL) bool {
	// TODO: 解析 URL.Host 与 AllowedDomains 匹配
	if len(c.AllowedDomains) == 0 {
		return true
	}
	for _, d := range c.AllowedDomains {
		if u.Hostname() == d {
			return true
		}
	}
	return false
}

// WithContext 注入 context 用于取消与超时控制。
func (c *Crawler) WithContext(ctx context.Context) *Crawler {
	// TODO: 替换内部 ctx 并返回 c
	if ctx == nil {
		return c
	}
	c.ctx = ctx
	return c
}

