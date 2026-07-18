// Package vulnweb 实现 Web 层面的漏洞扫描功能。
//
// 本文件 crawler.go 提供 Web 爬虫引擎，支持广度优先爬取、URL 去重、
// 参数提取、表单识别、接口爬取与被动爬虫模式。
package vulnweb

// CrawlResult 表示单条爬取结果。
type CrawlResult struct {
	// URL 表示爬取到的目标 URL。
	URL string
	// Method 表示 HTTP 请求方法（GET/POST 等）。
	Method string
	// Params 表示提取到的参数键值对。
	Params map[string]string
	// FormFields 表示识别到的表单字段列表。
	FormFields []string
	// Depth 表示该 URL 相对起始页的爬取深度。
	Depth int
	// Title 表示页面标题。
	Title string
}

// VulnFinding 表示单条 Web 漏洞发现结果，由各类 Web 漏洞检测器共用。
type VulnFinding struct {
	// Type 表示漏洞类型（如 sql_injection、xss、csrf）。
	Type string
	// URL 表示发现漏洞的目标 URL。
	URL string
	// Param 表示触发漏洞的参数名。
	Param string
	// Payload 表示触发漏洞的 Payload。
	Payload string
	// Severity 表示风险等级（critical/high/medium/low）。
	Severity string
	// Evidence 表示漏洞证据（如响应片段）。
	Evidence string
	// Description 表示漏洞描述。
	Description string
	// Remediation 表示修复建议。
	Remediation string
}

// Crawler 是 Web 爬虫引擎，对目标站点进行广度优先爬取并提取参数与表单。
type Crawler struct {
	// maxDepth 表示最大爬取深度。
	maxDepth int
	// visited 表示已访问 URL 集合，用于去重。
	visited map[string]bool
	// passive 表示是否启用被动爬虫模式。
	passive bool
}

// NewCrawler 创建并返回一个新的 Web 爬虫引擎实例。
func NewCrawler() *Crawler {
	return &Crawler{
		visited: make(map[string]bool),
	}
}

// Crawl 从指定起始 URL 开始广度优先爬取，最多爬取 maxDepth 层，返回爬取结果列表。
func (c *Crawler) Crawl(startURL string, maxDepth int) ([]CrawlResult, error) {
	// 骨架实现：返回空结果。
	c.maxDepth = maxDepth
	_ = startURL
	return nil, nil
}
