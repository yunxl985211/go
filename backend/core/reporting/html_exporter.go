// html_exporter.go 实现报告的 HTML 导出能力。
//
// HTMLExporter 使用 html/template 严格转义所有用户可控字段(漏洞标题、
// 描述、证据、请求、响应、修复建议等),防止存储型 XSS。生成的 HTML
// 内联 CSS,无外部依赖,可独立打开;同时通过 prefers-color-scheme
// 媒体查询自动适配深色/浅色主题。
package reporting

import (
	"bytes"
	"fmt"
	"html/template"
	"sort"
	"strings"
	"time"

	"shadowless/backend/types"
)

// htmlReportTemplate 是 HTML 报告的模板字符串。
// 所有用户可控字段均通过 {{.Field}} 自动转义;时间字段统一格式化为
// RFC3339 本地时间字符串后再注入模板,避免 time.Time 直接渲染带来的
// 时区差异。漏洞列表按严重等级分组,统计信息按严重等级与分类分别渲染。
const htmlReportTemplate = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>无影漏洞扫描报告 - {{.ScanID}}</title>
<style>
  :root {
    --bg: #ffffff;
    --fg: #1f2328;
    --muted: #57606a;
    --border: #d0d7de;
    --card-bg: #f6f8fa;
    --accent: #0969da;
    --critical: #cf222e;
    --high: #bc4c00;
    --medium: #bf8700;
    --low: #1a7f37;
    --info: #0969da;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0d1117;
      --fg: #e6edf3;
      --muted: #8b949e;
      --border: #30363d;
      --card-bg: #161b22;
      --accent: #58a6ff;
      --critical: #f85149;
      --high: #db6d28;
      --medium: #d29922;
      --low: #3fb950;
      --info: #58a6ff;
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 24px;
    background: var(--bg);
    color: var(--fg);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC",
      "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
    font-size: 14px;
    line-height: 1.6;
  }
  h1 { font-size: 24px; margin: 0 0 8px 0; }
  h2 { font-size: 18px; margin: 24px 0 12px 0; padding-bottom: 6px; border-bottom: 1px solid var(--border); }
  h3 { font-size: 15px; margin: 16px 0 8px 0; }
  .meta { color: var(--muted); font-size: 12px; margin-bottom: 16px; }
  .summary {
    background: var(--card-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 16px;
    white-space: pre-wrap;
    word-break: break-word;
  }
  .stat-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
    gap: 12px;
    margin-top: 12px;
  }
  .stat-card {
    background: var(--card-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 12px;
    text-align: center;
  }
  .stat-card .num { font-size: 22px; font-weight: 600; }
  .stat-card .label { color: var(--muted); font-size: 12px; margin-top: 4px; }
  table {
    width: 100%;
    border-collapse: collapse;
    margin-top: 12px;
    font-size: 13px;
  }
  th, td {
    border: 1px solid var(--border);
    padding: 8px 10px;
    text-align: left;
    vertical-align: top;
    word-break: break-word;
  }
  th { background: var(--card-bg); font-weight: 600; }
  .sev { display: inline-block; padding: 2px 8px; border-radius: 10px; font-size: 12px; font-weight: 600; color: #fff; }
  .sev-critical { background: var(--critical); }
  .sev-high { background: var(--high); }
  .sev-medium { background: var(--medium); }
  .sev-low { background: var(--low); }
  .sev-info { background: var(--info); }
  .sev-unknown { background: var(--muted); }
  .vuln-block {
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 12px 14px;
    margin-bottom: 12px;
    background: var(--bg);
  }
  .vuln-block h3 { margin-top: 0; }
  .vuln-block pre {
    background: var(--card-bg);
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 8px;
    overflow-x: auto;
    font-size: 12px;
    white-space: pre-wrap;
    word-break: break-word;
  }
  .field-label { color: var(--muted); font-weight: 600; margin-right: 6px; }
  .footer { color: var(--muted); font-size: 12px; margin-top: 24px; text-align: center; }
  .empty { color: var(--muted); font-style: italic; }
</style>
</head>
<body>
<h1>无影漏洞扫描报告</h1>
<div class="meta">
  扫描任务 ID: {{.ScanID}}<br>
  生成时间: {{.GeneratedAtText}}
</div>

<h2>概览</h2>
<div class="summary">{{.Summary}}</div>

<h2>统计概览</h2>
<div class="stat-grid">
  <div class="stat-card"><div class="num">{{.TotalCount}}</div><div class="label">漏洞总数</div></div>
  <div class="stat-card"><div class="num sev sev-critical">{{.SeverityCount "critical"}}</div><div class="label">严重</div></div>
  <div class="stat-card"><div class="num sev sev-high">{{.SeverityCount "high"}}</div><div class="label">高危</div></div>
  <div class="stat-card"><div class="num sev sev-medium">{{.SeverityCount "medium"}}</div><div class="label">中危</div></div>
  <div class="stat-card"><div class="num sev sev-low">{{.SeverityCount "low"}}</div><div class="label">低危</div></div>
  <div class="stat-card"><div class="num sev sev-info">{{.SeverityCount "info"}}</div><div class="label">信息</div></div>
</div>

<h2>按分类统计</h2>
{{if .CategoryRows}}
<table>
  <thead><tr><th>分类</th><th>数量</th></tr></thead>
  <tbody>
  {{range .CategoryRows}}
    <tr><td>{{.Category}}</td><td>{{.Count}}</td></tr>
  {{end}}
  </tbody>
</table>
{{else}}
<p class="empty">暂无分类统计</p>
{{end}}

<h2>漏洞列表(按严重程度分组)</h2>
{{range .SeverityGroups}}
  <h3>{{.Label}} ({{.Count}})</h3>
  {{if .Vulns}}
    {{range .Vulns}}
    <div class="vuln-block">
      <h3>[{{.SeverityLabel}}] {{.Vuln.Title}}</h3>
      <p><span class="field-label">漏洞 ID:</span>{{.Vuln.ID}}</p>
      <p><span class="field-label">目标:</span>{{.Vuln.Target}}</p>
      <p><span class="field-label">插件:</span>{{.Vuln.PluginName}}</p>
      <p><span class="field-label">发现时间:</span>{{.DiscoveredAtText}}</p>
      <p><span class="field-label">描述:</span>{{.Vuln.Description}}</p>
      <p><span class="field-label">证据:</span></p>
      <pre>{{.Vuln.Evidence}}</pre>
      <p><span class="field-label">原始请求:</span></p>
      <pre>{{.Vuln.Request}}</pre>
      <p><span class="field-label">服务端响应:</span></p>
      <pre>{{.Vuln.Response}}</pre>
      <p><span class="field-label">修复建议:</span>{{.Vuln.Remediation}}</p>
    </div>
    {{end}}
  {{else}}
    <p class="empty">无该等级漏洞</p>
  {{end}}
{{end}}

<div class="footer">由无影漏洞扫描器生成 · {{.GeneratedAtText}}</div>
</body>
</html>`

// htmlVulnView 是漏洞在 HTML 模板中的视图,包装原始 Vulnerability
// 并提供预格式化的时间字符串与严重等级标签,避免模板内做复杂逻辑。
type htmlVulnView struct {
	Vuln              types.Vulnerability
	SeverityLabel     string
	DiscoveredAtText  string
}

// htmlCategoryRow 是分类统计表格中的一行。
type htmlCategoryRow struct {
	Category string
	Count    int
}

// htmlSeverityGroup 是按严重等级分组的漏洞集合。
type htmlSeverityGroup struct {
	Severity string
	Label    string
	Count    int
	Vulns    []htmlVulnView
}

// htmlReportData 是 HTML 模板的根视图,聚合所有渲染所需数据。
type htmlReportData struct {
	ScanID            string
	GeneratedAtText   string
	Summary           string
	TotalCount        int
	CategoryRows      []htmlCategoryRow
	SeverityGroups    []htmlSeverityGroup
	Stats             map[string]int
}

// SeverityCount 是模板辅助方法,返回指定严重等级的漏洞数。
// 严重等级自动转小写拼接 statsKeySeverityPrefix 后查询 Stats map。
func (d htmlReportData) SeverityCount(sev string) int {
	if d.Stats == nil {
		return 0
	}
	return d.Stats[statsKeySeverityPrefix+strings.ToLower(sev)]
}

// HTMLExporter 将 types.ReportData 渲染为完整的 HTML 报告字节流。
// 生成的 HTML 内联 CSS,无外部依赖,可独立打开;支持深色/浅色主题。
// 所有用户可控字段均通过 html/template 自动转义,防止存储型 XSS。
//
// HTMLExporter 无状态,可被并发调用 Export。
type HTMLExporter struct{}

// NewHTMLExporter 创建一个新的 HTMLExporter。
func NewHTMLExporter() *HTMLExporter {
	return &HTMLExporter{}
}

// Export 将 ReportData 渲染为 HTML 字节流。
// 渲染流程:
//  1. 调用 buildHTMLReportData 将 ReportData 转换为模板视图(含分类排序、
//     严重等级分组、时间格式化);
//  2. 使用 html/template 解析并执行模板,所有字段自动转义。
//
// 模板解析失败或执行失败时返回错误。
func (e *HTMLExporter) Export(data types.ReportData) ([]byte, error) {
	view := buildHTMLReportData(data)
	tmpl, err := template.New("report").Funcs(template.FuncMap{
		// 模板中已通过 .SeverityCount 方法调用,这里保留 FuncMap 以便扩展。
	}).Parse(htmlReportTemplate)
	if err != nil {
		return nil, fmt.Errorf("reporting: parse html template failed: %w", err)
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, view); err != nil {
		return nil, fmt.Errorf("reporting: execute html template failed: %w", err)
	}
	return buf.Bytes(), nil
}

// buildHTMLReportData 将 types.ReportData 转换为 HTML 模板视图。
// 转换包括:
//   - 时间字段格式化为 "2006-01-02 15:04:05" 本地时间字符串;
//   - 漏洞按严重等级(critical → high → medium → low → info → unknown)分组;
//   - 分类统计按数量降序、名称升序排列,便于阅读。
func buildHTMLReportData(data types.ReportData) htmlReportData {
	view := htmlReportData{
		ScanID:          data.ScanID,
		GeneratedAtText: formatTime(data.GeneratedAt),
		Summary:         data.Summary,
		TotalCount:      len(data.Vulnerabilities),
		Stats:           data.Stats,
		CategoryRows:    buildCategoryRows(data.Stats),
		SeverityGroups:  buildSeverityGroups(data.Vulnerabilities),
	}
	return view
}

// formatTime 将 time.Time 格式化为本地时间字符串。
// 零值返回 "未知",避免渲染为 "0001-01-01 00:00:00"。
func formatTime(t time.Time) string {
	if t.IsZero() {
		return "未知"
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

// buildCategoryRows 从 Stats map 中提取分类统计并按数量降序、
// 名称升序排列。空 Stats 返回 nil,模板会显示"暂无分类统计"。
func buildCategoryRows(stats map[string]int) []htmlCategoryRow {
	if len(stats) == 0 {
		return nil
	}
	var rows []htmlCategoryRow
	for k, v := range stats {
		if !strings.HasPrefix(k, statsKeyCategoryPrefix) {
			continue
		}
		cat := strings.TrimPrefix(k, statsKeyCategoryPrefix)
		if cat == "" {
			continue
		}
		rows = append(rows, htmlCategoryRow{Category: cat, Count: v})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Count != rows[j].Count {
			return rows[i].Count > rows[j].Count
		}
		return rows[i].Category < rows[j].Category
	})
	return rows
}

// severityOrder 定义严重等级在 HTML 报告中的展示顺序。
// 顺序与风险高低一致: critical → high → medium → low → info → unknown。
var severityOrder = []string{
	string(types.SeverityCritical),
	string(types.SeverityHigh),
	string(types.SeverityMedium),
	string(types.SeverityLow),
	string(types.SeverityInfo),
	"unknown",
}

// severityLabel 返回严重等级的中文标签,未知等级统一显示为"未知"。
func severityLabel(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case string(types.SeverityCritical):
		return "严重"
	case string(types.SeverityHigh):
		return "高危"
	case string(types.SeverityMedium):
		return "中危"
	case string(types.SeverityLow):
		return "低危"
	case string(types.SeverityInfo):
		return "信息"
	default:
		return "未知"
	}
}

// buildSeverityGroups 将漏洞列表按严重等级分组,顺序遵循 severityOrder。
// 每个分组包含该等级的漏洞视图列表(已格式化时间与等级标签)。
func buildSeverityGroups(vulns []types.Vulnerability) []htmlSeverityGroup {
	buckets := make(map[string][]htmlVulnView, len(severityOrder))
	for _, v := range vulns {
		sev := strings.ToLower(strings.TrimSpace(v.Severity))
		if sev == "" {
			sev = "unknown"
		}
		view := htmlVulnView{
			Vuln:             v,
			SeverityLabel:    severityLabel(sev),
			DiscoveredAtText: formatTime(v.DiscoveredAt),
		}
		buckets[sev] = append(buckets[sev], view)
	}
	groups := make([]htmlSeverityGroup, 0, len(severityOrder))
	for _, sev := range severityOrder {
		items := buckets[sev]
		groups = append(groups, htmlSeverityGroup{
			Severity: sev,
			Label:    severityLabel(sev),
			Count:    len(items),
			Vulns:    items,
		})
	}
	return groups
}
