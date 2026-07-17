package controller

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"gosm/lib/config"
	"gosm/lib/core"
)

// ReportController 报告控制器，实现扫描报告的生成、预览、多格式导出，
// 支持 HTML、PDF、Excel、Word 四种格式，可自定义报告模板。
type ReportController struct {
	eng *core.Engine
	cfg *config.Config
}

// NewReportController 创建报告控制器
func NewReportController(eng *core.Engine, cfg *config.Config) *ReportController {
	return &ReportController{eng: eng, cfg: cfg}
}

// HandleListResults 列出漏洞结果
func (c *ReportController) HandleListResults(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := core.ResultFilter{
		TaskID:   q.Get("task_id"),
		Target:   q.Get("target"),
		Risk:     core.RiskLevel(q.Get("risk")),
		Category: q.Get("category"),
		Status:   core.ResultStatus(q.Get("status")),
		Keyword:  q.Get("keyword"),
		Limit:    parseInt(q.Get("limit"), 100),
		Offset:   parseInt(q.Get("offset"), 0),
	}
	results := c.eng.Results().List(filter)
	writeJSON(w, http.StatusOK, map[string]any{
		"results": results,
		"total":   len(results),
		"filter":  filter,
	})
}

// HandleGetResult 获取单个结果详情
func (c *ReportController) HandleGetResult(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing_id", "id is required")
		return
	}
	r2, ok := c.eng.Results().Get(id)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "result not found")
		return
	}
	writeJSON(w, http.StatusOK, r2)
}

// HandleResultStats 结果统计
func (c *ReportController) HandleResultStats(w http.ResponseWriter, r *http.Request) {
	stats := c.eng.Results().Stats()
	writeJSON(w, http.StatusOK, stats)
}

// HandleExport 导出报告
// 支持 html / json / csv 格式（PDF/Excel/Word 需要外部库，此处先实现基础格式）
func (c *ReportController) HandleExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "use POST")
		return
	}
	var req ExportRequest
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.Format == "" {
		req.Format = c.cfg.Report.DefaultFormat
	}

	filter := core.ResultFilter{
		TaskID:   req.TaskID,
		Target:   req.Target,
		Risk:     core.RiskLevel(req.Risk),
		Category: req.Category,
	}
	results := c.eng.Results().List(filter)
	if req.Limit > 0 && len(results) > req.Limit {
		results = results[:req.Limit]
	}

	report := c.buildReport(req, results)

	switch strings.ToLower(req.Format) {
	case "json":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="gosm-report-%s.json"`, report.ID))
		_ = json.NewEncoder(w).Encode(report)
	case "html":
		html := renderHTMLReport(report)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="gosm-report-%s.html"`, report.ID))
		_, _ = w.Write([]byte(html))
	case "csv":
		csv := renderCSVReport(results)
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="gosm-report-%s.csv"`, report.ID))
		_, _ = w.Write([]byte(csv))
	case "excel", "word", "pdf":
		// 高级格式需要专门库，此处返回 JSON 占位
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "format_not_implemented",
			"format":  req.Format,
			"report":  report,
			"message": fmt.Sprintf("%s format requires external library, please use html/json/csv", req.Format),
		})
	default:
		writeError(w, http.StatusBadRequest, "invalid_format", "unsupported format: "+req.Format)
	}
}

// ExportRequest 导出请求
type ExportRequest struct {
	Format   string `json:"format"`
	TaskID   string `json:"task_id"`
	Target   string `json:"target"`
	Risk     string `json:"risk"`
	Category string `json:"category"`
	Limit    int    `json:"limit"`
	Title    string `json:"title"`
	Author   string `json:"author"`
}

// Report 报告数据模型
type Report struct {
	ID         string
	Title      string
	Author     string
	GeneratedAt time.Time
	TaskID     string
	Stats      core.ResultStats
	Results    []*core.Result
	Summary    string
}

// buildReport 构建报告数据
func (c *ReportController) buildReport(req ExportRequest, results []*core.Result) *Report {
	stats := c.eng.Results().Stats()
	title := req.Title
	if title == "" {
		title = "Gosm 安全扫描报告"
	}
	summary := fmt.Sprintf("本次扫描共发现漏洞 %d 条，覆盖资产 %d 个。", stats.Total, stats.ByTarget)
	if v, ok := stats.ByRisk[core.RiskCritical]; ok && v > 0 {
		summary += fmt.Sprintf("其中严重风险 %d 条，建议立即处理。", v)
	}
	return &Report{
		ID:          fmt.Sprintf("report-%d", time.Now().Unix()),
		Title:       title,
		Author:      req.Author,
		GeneratedAt: time.Now(),
		TaskID:      req.TaskID,
		Stats:       stats,
		Results:     results,
		Summary:     summary,
	}
}

// renderHTMLReport 渲染 HTML 报告
func renderHTMLReport(r *Report) string {
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8">`)
	b.WriteString(`<title>` + r.Title + `</title>`)
	b.WriteString(`<style>
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;margin:40px;color:#333}
h1{color:#1a73e8;border-bottom:2px solid #1a73e8;padding-bottom:10px}
.meta{color:#666;margin-bottom:20px;font-size:14px}
.summary{background:#f5f5f5;padding:15px;border-radius:5px;margin:20px 0}
table{width:100%;border-collapse:collapse;margin:20px 0}
th,td{border:1px solid #ddd;padding:8px;text-align:left}
th{background:#f8f9fa}
.risk-critical{color:#d32f2f;font-weight:bold}
.risk-high{color:#f57c00;font-weight:bold}
.risk-medium{color:#fbc02d}
.risk-low{color:#689f38}
.risk-info{color:#888}
.evidence{background:#fafafa;padding:8px;margin:5px 0;border-left:3px solid #1a73e8;font-family:monospace;font-size:12px;white-space:pre-wrap}
</style></head><body>`)
	fmt.Fprintf(&b, `<h1>%s</h1>`, r.Title)
	fmt.Fprintf(&b, `<div class="meta">报告ID: %s<br>生成时间: %s<br>作者: %s</div>`,
		r.ID, r.GeneratedAt.Format("2006-01-02 15:04:05"), r.Author)
	fmt.Fprintf(&b, `<div class="summary">%s</div>`, r.Summary)

	// 风险分布
	b.WriteString(`<h2>风险分布</h2><table><tr><th>等级</th><th>数量</th></tr>`)
	for _, level := range []core.RiskLevel{core.RiskCritical, core.RiskHigh, core.RiskMedium, core.RiskLow, core.RiskInfo} {
		if v, ok := r.Stats.ByRisk[level]; ok {
			fmt.Fprintf(&b, `<tr><td class="risk-%s">%s</td><td>%d</td></tr>`, level, strings.ToUpper(string(level)), v)
		}
	}
	b.WriteString(`</table>`)

	// 漏洞列表
	b.WriteString(`<h2>漏洞详情</h2><table><tr><th>名称</th><th>风险</th><th>目标</th><th>类别</th><th>状态</th></tr>`)
	for _, v := range r.Results {
		fmt.Fprintf(&b, `<tr><td>%s</td><td class="risk-%s">%s</td><td>%s</td><td>%s</td><td>%s</td></tr>`,
			v.Name, v.Risk, strings.ToUpper(string(v.Risk)), v.Target, v.Category, v.Status)
	}
	b.WriteString(`</table>`)

	// 证据详情
	if len(r.Results) > 0 {
		b.WriteString(`<h2>验证证据</h2>`)
		for _, v := range r.Results {
			fmt.Fprintf(&b, `<h3>%s @ %s</h3>`, v.Name, v.Target)
			for _, e := range v.Evidence {
				fmt.Fprintf(&b, `<div class="evidence"><strong>%s</strong>\n%s</div>`, e.Title, e.Detail)
			}
			if v.Remediation.Summary != "" {
				fmt.Fprintf(&b, `<p><strong>修复建议:</strong> %s</p>`, v.Remediation.Summary)
			}
		}
	}

	b.WriteString(`</body></html>`)
	return b.String()
}

// renderCSVReport 渲染 CSV 报告
func renderCSVReport(results []*core.Result) string {
	var b strings.Builder
	b.WriteString("Name,Risk,Category,Target,URL,Status,CVE,CreatedAt\n")
	for _, v := range results {
		fmt.Fprintf(&b, "\"%s\",%s,%s,\"%s\",\"%s\",%s,%s,%s\n",
			escapeCSV(v.Name), v.Risk, v.Category, v.Target, v.URL, v.Status, v.CVE,
			v.CreatedAt.Format("2006-01-02 15:04:05"))
	}
	return b.String()
}

// escapeCSV CSV 字段转义
func escapeCSV(s string) string {
	return strings.ReplaceAll(s, "\"", "\"\"")
}
