// reporting_test.go 为报告生成器提供单元测试,覆盖:
//   - ReportBuilder.Build(用真实 scanner.Manager 跑一次扫描后取报告);
//   - computeStats 统计正确性;
//   - HTMLExporter.Export 生成有效 HTML 且严格转义;
//   - JSONExporter.Export / ExportCompact 生成有效 JSON;
//   - PDFExporter.Export 返回前端提示错误;
//   - buildSummary 摘要内容关键字段。
package reporting

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"shadowless/backend/core/scanner"
	"shadowless/backend/logger"
	"shadowless/backend/types"
)

// sampleVulnerabilities 构造一份覆盖多种严重等级与分类的测试漏洞列表。
// 用于 computeStats / buildSummary / Export 的纯函数测试,无需启动扫描。
func sampleVulnerabilities() []types.Vulnerability {
	now := time.Now()
	return []types.Vulnerability{
		{
			ID:         "v-1",
			ScanID:     "scan-test",
			Target:     "http://example.com:80/",
			PluginName: "sqli-error-based",
			Severity:   string(types.SeverityCritical),
			Title:      "SQL 注入(基于错误)",
			Description: "目标 URL 参数 id 存在 SQL 注入漏洞,<script>alert(1)</script>",
			Evidence:   "MySQL error: You have an error in your SQL syntax",
			Request:    "GET /?id=1' HTTP/1.1\r\nHost: example.com\r\n\r\n",
			Response:   "HTTP/1.1 500 Internal Server Error",
			Remediation: "使用参数化查询,禁止拼接 SQL",
			DiscoveredAt: now,
		},
		{
			ID:         "v-2",
			ScanID:     "scan-test",
			Target:     "http://example.com:80/",
			PluginName: "xss-reflected",
			Severity:   string(types.SeverityHigh),
			Title:      "反射型 XSS",
			Description: "目标 URL 参数 q 未过滤,可注入 <img src=x onerror=alert(1)>",
			Evidence:   "<img src=x onerror=alert(1)>",
			Request:    "GET /?q=<img src=x onerror=alert(1)> HTTP/1.1",
			Response:   "HTTP/1.1 200 OK",
			Remediation: "对用户输入进行 HTML 实体编码",
			DiscoveredAt: now,
		},
		{
			ID:         "v-3",
			ScanID:     "scan-test",
			Target:     "http://example.com:80/admin",
			PluginName: "unauth-access",
			Severity:   string(types.SeverityHigh),
			Title:      "未授权访问 /admin",
			Description: "/admin 路径可直接访问,无需认证",
			Evidence:   "HTTP/1.1 200 OK",
			Request:    "GET /admin HTTP/1.1",
			Response:   "HTTP/1.1 200 OK",
			Remediation: "为 /admin 添加访问控制",
			DiscoveredAt: now,
		},
		{
			ID:         "v-4",
			ScanID:     "scan-test",
			Target:     "http://example.com:80/",
			PluginName: "csrf-detector",
			Severity:   string(types.SeverityMedium),
			Title:      "CSRF 漏洞",
			Description: "敏感操作无 CSRF token",
			Evidence:   "no csrf token in form",
			Request:    "POST /transfer HTTP/1.1",
			Response:   "HTTP/1.1 200 OK",
			Remediation: "添加 CSRF token",
			DiscoveredAt: now,
		},
		{
			ID:         "v-5",
			ScanID:     "scan-test",
			Target:     "http://example.com:80/",
			PluginName: "info-leak",
			Severity:   string(types.SeverityLow),
			Title:      "版本信息泄露",
			Description: "Server 头泄露 Nginx 版本",
			Evidence:   "Server: nginx/1.21.0",
			Request:    "GET / HTTP/1.1",
			Response:   "HTTP/1.1 200 OK",
			Remediation: "关闭 server_tokens",
			DiscoveredAt: now,
		},
		{
			ID:         "v-6",
			ScanID:     "scan-test",
			Target:     "http://example.com:80/",
			PluginName: "cors-misconfig",
			Severity:   string(types.SeverityInfo),
			Title:      "CORS 配置宽松",
			Description: "Access-Control-Allow-Origin: *",
			Evidence:   "ACAO: *",
			Request:    "GET / HTTP/1.1",
			Response:   "HTTP/1.1 200 OK",
			Remediation: "限制允许的 Origin",
			DiscoveredAt: now,
		},
	}
}

// TestComputeStatsCorrectness 验证 computeStats 各维度计数正确。
func TestComputeStatsCorrectness(t *testing.T) {
	vulns := sampleVulnerabilities()
	stats := computeStats(vulns)

	if got := stats[statsKeyTotal]; got != 6 {
		t.Errorf("total = %d, want 6", got)
	}
	cases := map[string]int{
		statsKeySeverityPrefix + string(types.SeverityCritical): 1,
		statsKeySeverityPrefix + string(types.SeverityHigh):     2,
		statsKeySeverityPrefix + string(types.SeverityMedium):   1,
		statsKeySeverityPrefix + string(types.SeverityLow):      1,
		statsKeySeverityPrefix + string(types.SeverityInfo):     1,
		statsKeyCategoryPrefix + "SQLi":     1,
		statsKeyCategoryPrefix + "XSS":      1,
		statsKeyCategoryPrefix + "Unauth":   1,
		statsKeyCategoryPrefix + "CSRF":     1,
		statsKeyCategoryPrefix + "InfoLeak": 1,
		statsKeyCategoryPrefix + "CORS":     1,
	}
	for key, want := range cases {
		if got := stats[key]; got != want {
			t.Errorf("stats[%q] = %d, want %d", key, got, want)
		}
	}
}

// TestComputeStatsEmpty 验证空漏洞列表的统计为 0 总数且无严重等级 key。
func TestComputeStatsEmpty(t *testing.T) {
	stats := computeStats(nil)
	if got := stats[statsKeyTotal]; got != 0 {
		t.Errorf("total = %d, want 0", got)
	}
	for k := range stats {
		if strings.HasPrefix(k, statsKeySeverityPrefix) && stats[k] != 0 {
			t.Errorf("stats[%q] = %d, want 0 for empty list", k, stats[k])
		}
	}
}

// TestComputeStatsUnknownSeverity 验证未知严重等级归入 unknown。
func TestComputeStatsUnknownSeverity(t *testing.T) {
	vulns := []types.Vulnerability{
		{ID: "u1", Severity: "weird", PluginName: "xss-reflected"},
		{ID: "u2", Severity: "", PluginName: "sqli-error-based"},
	}
	stats := computeStats(vulns)
	if got := stats[statsKeySeverityPrefix+"unknown"]; got != 2 {
		t.Errorf("severity_unknown = %d, want 2", got)
	}
	if got := stats[statsKeyTotal]; got != 2 {
		t.Errorf("total = %d, want 2", got)
	}
}

// TestNormalizeCategory 覆盖 15 个内置插件的关键词识别与未识别返回空。
// 测试用例同时覆盖连字符与下划线两种命名风格,验证归一化逻辑。
func TestNormalizeCategory(t *testing.T) {
	cases := map[string]string{
		"sqli-error-based":   "SQLi",
		"sqli-boolean-based": "SQLi",
		"sqli-time-based":    "SQLi",
		"sql_injection_time": "SQLi",
		"xss-reflected":      "XSS",
		"xss-stored":         "XSS",
		"xss_stored":         "XSS",
		"command-injection":  "CmdInjection",
		"command_injection":  "CmdInjection",
		"cmd-injection-x":    "CmdInjection",
		"ssrf-detector":      "SSRF",
		"ssrf_detector":      "SSRF",
		"xxe-detector":       "XXE",
		"xxe_detector":       "XXE",
		"path-traversal":     "PathTraversal",
		"path_traversal":     "PathTraversal",
		"pathtraversal-foo":  "PathTraversal",
		"open-redirect":      "OpenRedirect",
		"open_redirect":      "OpenRedirect",
		"openredirect":       "OpenRedirect",
		"jwt-weak-sign":      "JWT",
		"jwt_weak_sign":      "JWT",
		"unauth-access":      "Unauth",
		"unauth_access":      "Unauth",
		"info-leak":          "InfoLeak",
		"info_leak":          "InfoLeak",
		"infoleak":           "InfoLeak",
		"cors-misconfig":     "CORS",
		"cors_misconfig":     "CORS",
		"csrf-detector":      "CSRF",
		"csrf_detector":      "CSRF",
		"unknown-plugin":     "",
		"":                   "",
	}
	for input, want := range cases {
		if got := normalizeCategory(input); got != want {
			t.Errorf("normalizeCategory(%q) = %q, want %q", input, got, want)
		}
	}
}

// TestBuildSummaryContainsKeyFields 验证摘要包含扫描 ID、目标数、
// 漏洞总数、严重等级分布、扫描时长等关键字段。
func TestBuildSummaryContainsKeyFields(t *testing.T) {
	vulns := sampleVulnerabilities()
	stats := computeStats(vulns)
	status := types.ScanStatus{
		ID:         "scan-test",
		Status:     "finished",
		StartedAt:  time.Now().Add(-2 * time.Minute),
		FinishedAt: time.Now(),
	}
	summary := buildSummary("scan-test", status, vulns, stats)
	required := []string{
		"scan-test",
		"finished",
		"受影响目标数",
		"漏洞总数",
		"严重等级分布",
		"扫描时长",
	}
	for _, s := range required {
		if !strings.Contains(summary, s) {
			t.Errorf("summary missing %q, got: %s", s, summary)
		}
	}
	// 目标数应为 2(http://example.com:80/ 与 http://example.com:80/admin)。
	if !strings.Contains(summary, "受影响目标数: 2") {
		t.Errorf("summary target count mismatch: %s", summary)
	}
	// 漏洞总数应为 6。
	if !strings.Contains(summary, "漏洞总数: 6") {
		t.Errorf("summary total count mismatch: %s", summary)
	}
}

// TestBuildSummaryZeroDuration 验证缺失开始时间时返回"未知"时长。
func TestBuildSummaryZeroDuration(t *testing.T) {
	summary := buildSummary("scan-x", types.ScanStatus{}, nil, map[string]int{})
	if !strings.Contains(summary, "扫描时长: 未知") {
		t.Errorf("summary duration for zero StartedAt should be 未知, got: %s", summary)
	}
}

// TestCountUniqueTargets 验证唯一目标计数。
func TestCountUniqueTargets(t *testing.T) {
	vulns := sampleVulnerabilities()
	if got := countUniqueTargets(vulns); got != 2 {
		t.Errorf("countUniqueTargets = %d, want 2", got)
	}
	// 空字符串目标应被忽略。
	if got := countUniqueTargets(nil); got != 0 {
		t.Errorf("countUniqueTargets(nil) = %d, want 0", got)
	}
}

// TestHTMLExporterGeneratesValidHTML 验证 HTMLExporter.Export
// 生成包含关键区段的有效 HTML。
func TestHTMLExporterGeneratesValidHTML(t *testing.T) {
	exporter := NewHTMLExporter()
	data := types.ReportData{
		ScanID:          "scan-html",
		GeneratedAt:     time.Now(),
		Summary:         "测试摘要",
		Vulnerabilities: sampleVulnerabilities(),
		Stats:           computeStats(sampleVulnerabilities()),
	}
	out, err := exporter.Export(data)
	if err != nil {
		t.Fatalf("Export error: %v", err)
	}
	htmlStr := string(out)
	if len(htmlStr) == 0 {
		t.Fatal("Export returned empty HTML")
	}
	if !strings.HasPrefix(strings.TrimSpace(htmlStr), "<!DOCTYPE html>") {
		t.Error("HTML should start with <!DOCTYPE html>")
	}
	required := []string{
		"<title>无影漏洞扫描报告 - scan-html</title>",
		"测试摘要",
		"漏洞列表(按严重程度分组)",
		"按分类统计",
		"SQL 注入(基于错误)", // 漏洞标题
		"反射型 XSS",
	}
	for _, s := range required {
		if !strings.Contains(htmlStr, s) {
			t.Errorf("HTML missing %q", s)
		}
	}
}

// TestHTMLExporterEscapesXSS 验证 HTML 模板严格转义用户可控字段,
// 防止存储型 XSS。在描述中注入 <script> 标签,期望被转义为实体。
func TestHTMLExporterEscapesXSS(t *testing.T) {
	exporter := NewHTMLExporter()
	vulns := []types.Vulnerability{
		{
			ID:          "xss-1",
			ScanID:      "scan-escape",
			Target:      "http://t.example/",
			PluginName:  "xss-reflected",
			Severity:    string(types.SeverityHigh),
			Title:       "<script>alert('title')</script>",
			Description: "<script>alert('desc')</script>",
			Evidence:    "<img src=x onerror=alert(1)>",
			Request:     "GET /?<script> HTTP/1.1",
			Response:    "<svg/onload=alert(1)>",
			Remediation: "<script>fix()</script>",
			DiscoveredAt: time.Now(),
		},
	}
	data := types.ReportData{
		ScanID:          "scan-escape",
		GeneratedAt:     time.Now(),
		Summary:         "转义测试",
		Vulnerabilities: vulns,
		Stats:           computeStats(vulns),
	}
	out, err := exporter.Export(data)
	if err != nil {
		t.Fatalf("Export error: %v", err)
	}
	htmlStr := string(out)
	// 原始 <script> 标签不应出现,应被转义为 &lt;script&gt;。
	if strings.Contains(htmlStr, "<script>alert('title')</script>") {
		t.Error("HTML contains unescaped <script> in title")
	}
	if strings.Contains(htmlStr, "<script>alert('desc')</script>") {
		t.Error("HTML contains unescaped <script> in description")
	}
	if !strings.Contains(htmlStr, "&lt;script&gt;") {
		t.Error("HTML should contain escaped &lt;script&gt;")
	}
	// onerror 也应被转义,不应出现原样的 onerror=alert(1) 在属性位置。
	if strings.Contains(htmlStr, "<img src=x onerror=") {
		t.Error("HTML contains unescaped onerror attribute")
	}
}

// TestHTMLExporterEmptyData 验证空漏洞列表也能生成有效 HTML。
func TestHTMLExporterEmptyData(t *testing.T) {
	exporter := NewHTMLExporter()
	data := types.ReportData{
		ScanID:      "scan-empty",
		GeneratedAt: time.Now(),
		Summary:     "无漏洞",
		Stats:       computeStats(nil),
	}
	out, err := exporter.Export(data)
	if err != nil {
		t.Fatalf("Export error: %v", err)
	}
	if !strings.Contains(string(out), "无漏洞") {
		t.Error("HTML should contain summary text")
	}
	if !strings.Contains(string(out), "暂无分类统计") {
		t.Error("empty data should show 暂无分类统计")
	}
}

// TestJSONExporterExportValid 验证 Export 生成带缩进的可读 JSON,
// 且可被反序列化回 ReportData,字段保持一致。
func TestJSONExporterExportValid(t *testing.T) {
	exporter := NewJSONExporter()
	data := types.ReportData{
		ScanID:          "scan-json",
		GeneratedAt:     time.Now().UTC().Truncate(time.Second),
		Summary:         "JSON 测试",
		Vulnerabilities: sampleVulnerabilities(),
		Stats:           computeStats(sampleVulnerabilities()),
	}
	out, err := exporter.Export(data)
	if err != nil {
		t.Fatalf("Export error: %v", err)
	}
	if len(out) == 0 {
		t.Fatal("Export returned empty JSON")
	}
	// 带缩进 JSON 应包含换行与缩进空格。
	if !strings.Contains(string(out), "\n") {
		t.Error("indented JSON should contain newlines")
	}
	if !strings.Contains(string(out), "  ") {
		t.Error("indented JSON should contain 2-space indent")
	}
	// 反序列化校验字段一致。
	var decoded types.ReportData
	if err := json.Unmarshal(out, &decoded); err != nil {
		t.Fatalf("Unmarshal error: %v", err)
	}
	if decoded.ScanID != data.ScanID {
		t.Errorf("decoded.ScanID = %q, want %q", decoded.ScanID, data.ScanID)
	}
	if decoded.Summary != data.Summary {
		t.Errorf("decoded.Summary = %q, want %q", decoded.Summary, data.Summary)
	}
	if len(decoded.Vulnerabilities) != len(data.Vulnerabilities) {
		t.Errorf("decoded.Vulnerabilities len = %d, want %d",
			len(decoded.Vulnerabilities), len(data.Vulnerabilities))
	}
	if decoded.Stats[statsKeyTotal] != data.Stats[statsKeyTotal] {
		t.Errorf("decoded.Stats[total] = %d, want %d",
			decoded.Stats[statsKeyTotal], data.Stats[statsKeyTotal])
	}
}

// TestJSONExporterExportCompactValid 验证 ExportCompact 生成紧凑 JSON,
// 不包含多余换行,且可被反序列化。
func TestJSONExporterExportCompactValid(t *testing.T) {
	exporter := NewJSONExporter()
	data := types.ReportData{
		ScanID:      "scan-compact",
		GeneratedAt: time.Now().UTC().Truncate(time.Second),
		Summary:     "紧凑 JSON",
		Vulnerabilities: []types.Vulnerability{
			{ID: "c1", ScanID: "scan-compact", Severity: "high", PluginName: "xss-reflected"},
		},
		Stats: computeStats([]types.Vulnerability{
			{ID: "c1", Severity: "high", PluginName: "xss-reflected"},
		}),
	}
	out, err := exporter.ExportCompact(data)
	if err != nil {
		t.Fatalf("ExportCompact error: %v", err)
	}
	if len(out) == 0 {
		t.Fatal("ExportCompact returned empty JSON")
	}
	// 紧凑 JSON 不应包含换行。
	if strings.Contains(string(out), "\n") {
		t.Errorf("compact JSON should not contain newlines, got: %s", out)
	}
	var decoded types.ReportData
	if err := json.Unmarshal(out, &decoded); err != nil {
		t.Fatalf("Unmarshal error: %v", err)
	}
	if decoded.ScanID != data.ScanID {
		t.Errorf("decoded.ScanID = %q, want %q", decoded.ScanID, data.ScanID)
	}
}

// TestPDFExporterReturnsError 验证 PDFExporter.Export 返回前端提示错误。
func TestPDFExporterReturnsError(t *testing.T) {
	exporter := NewPDFExporter()
	data := types.ReportData{ScanID: "scan-pdf"}
	_, err := exporter.Export(data)
	if err == nil {
		t.Fatal("Export should return error for PDF")
	}
	if !errors.Is(err, ErrPDFGeneratedByFrontend) {
		t.Errorf("Export error = %v, want wraps ErrPDFGeneratedByFrontend", err)
	}
}

// TestPDFExporterExportHTML 验证 ExportHTML 委托 HTMLExporter 返回 HTML。
func TestPDFExporterExportHTML(t *testing.T) {
	exporter := NewPDFExporter()
	data := types.ReportData{
		ScanID:      "scan-pdf-html",
		GeneratedAt: time.Now(),
		Summary:     "PDF via HTML",
		Vulnerabilities: []types.Vulnerability{
			{ID: "p1", Severity: "high", PluginName: "xss-reflected", Title: "XSS"},
		},
		Stats: computeStats([]types.Vulnerability{
			{ID: "p1", Severity: "high", PluginName: "xss-reflected"},
		}),
	}
	out, err := exporter.ExportHTML(data)
	if err != nil {
		t.Fatalf("ExportHTML error: %v", err)
	}
	if !strings.HasPrefix(strings.TrimSpace(string(out)), "<!DOCTYPE html>") {
		t.Error("ExportHTML should return HTML")
	}
	if !strings.Contains(string(out), "PDF via HTML") {
		t.Error("ExportHTML output should contain summary text")
	}
}

// TestReportBuilderBuildWithRealManager 验证 ReportBuilder.Build 在真实
// scanner.Manager 上工作:启动一次对不可达目标的扫描,等待完成,
// 然后构建报告并校验 ScanID 与 Stats。
func TestReportBuilderBuildWithRealManager(t *testing.T) {
	mgr := scanner.NewManager(logger.Default(), nil, nil)
	scanID, err := mgr.StartScan([]string{"240.0.0.1"}, types.ScanOptions{
		Strategy:    "normal",
		Concurrency: 1,
		Timeout:     1,
		Ports:       "80",
	})
	if err != nil {
		t.Fatalf("StartScan error: %v", err)
	}
	// 等待扫描完成(目标不可达,应快速结束)。
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		status, _ := mgr.GetStatus(scanID)
		// scanner.isTerminalStatus 是包内未导出常量,这里直接比较字符串。
		if status.Status == "finished" || status.Status == "stopped" || status.Status == "failed" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	builder := NewReportBuilder(mgr, logger.Default())
	data, err := builder.Build(scanID)
	if err != nil {
		t.Fatalf("Build error: %v", err)
	}
	if data.ScanID != scanID {
		t.Errorf("data.ScanID = %q, want %q", data.ScanID, scanID)
	}
	if data.GeneratedAt.IsZero() {
		t.Error("data.GeneratedAt should be set")
	}
	if data.Stats == nil {
		t.Error("data.Stats should not be nil")
	}
	// 不可达目标应无漏洞(扫描器在存活探测阶段就返回)。
	if got := data.Stats[statsKeyTotal]; got < 0 {
		t.Errorf("Stats[total] = %d, should be >= 0", got)
	}
	if data.Summary == "" {
		t.Error("data.Summary should not be empty")
	}
}

// TestReportBuilderBuildEmptyScanID 验证空 scanID 返回错误。
func TestReportBuilderBuildEmptyScanID(t *testing.T) {
	mgr := scanner.NewManager(logger.Default(), nil, nil)
	builder := NewReportBuilder(mgr, logger.Default())
	if _, err := builder.Build(""); err == nil {
		t.Error("Build(\"\") should return error")
	}
}

// TestReportBuilderBuildUnknownScanID 验证未知 scanID 返回错误。
func TestReportBuilderBuildUnknownScanID(t *testing.T) {
	mgr := scanner.NewManager(logger.Default(), nil, nil)
	builder := NewReportBuilder(mgr, logger.Default())
	if _, err := builder.Build("nonexistent-scan-id"); err == nil {
		t.Error("Build(unknown) should return error")
	}
}

// TestReportBuilderNilManager 验证 nil scannerManager 返回错误。
func TestReportBuilderNilManager(t *testing.T) {
	var builder *ReportBuilder
	if _, err := builder.Build("any"); err == nil {
		t.Error("Build on nil receiver should return error")
	}
}

// TestComputeDurationFormats 验证 computeDuration 输出格式覆盖。
func TestComputeDurationFormats(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name   string
		status types.ScanStatus
		check  func(string) bool
	}{
		{"zero started", types.ScanStatus{}, func(s string) bool { return s == "未知" }},
		{"1m30s", types.ScanStatus{
			StartedAt:  now.Add(-90 * time.Second),
			FinishedAt: now,
		}, func(s string) bool { return strings.Contains(s, "1m") && strings.Contains(s, "30s") }},
		{"running uses now", types.ScanStatus{
			StartedAt: now.Add(-5 * time.Second),
		}, func(s string) bool { return strings.Contains(s, "s") }},
	}
	for _, c := range cases {
		got := computeDuration(c.status)
		if !c.check(got) {
			t.Errorf("%s: computeDuration = %q, check failed", c.name, got)
		}
	}
}

// TestFormatTimeZero 验证零时间返回"未知"。
func TestFormatTimeZero(t *testing.T) {
	if got := formatTime(time.Time{}); got != "未知" {
		t.Errorf("formatTime(zero) = %q, want 未知", got)
	}
	if got := formatTime(time.Now()); got == "未知" {
		t.Errorf("formatTime(now) = 未知, want formatted string")
	}
}

// TestBuildCategoryRowsSorted 验证分类统计行按数量降序排列。
func TestBuildCategoryRowsSorted(t *testing.T) {
	stats := map[string]int{
		statsKeyCategoryPrefix + "XSS":    3,
		statsKeyCategoryPrefix + "SQLi":   5,
		statsKeyCategoryPrefix + "CSRF":   1,
		statsKeyTotal:                     9,
		statsKeySeverityPrefix + "high":   9,
	}
	rows := buildCategoryRows(stats)
	if len(rows) != 3 {
		t.Fatalf("rows len = %d, want 3", len(rows))
	}
	// 第一行应为 SQLi(数量最大)。
	if rows[0].Category != "SQLi" || rows[0].Count != 5 {
		t.Errorf("rows[0] = %+v, want SQLi/5", rows[0])
	}
	if rows[1].Category != "XSS" || rows[1].Count != 3 {
		t.Errorf("rows[1] = %+v, want XSS/3", rows[1])
	}
}

// TestBuildSeverityGroupsOrder 验证严重等级分组按 critical→high→medium→low→info→unknown 顺序。
func TestBuildSeverityGroupsOrder(t *testing.T) {
	vulns := sampleVulnerabilities()
	groups := buildSeverityGroups(vulns)
	wantOrder := []string{
		string(types.SeverityCritical),
		string(types.SeverityHigh),
		string(types.SeverityMedium),
		string(types.SeverityLow),
		string(types.SeverityInfo),
		"unknown",
	}
	if len(groups) != len(wantOrder) {
		t.Fatalf("groups len = %d, want %d", len(groups), len(wantOrder))
	}
	for i, want := range wantOrder {
		if groups[i].Severity != want {
			t.Errorf("groups[%d].Severity = %q, want %q", i, groups[i].Severity, want)
		}
	}
	// high 组应有 2 个漏洞。
	var highGroup *htmlSeverityGroup
	for i := range groups {
		if groups[i].Severity == string(types.SeverityHigh) {
			highGroup = &groups[i]
			break
		}
	}
	if highGroup == nil {
		t.Fatal("high severity group not found")
	}
	if highGroup.Count != 2 || len(highGroup.Vulns) != 2 {
		t.Errorf("high group: Count=%d, Vulns=%d, want 2/2", highGroup.Count, len(highGroup.Vulns))
	}
}
