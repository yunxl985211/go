// Package reporting 实现无影漏洞扫描器的报告生成与导出能力。
//
// 报告生成分为两阶段:
//   - ReportBuilder 从 scanner.Manager 获取扫描结果并组装为
//     types.ReportData(含 Stats 统计与 Summary 文本摘要);
//   - HTMLExporter / JSONExporter / PDFExporter 将 ReportData
//     渲染为具体格式的报告字节流。
//
// 所有导出器均为无状态结构体,可被并发调用。
// 严禁使用 log.Printf,所有日志均通过 logger.Hub 输出。
package reporting

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"shadowless/backend/core/scanner"
	"shadowless/backend/logger"
	"shadowless/backend/types"
)

// Stats 键前缀,用于在 types.ReportData.Stats (map[string]int) 中
// 平铺存放多维度统计。前端可直接按 key 读取,无需嵌套结构。
const (
	// statsKeyTotal 总漏洞数。
	statsKeyTotal = "total"
	// statsKeySeverityPrefix 严重等级前缀,与 Severity 后缀拼接,
	// 如 "severity_critical"、"severity_high"。
	statsKeySeverityPrefix = "severity_"
	// statsKeyCategoryPrefix 漏洞分类前缀,与 Plugin.Category() 拼接,
	// 如 "category_SQLi"、"category_XSS"。
	statsKeyCategoryPrefix = "category_"
)

// ReportBuilder 是报告数据组装器,从 scanner.Manager 获取指定扫描任务
// 的状态与结果,计算多维度统计并生成摘要文本,产出 types.ReportData。
//
// ReportBuilder 自身无状态(除依赖引用),可被并发调用 Build。
type ReportBuilder struct {
	scannerManager *scanner.Manager
	logger         *logger.Hub
}

// NewReportBuilder 创建一个新的 ReportBuilder。
// scannerManager 必须非 nil;log 为 nil 时使用 logger.Default()。
func NewReportBuilder(scannerManager *scanner.Manager, log *logger.Hub) *ReportBuilder {
	if log == nil {
		log = logger.Default()
	}
	return &ReportBuilder{
		scannerManager: scannerManager,
		logger:         log,
	}
}

// Build 根据扫描任务 ID 组装报告数据。
// 流程:
//  1. 通过 scanner.Manager.GetStatus 获取扫描状态(含开始/结束时间);
//  2. 通过 scanner.Manager.GetResults 获取漏洞列表副本;
//  3. 调用 computeStats 计算总数量、按严重等级、按分类的多维度统计;
//  4. 调用 buildSummary 生成一段文本摘要。
//
// scanID 不存在或 scannerManager 未初始化时返回错误。
func (b *ReportBuilder) Build(scanID string) (types.ReportData, error) {
	if b == nil || b.scannerManager == nil {
		return types.ReportData{}, errors.New("reporting: scanner manager not initialized")
	}
	if scanID == "" {
		return types.ReportData{}, errors.New("reporting: empty scan id")
	}
	status, err := b.scannerManager.GetStatus(scanID)
	if err != nil {
		return types.ReportData{}, fmt.Errorf("reporting: get scan status failed: %w", err)
	}
	vulns, err := b.scannerManager.GetResults(scanID)
	if err != nil {
		return types.ReportData{}, fmt.Errorf("reporting: get scan results failed: %w", err)
	}
	stats := computeStats(vulns)
	summary := buildSummary(scanID, status, vulns, stats)
	data := types.ReportData{
		ScanID:          scanID,
		GeneratedAt:     time.Now(),
		Summary:         summary,
		Vulnerabilities: vulns,
		Stats:           stats,
	}
	if b.logger != nil {
		b.logger.Info("reporting.builder",
			fmt.Sprintf("已生成扫描 %s 的报告数据: %d 个漏洞", scanID, len(vulns)))
	}
	return data, nil
}

// computeStats 计算漏洞的多维度统计,返回平铺的 map[string]int。
// 包含以下键:
//   - "total": 漏洞总数;
//   - "severity_critical" / "severity_high" / "severity_medium" /
//     "severity_low" / "severity_info": 各严重等级数量;
//   - "category_<Plugin.Category()>": 各漏洞分类数量(如 "category_SQLi")。
//
// 未知严重等级统一计入 "severity_unknown"。
// 未知分类(空字符串)计入 "category_Unknown"。
func computeStats(vulns []types.Vulnerability) map[string]int {
	stats := make(map[string]int, 16+len(vulns)/4)
	stats[statsKeyTotal] = len(vulns)
	for _, v := range vulns {
		// 严重等级统计: 转小写后再匹配,以兼容插件返回的大小写差异。
		sev := strings.ToLower(strings.TrimSpace(v.Severity))
		key := statsKeySeverityPrefix + sev
		switch sev {
		case string(types.SeverityCritical), string(types.SeverityHigh),
			string(types.SeverityMedium), string(types.SeverityLow),
			string(types.SeverityInfo):
			// 已为合法值,直接使用拼接 key。
		case "":
			key = statsKeySeverityPrefix + "unknown"
		default:
			// 未知严重等级统一归入 unknown。
			key = statsKeySeverityPrefix + "unknown"
		}
		stats[key]++

		// 分类统计: 优先使用 PluginName 推断,失败则归入 Unknown。
		// 注意: Vulnerability 结构体本身不含 Category 字段,
		// 这里以 PluginName 作为弱标识,仅用于统计计数;前端
		// 仍可在漏洞列表中通过 PluginName 显示来源。
		cat := normalizeCategory(v.PluginName)
		if cat == "" {
			cat = "Unknown"
		}
		stats[statsKeyCategoryPrefix+cat]++
	}
	return stats
}

// normalizeCategory 根据插件名推断漏洞分类。
// 由于 types.Vulnerability 不直接包含 Category 字段,
// 此处通过插件名做启发式匹配,覆盖 15 个内置插件的关键词。
// 匹配前先将连字符与下划线统一去除,以兼容 "info-leak" 与
// "info_leak" 等命名风格差异。
// 无法识别时返回空字符串,由调用方归入 Unknown。
func normalizeCategory(pluginName string) string {
	raw := strings.ToLower(strings.TrimSpace(pluginName))
	if raw == "" {
		return ""
	}
	// 去除连字符与下划线,使 "info-leak" / "info_leak" / "infoleak" 等价。
	name := strings.NewReplacer("-", "", "_", "").Replace(raw)
	// 关键词 → 分类映射,顺序与 scanner.Plugin 接口实现保持一致。
	// 关键词均为去除分隔符后的小写形式。
	keywordMap := []struct {
		keyword  string
		category string
	}{
		{"sqli", "SQLi"},
		{"sqlinjection", "SQLi"},
		{"xss", "XSS"},
		{"cmdinjection", "CmdInjection"},
		{"commandinjection", "CmdInjection"},
		{"ssrf", "SSRF"},
		{"xxe", "XXE"},
		{"pathtraversal", "PathTraversal"},
		{"openredirect", "OpenRedirect"},
		{"jwt", "JWT"},
		{"unauth", "Unauth"},
		{"infoleak", "InfoLeak"},
		{"cors", "CORS"},
		{"csrf", "CSRF"},
	}
	for _, m := range keywordMap {
		if strings.Contains(name, m.keyword) {
			return m.category
		}
	}
	return ""
}

// buildSummary 生成一段文本摘要,概述扫描情况。
// 摘要包含: 扫描 ID、目标数、漏洞总数、严重等级分布、扫描时长。
// 目标数由漏洞列表中的唯一 Target 字段推断;若漏洞为空则目标数为 0。
func buildSummary(scanID string, status types.ScanStatus, vulns []types.Vulnerability, stats map[string]int) string {
	targetCount := countUniqueTargets(vulns)
	duration := computeDuration(status)
	var sb strings.Builder
	sb.WriteString("无影漏洞扫描报告\n")
	sb.WriteString(fmt.Sprintf("扫描任务 ID: %s\n", scanID))
	sb.WriteString(fmt.Sprintf("任务状态: %s\n", status.Status))
	sb.WriteString(fmt.Sprintf("受影响目标数: %d\n", targetCount))
	sb.WriteString(fmt.Sprintf("漏洞总数: %d\n", len(vulns)))
	sb.WriteString("严重等级分布: ")
	sb.WriteString(fmt.Sprintf("严重 %d, 高危 %d, 中危 %d, 低危 %d, 信息 %d",
		stats[statsKeySeverityPrefix+string(types.SeverityCritical)],
		stats[statsKeySeverityPrefix+string(types.SeverityHigh)],
		stats[statsKeySeverityPrefix+string(types.SeverityMedium)],
		stats[statsKeySeverityPrefix+string(types.SeverityLow)],
		stats[statsKeySeverityPrefix+string(types.SeverityInfo)],
	))
	sb.WriteString("\n")
	sb.WriteString(fmt.Sprintf("扫描时长: %s", duration))
	return sb.String()
}

// countUniqueTargets 统计漏洞列表中唯一 Target 字段的数量。
// 用于摘要中"受影响目标数"的展示,因为 scanner.Manager 不直接暴露
// 原始目标列表,只能从漏洞记录反推。
func countUniqueTargets(vulns []types.Vulnerability) int {
	seen := make(map[string]struct{}, len(vulns))
	for _, v := range vulns {
		t := strings.TrimSpace(v.Target)
		if t == "" {
			continue
		}
		seen[t] = struct{}{}
	}
	return len(seen)
}

// computeDuration 根据扫描状态的开始/结束时间计算可读时长。
// 任务未结束时使用当前时间与开始时间的差值;两者均缺失时返回 "未知"。
func computeDuration(status types.ScanStatus) string {
	if status.StartedAt.IsZero() {
		return "未知"
	}
	end := status.FinishedAt
	if end.IsZero() {
		end = time.Now()
	}
	d := end.Sub(status.StartedAt)
	if d < 0 {
		d = 0
	}
	// 以 "1h2m3s" 风格输出,去掉前导 0 部分。
	hours := int(d.Hours())
	minutes := int(d.Minutes()) % 60
	seconds := int(d.Seconds()) % 60
	var parts []string
	if hours > 0 {
		parts = append(parts, fmt.Sprintf("%dh", hours))
	}
	if minutes > 0 || hours > 0 {
		parts = append(parts, fmt.Sprintf("%dm", minutes))
	}
	parts = append(parts, fmt.Sprintf("%ds", seconds))
	return strings.Join(parts, "")
}
