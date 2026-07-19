// Package types 定义无影扫描器各子系统间共享的数据类型,
// 包括扫描配置、扫描状态、漏洞信息、流量记录、日志、WAF 检测、
// 规避策略、隧道、协议解析、编解码链和报告数据等。
//
// 所有类型均带有 json tag,以便通过 Wails 绑定在前端与后端之间序列化传递。
package types

import "time"

// ScanOptions 描述一次主动扫描的配置选项。
type ScanOptions struct {
	// Strategy 扫描策略名称,如 "safe"、"normal"、"aggressive"。
	Strategy string `json:"strategy"`
	// Concurrency 并发任务数。
	Concurrency int `json:"concurrency"`
	// Timeout 单个请求超时时间(秒)。
	Timeout int `json:"timeout"`
	// Ports 端口范围描述,如 "1-1000" 或 "80,443,8080"。
	Ports string `json:"ports"`
	// Plugins 启用的插件名称列表。
	Plugins []string `json:"plugins"`
	// Proxy 代理地址,如 "http://127.0.0.1:8080"。
	Proxy string `json:"proxy"`
	// EvasionPipeline 关联的 WAF 规避流水线。
	EvasionPipeline EvasionPipeline `json:"evasionPipeline"`
	// PayloadMutation payload 变异程度: low/medium/high,
	// 由扫描 profile 决定,影响 payload 变种数量与激进程度。
	PayloadMutation string `json:"payloadMutation"`
	// RequestInterval 相邻请求之间的间隔(毫秒),
	// 由扫描 profile 决定,用于控制扫描节奏避免压垮目标。
	RequestInterval int `json:"requestInterval"`
}

// ScanStatus 描述一次扫描任务的运行状态。
type ScanStatus struct {
	// ID 扫描任务唯一标识。
	ID string `json:"id"`
	// Status 任务状态: pending/running/paused/finished/failed。
	Status string `json:"status"`
	// Progress 进度百分比 0-100。
	Progress float64 `json:"progress"`
	// FoundVulns 已发现漏洞数量。
	FoundVulns int `json:"foundVulns"`
	// CurrentTarget 当前正在扫描的目标。
	CurrentTarget string `json:"currentTarget"`
	// StartedAt 任务开始时间。
	StartedAt time.Time `json:"startedAt"`
	// FinishedAt 任务结束时间,未结束时为零值。
	FinishedAt time.Time `json:"finishedAt"`
}

// Vulnerability 描述单个漏洞记录。
type Vulnerability struct {
	// ID 漏洞记录唯一标识。
	ID string `json:"id"`
	// ScanID 关联的扫描任务 ID。
	ScanID string `json:"scanId"`
	// Target 受影响的目标 URL 或主机。
	Target string `json:"target"`
	// PluginName 发现该漏洞的插件名称。
	PluginName string `json:"pluginName"`
	// Severity 严重等级: info/low/medium/high/critical。
	Severity string `json:"severity"`
	// Title 漏洞标题。
	Title string `json:"title"`
	// Description 漏洞详细描述。
	Description string `json:"description"`
	// Evidence 漏洞证据文本。
	Evidence string `json:"evidence"`
	// Request 触发漏洞的原始请求。
	Request string `json:"request"`
	// Response 服务端响应内容。
	Response string `json:"response"`
	// Remediation 修复建议。
	Remediation string `json:"remediation"`
	// DiscoveredAt 漏洞发现时间。
	DiscoveredAt time.Time `json:"discoveredAt"`
}

// TrafficFilter 描述被动流量过滤条件。
type TrafficFilter struct {
	// Method HTTP 方法过滤,如 "GET"、"POST",空表示不过滤。
	Method string `json:"method"`
	// StatusCode HTTP 状态码过滤,0 表示不过滤。
	StatusCode int `json:"statusCode"`
	// Keyword 关键词过滤,匹配 URL、请求或响应体。
	Keyword string `json:"keyword"`
}

// HTTPTransaction 描述一次完整的 HTTP 事务记录。
type HTTPTransaction struct {
	// ID 事务唯一标识。
	ID string `json:"id"`
	// Method HTTP 请求方法。
	Method string `json:"method"`
	// URL 请求 URL。
	URL string `json:"url"`
	// Headers 请求头映射。
	Headers map[string]string `json:"headers"`
	// Body 请求体原始字节。
	Body []byte `json:"body"`
	// Response 简化的响应摘要。
	Response string `json:"response"`
	// StatusCode 响应状态码。
	StatusCode int `json:"statusCode"`
	// ResponseHeaders 响应头映射。
	ResponseHeaders map[string]string `json:"responseHeaders"`
	// ResponseBody 响应体原始字节。
	ResponseBody []byte `json:"responseBody"`
	// Timestamp 事务发生时间。
	Timestamp time.Time `json:"timestamp"`
	// HasVuln 是否关联到漏洞。
	HasVuln bool `json:"hasVuln"`
}

// LogEntry 描述一条日志记录。
type LogEntry struct {
	// Timestamp 日志时间。
	Timestamp time.Time `json:"timestamp"`
	// Level 日志级别: debug/info/warn/error。
	Level string `json:"level"`
	// Module 产生日志的模块名。
	Module string `json:"module"`
	// Message 日志正文。
	Message string `json:"message"`
}

// WafInfo 描述目标站点检测到的 WAF 信息。
type WafInfo struct {
	// Name WAF 名称,如 "Cloudflare"、"ModSecurity"。
	Name string `json:"name"`
	// Confidence 置信度 0-1。
	Confidence float64 `json:"confidence"`
	// Type WAF 类型,如 "cloud"、"appliance"。
	Type string `json:"type"`
	// Signature 命中的特征签名。
	Signature string `json:"signature"`
}

// EvasionPipeline 描述一组 WAF 规避步骤的集合。
type EvasionPipeline struct {
	// Steps 规避步骤序列。
	Steps []EvasionStep `json:"steps"`
	// TargetWaf 目标 WAF 名称。
	TargetWaf string `json:"targetWaf"`
}

// EvasionStep 描述单个 WAF 规避步骤。
type EvasionStep struct {
	// Type 步骤类型,如 "caseFolding"、"whitespace"、"encoding"。
	Type string `json:"type"`
	// Params 步骤参数。
	Params map[string]interface{} `json:"params"`
}

// EvasionTestResult 描述一次规避测试的结果。
type EvasionTestResult struct {
	// Success 是否成功绕过 WAF。
	Success bool `json:"success"`
	// Response WAF 或目标服务的响应摘要。
	Response string `json:"response"`
	// OriginalTransformed 原始请求是否被改写。
	OriginalTransformed bool `json:"originalTransformed"`
	// Notes 测试备注。
	Notes string `json:"notes"`
}

// TunnelConfig 描述创建隧道的配置。
type TunnelConfig struct {
	// Type 隧道类型,如 "socks5"、"http"、"portForward"。
	Type string `json:"type"`
	// LocalAddr 本地监听地址。
	LocalAddr string `json:"localAddr"`
	// RemoteAddr 远端目标地址。
	RemoteAddr string `json:"remoteAddr"`
	// Auth 认证信息,如 "user:pass"。
	Auth string `json:"auth"`
	// Options 附加选项。
	Options map[string]interface{} `json:"options"`
}

// TunnelInfo 描述一个运行中的隧道实例信息。
type TunnelInfo struct {
	// ID 隧道唯一标识。
	ID string `json:"id"`
	// Type 隧道类型。
	Type string `json:"type"`
	// Status 隧道状态: running/stopped/error。
	Status string `json:"status"`
	// LocalAddr 本地监听地址。
	LocalAddr string `json:"localAddr"`
	// RemoteAddr 远端目标地址。
	RemoteAddr string `json:"remoteAddr"`
	// CreatedAt 隧道创建时间。
	CreatedAt time.Time `json:"createdAt"`
}

// ParsedResult 描述协议解析结果。
type ParsedResult struct {
	// Protocol 解析使用的协议名称。
	Protocol string `json:"protocol"`
	// Fields 解析出的字段映射。
	Fields map[string]interface{} `json:"fields"`
	// Tree 解析后的结构化树,便于前端渲染。
	Tree interface{} `json:"tree"`
	// HexDump 原始数据的十六进制转储。
	HexDump string `json:"hexDump"`
	// Raw 原始字节数据。
	Raw []byte `json:"raw"`
}

// CodecStep 描述编解码链中的一个步骤。
type CodecStep struct {
	// Name 编解码器名称,如 "base64"、"gzip"、"url"。
	Name string `json:"name"`
	// Direction 方向: "encode" 或 "decode"。
	Direction string `json:"direction"`
	// Params 编解码参数。
	Params map[string]interface{} `json:"params"`
}

// ReportData 描述生成的扫描报告数据。
type ReportData struct {
	// ScanID 关联的扫描任务 ID。
	ScanID string `json:"scanId"`
	// GeneratedAt 报告生成时间。
	GeneratedAt time.Time `json:"generatedAt"`
	// Summary 报告摘要文本。
	Summary string `json:"summary"`
	// Vulnerabilities 漏洞列表。
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
	// Stats 统计信息,如各严重等级的漏洞数量。
	Stats map[string]int `json:"stats"`
}

// Severity 描述漏洞的严重等级。底层为字符串,
// 与 Vulnerability.Severity 字段的字符串值保持一致
// (info/low/medium/high/critical),便于 JSON 序列化与前端展示。
// Plugin 接口的 Severity() 方法返回本类型。
type Severity string

const (
	// SeverityInfo 信息级别,不构成实际漏洞,仅作为信息记录。
	SeverityInfo Severity = "info"
	// SeverityLow 低危漏洞,影响有限,通常需配合其他条件利用。
	SeverityLow Severity = "low"
	// SeverityMedium 中危漏洞,可能造成有限的数据泄露或服务影响。
	SeverityMedium Severity = "medium"
	// SeverityHigh 高危漏洞,可造成严重的数据泄露或服务接管。
	SeverityHigh Severity = "high"
	// SeverityCritical 严重漏洞,通常为远程代码执行、未授权管理员访问等。
	SeverityCritical Severity = "critical"
)

// String 返回 Severity 的字符串表示,便于日志与序列化。
func (s Severity) String() string {
	return string(s)
}

// Valid 判断 Severity 是否为预定义的合法值。
func (s Severity) Valid() bool {
	switch s {
	case SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
		return true
	}
	return false
}
