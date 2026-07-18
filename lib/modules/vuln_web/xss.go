// Package vuln_web 实现 GOSM Web 漏洞扫描模块。
//
// xss.go 实现 XSS 检测的共享类型与辅助工具，
// 被 xss_detector.go 使用，包含 XSS 类型枚举、Payload 模型与上下文判定工具。
package vuln_web

// XSSType 表示 XSS 漏洞的具体子类型。
type XSSType int

const (
	// XSSReflected 表示反射型 XSS。
	XSSReflected XSSType = iota
	// XSSStored 表示存储型 XSS。
	XSSStored
	// XSSDOM 表示 DOM 型 XSS。
	XSSDOM
)

// String 返回 XSS 类型的人类可读名称。
func (t XSSType) String() string {
	// TODO: 返回枚举名映射字符串
	switch t {
	case XSSReflected:
		return "reflected"
	case XSSStored:
		return "stored"
	case XSSDOM:
		return "dom"
	default:
		return "unknown"
	}
}

// XSSContext 表示 Payload 注入到 HTML 中的上下文位置。
type XSSContext int

const (
	// XSSCtxHTMLBody 表示注入到 HTML body 文本节点。
	XSSCtxHTMLBody XSSContext = iota
	// XSSCtxHTMLAttribute 表示注入到 HTML 属性值。
	XSSCtxHTMLAttribute
	// XSSCtxJavaScript 表示注入到 <script> 内 JS 上下文。
	XSSCtxJavaScript
	// XSSCtxURLParam 表示注入到 URL 参数（href/src）。
	XSSCtxURLParam
	// XSSCtxCSS 表示注入到 <style> 内 CSS 上下文。
	XSSCtxCSS
)

// XSSPayload 表示单个 XSS 测试 Payload。
type XSSPayload struct {
	// Type XSS 类型（反射型/存储型/DOM）。
	Type XSSType
	// Context 适用注入上下文。
	Context XSSContext
	// Payload 具体的 XSS Payload 字符串。
	Payload string
	// Marker 唯一标识符，用于在响应中定位注入点。
	Marker string
	// BypassTechnique 绕过技术描述（如 double-encoding、SVG context）。
	BypassTechnique string
}

// xssPayloads 内置 XSS Payload 列表（200+ 绕过变体）。
var xssPayloads = []XSSPayload{
	// TODO: 加载完整 200+ Payload 列表
	{Type: XSSReflected, Context: XSSCtxHTMLBody, Payload: "<script>alert(1)</script>", Marker: "alert1"},
	{Type: XSSReflected, Context: XSSCtxHTMLAttribute, Payload: `"><img src=x onerror=alert(1)>`, Marker: "img1"},
	{Type: XSSReflected, Context: XSSCtxHTMLBody, Payload: "<svg/onload=alert(1)>", Marker: "svg1", BypassTechnique: "svg"},
}

// loadXSSPayloads 加载内置 XSS Payload 库（200+ 条）。
func loadXSSPayloads() []XSSPayload {
	// TODO: 从 embed 资源加载完整 Payload 列表
	return xssPayloads
}

// detectContext 根据 Payload 在响应中的位置判断注入上下文。
func detectContext(response, marker string) XSSContext {
	// TODO: 在响应 HTML 中定位 marker 位置
	// TODO: 根据前后文标签判断属于 body/attribute/js/url/css
	_ = response
	_ = marker
	return XSSCtxHTMLBody
}

// isPayloadReflected 判断 Payload 是否在响应中被原样反射。
func isPayloadReflected(response, payload string) bool {
	// TODO: 在响应中查找 payload 子串（考虑编码变形）
	_ = response
	_ = payload
	return false
}

