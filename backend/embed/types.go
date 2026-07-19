// Package embed 通过 //go:embed 将指纹库、WAF 签名、字典与 payload
// 嵌入到无影扫描器的二进制中,使应用启动即可使用,无需额外下载资源。
//
// 本包仅负责资源加载与只读访问,严禁任何写文件操作;
// 所有资源在编译时静态嵌入,运行时不可变。
package embed

// Fingerprint 描述单个协议指纹,用于端口扫描后的服务识别。
type Fingerprint struct {
	// Name 指纹名称,通常与服务或协议名一致,如 "SSH"、"HTTP"。
	Name string `json:"name"`
	// Port 默认关联端口,0 表示无固定端口(如 HTTP/HTTPS 可共用规则)。
	Port int `json:"port"`
	// Regex 用于匹配 banner 或响应体的正则表达式字符串。
	// 由调用方编译,本包不做正则校验,允许调用方按需 panic 处理。
	Regex string `json:"regex"`
	// Protocol 协议分类,如 "tcp"、"udp"、"http"、"tls"。
	Protocol string `json:"protocol"`
}

// WafSignature 描述单条 WAF 探测规则,通过响应头、响应体、Cookie
// 与状态码组合识别目标站点前置的 Web 应用防火墙。
type WafSignature struct {
	// Name WAF 产品名称,如 "Cloudflare"、"ModSecurity"。
	Name string `json:"name"`
	// Vendor WAF 厂商,如 "Cloudflare Inc."、"Apache Software Foundation"。
	Vendor string `json:"vendor"`
	// Headers 响应头匹配规则映射,key 为头名称(小写),
	// value 为正则表达式字符串,空字符串表示仅检查头是否存在。
	Headers map[string]string `json:"headers"`
	// BodyRegex 响应体匹配的正则表达式字符串,可为空。
	BodyRegex string `json:"body_regex"`
	// Cookie 响应 Cookie 匹配的正则表达式字符串,可为空。
	Cookie string `json:"cookie"`
	// StatusCode 期望的 HTTP 状态码,0 表示不限定。
	StatusCode int `json:"status_code"`
}
