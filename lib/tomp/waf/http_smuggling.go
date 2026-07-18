// Package waf 中的 http_smuggling.go 实现 HTTP 请求走私模块。
//
// 主要职责：
//   - 利用 CL-TE、TE-CL、TE-TE 协议歧义构造请求走私 Payload
//   - 对外暴露 Build 接口，输出可发送的走私请求字节流
//   - 适配前后端服务器协议解析差异场景
package waf

// SmugglingType 表示 HTTP 请求走私的类型。
type SmugglingType int

const (
	// SmugglingCLTE 表示 CL-TE 协议歧义走私。
	SmugglingCLTE SmugglingType = iota
	// SmugglingTECL 表示 TE-CL 协议歧义走私。
	SmugglingTECL
	// SmugglingTETE 表示 TE-TE 协议歧义走私。
	SmugglingTETE
)

// HTTPSmuggler 是 HTTP 请求走私构造器，按指定类型生成走私请求字节流。
type HTTPSmuggler struct {
	// supportedTypes 表示支持的走私类型集合。
	supportedTypes map[SmugglingType]bool
}

// NewHTTPSmuggler 创建并返回一个新的 HTTP 请求走私构造器实例。
func NewHTTPSmuggler() *HTTPSmuggler {
	return &HTTPSmuggler{
		supportedTypes: map[SmugglingType]bool{
			SmugglingCLTE: true,
			SmugglingTECL: true,
			SmugglingTETE: true,
		},
	}
}

// Build 根据指定走私类型对原始请求进行构造，返回走私请求字节流。
func (s *HTTPSmuggler) Build(request []byte, smugglingType SmugglingType) ([]byte, error) {
	// 骨架实现：直接返回原请求。
	_ = smugglingType
	return request, nil
}
