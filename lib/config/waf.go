// Package config 文件 waf.go：WAF 绕过全局配置定义。
//
// 主要职责：
//   - 定义分片传输、编码、协议混淆、大小写混淆等绕过策略开关
//   - 定义绕过尝试阈值
package config

// WAFConfig 是 WAF 绕过全局配置结构体。
type WAFConfig struct {
	Chunked         bool `json:"chunked"`          // 分片传输绕过
	Encoding        bool `json:"encoding"`         // 编码绕过
	ProtocolObfuse  bool `json:"protocol_obfuse"`  // 协议混淆绕过
	CaseInsensitive bool `json:"case_insensitive"` // 大小写混淆
	Threshold       int  `json:"threshold"`        // 绕过尝试阈值
}
