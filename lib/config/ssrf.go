// Package config 文件 ssrf.go：SSRF 检测配置定义。
//
// 主要职责：
//   - 定义 SSRF 检测的内网探测地址段
//   - 定义 SSRF Payload 集与 Blind 回调配置
package config

// SSRFConfig 是 SSRF 检测配置结构体。
type SSRFConfig struct {
	InternalCIDRs []string `json:"internal_cidrs"` // 内网探测地址段
	Payloads      []string `json:"payloads"`       // SSRF Payload 集
	CallbackURL   string   `json:"callback_url"`   // Blind SSRF 回调地址
	CallbackToken string   `json:"callback_token"` // 回调鉴权 Token
}
