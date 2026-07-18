// Package config 文件 sql.go：SQL 注入检测配置定义。
//
// 主要职责：
//   - 定义 SQL 注入检测的 Payload 集、绕过规则
//   - 定义检测阈值与延时注入参数
package config

// SQLConfig 是 SQL 注入检测配置结构体。
type SQLConfig struct {
	Payloads      []string `json:"payloads"`        // SQL 注入 Payload 集
	BypassRules   []string `json:"bypass_rules"`    // 绕过 WAF 的规则集
	Threshold     int      `json:"threshold"`       // 命中阈值，达到即判定为漏洞
	DelaySeconds  int      `json:"delay_seconds"`   // 延时注入的延时秒数
	MaxPayloadLen int      `json:"max_payload_len"` // 单 Payload 最大长度
}
