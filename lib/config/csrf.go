// Package config 文件 csrf.go：CSRF 检测配置定义。
//
// 主要职责：
//   - 定义 CSRF 令牌识别规则（常见字段名、Token 正则）
//   - 定义 CSRF 判定阈值
package config

// CSRFConfig 是 CSRF 检测配置结构体。
type CSRFConfig struct {
	TokenFields  []string `json:"token_fields"`  // 常见 CSRF Token 字段名
	TokenPattern string   `json:"token_pattern"` // Token 正则识别规则
	Threshold    int      `json:"threshold"`     // 判定阈值
}
