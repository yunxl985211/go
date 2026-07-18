// Package config 文件 login.go：未授权检测配置定义。
//
// 主要职责：
//   - 定义登录绕过规则与疑似未授权接口路径
//   - 定义弱口令字典与判定阈值
package config

// LoginConfig 是未授权检测配置结构体。
type LoginConfig struct {
	BypassRules     []string `json:"bypass_rules"`     // 登录绕过规则
	UnauthorizedAPI []string `json:"unauthorized_api"` // 疑似未授权接口路径
	WeakPasswords   []string `json:"weak_passwords"`   // 弱口令字典
	Threshold       int      `json:"threshold"`        // 判定阈值
}
