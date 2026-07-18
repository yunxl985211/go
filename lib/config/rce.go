// Package config 文件 rce.go：命令/代码注入检测配置定义。
//
// 主要职责：
//   - 定义回显型与延时型 RCE Payload 集
//   - 定义延时判定秒数与目标操作系统适配
package config

// RCEConfig 是命令/代码注入检测配置结构体。
type RCEConfig struct {
	EchoPayloads []string `json:"echo_payloads"` // 回显型 Payload 集
	TimePayloads []string `json:"time_payloads"` // 延时型 Payload 集
	DelaySeconds int      `json:"delay_seconds"` // 延时判定秒数
	OSTargets    []string `json:"os_targets"`    // 适配操作系统，如 linux/windows
}
