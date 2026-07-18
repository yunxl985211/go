// Package config 定义命令/代码注入检测配置。
// 本文件包含回显型与延时盲注 Payload，覆盖 Windows/Linux 命令格式，
// 同时支持 PHP、JSP、Python 等语言的代码注入检测。
package config

// RCEConfig 是命令/代码注入检测配置结构体。
type RCEConfig struct {
	// EchoPayloads 回显型命令注入 Payload 集合
	EchoPayloads []RCEPayload
	// TimeBlindPayloads 延时盲注 Payload 集合
	TimeBlindPayloads []RCEPayload
	// TimeDelay 延时盲注基准延时秒数
	TimeDelay int
	// CodeInjectionPayloads 代码注入 Payload（PHP、JSP、Python eval 等）
	CodeInjectionPayloads []string
	// TargetOS 目标操作系统范围（windows、linux、auto）
	TargetOS string
}

// RCEPayload 表示一条命令注入 Payload。
type RCEPayload struct {
	// Payload 实际注入字符串
	Payload string
	// OS 适配的操作系统（windows/linux）
	OS string
	// EchoMarker 回显标记（用于响应匹配）
	EchoMarker string
}

// NewRCEConfig 创建并返回默认的 RCEConfig 实例。
func NewRCEConfig() *RCEConfig {
	// TODO: 填充默认回显与延时盲注 Payload（覆盖 Windows/Linux）
	return &RCEConfig{}
}

// Validate 校验 RCEConfig 字段合法性。
func (r *RCEConfig) Validate() error {
	// TODO: 校验 EchoPayloads 或 TimeBlindPayloads 至少其一非空
	// TODO: 校验 TimeDelay > 0
	return nil
}
