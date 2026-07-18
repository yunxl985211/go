// Package config 定义 XXE 注入检测配置。
// 本文件包含外部实体注入 Payload 与 Blind XXE 回调配置，
// 支持常规回显型、报错型与 Blind XXE（基于 OOB 回调）检测。
package config

// XXEConfig 是 XXE 注入检测配置结构体。
type XXEConfig struct {
	// EntityPayloads 外部实体注入 Payload 集合
	EntityPayloads []string
	// BlindCallbackURL Blind XXE 回调地址（用于接收 OOB 数据）
	BlindCallbackURL string
	// EnableBlindXXE 是否启用 Blind XXE 检测
	EnableBlindXXE bool
	// DTDPayloads 基于 DTD 的 XXE Payload
	DTDPayloads []string
	// ContentTypes 目标 Content-Type 范围（application/xml、text/xml）
	ContentTypes []string
}

// NewXXEConfig 创建并返回默认的 XXEConfig 实例。
func NewXXEConfig() *XXEConfig {
	// TODO: 填充默认外部实体 Payload 与回调配置
	return &XXEConfig{}
}

// Validate 校验 XXEConfig 字段合法性。
func (x *XXEConfig) Validate() error {
	// TODO: 校验 EntityPayloads 非空
	// TODO: 若 EnableBlindXXE 为 true，校验 BlindCallbackURL 非空且格式合法
	return nil
}
