// Package config 定义 SQL 注入检测配置。
// 本文件包含检测 Payload 集、绕过规则、检测阈值、延时参数等，
// 适配 MySQL、MSSQL、Oracle、PostgreSQL 等主流数据库。
package config

// SQLConfig 是 SQL 注入检测配置结构体。
type SQLConfig struct {
	// Payloads SQL 注入检测 Payload 集合（按数据库类型分组）
	Payloads []SQLPayload
	// BypassRules WAF 绕过规则（内联注释、大小写混淆等）
	BypassRules []string
	// DetectionThreshold 检测阈值（响应相似度匹配阈值，0-1）
	DetectionThreshold float64
	// TimeDelay 延时注入的基准延时秒数
	TimeDelay int
	// MaxPayloadsPerParam 单参数最大 Payload 尝试次数
	MaxPayloadsPerParam int
	// DBTypes 目标数据库类型范围（mysql、mssql、oracle、postgres 等）
	DBTypes []string
}

// SQLPayload 表示一条 SQL 注入检测 Payload 及其元信息。
type SQLPayload struct {
	// Payload 实际注入字符串
	Payload string
	// DBType 适配的数据库类型
	DBType string
	// InjectType 注入类型（boolean、time、error、union）
	InjectType string
}

// NewSQLConfig 创建并返回默认的 SQLConfig 实例。
func NewSQLConfig() *SQLConfig {
	// TODO: 填充默认 Payload 集与阈值
	return &SQLConfig{}
}

// Validate 校验 SQLConfig 字段合法性。
func (s *SQLConfig) Validate() error {
	// TODO: 校验 Payloads 非空、DetectionThreshold 在 [0,1] 区间
	// TODO: 校验 TimeDelay > 0、MaxPayloadsPerParam > 0
	return nil
}
