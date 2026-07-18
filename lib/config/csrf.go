// Package config 定义 CSRF 漏洞检测配置。
// 本文件包含令牌识别规则与判定阈值，用于评估目标接口是否存在 CSRF 防护缺失。
package config

// CSRFConfig 是 CSRF 漏洞检测配置结构体。
type CSRFConfig struct {
	// TokenFieldNames CSRF 令牌字段名识别规则（regex）
	TokenFieldNames []string
	// TokenHeaderNames CSRF 令牌请求头识别规则
	TokenHeaderNames []string
	// Threshold 判定阈值（0-1，越接近 1 越严格）
	Threshold float64
	// CheckReferer 是否校验 Referer 头
	CheckReferer bool
	// CheckSameSite 是否校验 Cookie SameSite 属性
	CheckSameSite bool
}

// NewCSRFConfig 创建并返回默认的 CSRFConfig 实例。
func NewCSRFConfig() *CSRFConfig {
	// TODO: 填充默认令牌字段名识别规则与阈值
	return &CSRFConfig{}
}

// Validate 校验 CSRFConfig 字段合法性。
func (c *CSRFConfig) Validate() error {
	// TODO: 校验 Threshold 在 [0,1] 区间
	// TODO: 校验 TokenFieldNames 正则合法性
	return nil
}
