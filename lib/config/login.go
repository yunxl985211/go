// Package config 定义未授权检测配置。
// 本文件包含登录绕过、接口未授权、弱口令检测规则与判定阈值，
// 支持基于默认凭证、空凭证、SQL 通用绕过等多种登录绕过手法。
package config

// LoginConfig 是未授权检测配置结构体。
type LoginConfig struct {
	// LoginBypassRules 登录绕过规则（SQL 通用绕过、空凭证、默认凭证）
	LoginBypassRules []string
	// UnauthorizedAPIPaths 接口未授权检测路径集
	UnauthorizedAPIPaths []string
	// WeakPasswords 弱口令字典
	WeakPasswords []string
	// UsernameDictionary 用户名字典
	UsernameDictionary []string
	// Threshold 判定阈值（0-1，相似度匹配）
	Threshold float64
	// MaxAttempts 单账户最大尝试次数
	MaxAttempts int
}

// NewLoginConfig 创建并返回默认的 LoginConfig 实例。
func NewLoginConfig() *LoginConfig {
	// TODO: 填充默认登录绕过规则、弱口令字典与阈值
	return &LoginConfig{}
}

// Validate 校验 LoginConfig 字段合法性。
func (l *LoginConfig) Validate() error {
	// TODO: 校验 Threshold 在 [0,1] 区间
	// TODO: 校验 MaxAttempts > 0
	return nil
}
