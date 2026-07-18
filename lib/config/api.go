// Package config 定义 API 安全配置。
// 本文件包含 RESTful API 鉴权、越权检测、参数污染、未授权接口检测规则，
// 覆盖水平越权、垂直越权、IDOR、HPP 等常见 API 安全风险。
package config

// APIConfig 是 API 安全配置结构体。
type APIConfig struct {
	// AuthSchemes RESTful API 鉴权方案范围（bearer、basic、apikey、cookie）
	AuthSchemes []string
	// PrivilegeEscalationRules 越权检测规则（水平/垂直越权）
	PrivilegeEscalationRules []APIPrivilegeRule
	// ParamPollutionPayloads 参数污染 Payload（HPP）
	ParamPollutionPayloads []string
	// UnauthorizedEndpoints 未授权接口检测规则集
	UnauthorizedEndpoints []APIEndpoint
	// IDORCheckPaths IDOR（不安全直接对象引用）检测路径模板
	IDORCheckPaths []string
}

// APIPrivilegeRule 表示一条 API 越权检测规则。
type APIPrivilegeRule struct {
	// Path 越权检测路径模板
	Path string
	// Method HTTP 方法
	Method string
	// EscalationType 越权类型（horizontal、vertical）
	EscalationType string
}

// APIEndpoint 表示一个待检测的 API 端点。
type APIEndpoint struct {
	// Path 端点路径
	Path string
	// Method HTTP 方法
	Method string
	// RequiresAuth 是否需要鉴权
	RequiresAuth bool
}

// NewAPIConfig 创建并返回默认的 APIConfig 实例。
func NewAPIConfig() *APIConfig {
	// TODO: 填充默认鉴权方案、越权检测规则与未授权接口规则
	return &APIConfig{}
}

// Validate 校验 APIConfig 字段合法性。
func (a *APIConfig) Validate() error {
	// TODO: 校验 AuthSchemes 至少包含一种合法鉴权方案
	// TODO: 校验 PrivilegeEscalationRules 中 Method 取值合法
	return nil
}
