// Package config 文件 api.go：API 安全配置定义。
//
// 主要职责：
//   - 定义 RESTful 鉴权、越权检测、参数污染检测开关
//   - 定义未授权接口规则集
package config

// APIConfig 是 API 安全配置结构体。
type APIConfig struct {
	AuthRequired        bool     `json:"auth_required"`        // 是否强制鉴权
	PrivilegeEscalation bool     `json:"privilege_escalation"` // 是否启用越权检测
	ParamPollution      bool     `json:"param_pollution"`      // 是否启用参数污染检测
	UnauthorizedAPIs    []string `json:"unauthorized_apis"`    // 未授权接口规则
}
