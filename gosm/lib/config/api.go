// Package config: api.go API 配置：CORS、鉴权 token、路由前缀等。
package config

// APIRoutes API 路由定义
var APIRoutes = struct {
	SystemInfo     string
	ScanStart      string
	ScanStop       string
	ScanStatus     string
	ScanResults    string
	Assets         string
	AssetDetail    string
	Vulns          string
	ReportGenerate string
	ProxyStart     string
	ProxyStop      string
	Settings       string
	WSLog          string
	WSTask         string
	POCList        string
	POCExecute     string
	Compliance     string
}{
	SystemInfo:     "/api/v1/system/info",
	ScanStart:      "/api/v1/scan/start",
	ScanStop:       "/api/v1/scan/stop",
	ScanStatus:     "/api/v1/scan/status",
	ScanResults:    "/api/v1/scan/results",
	Assets:         "/api/v1/assets",
	AssetDetail:    "/api/v1/assets/:id",
	Vulns:          "/api/v1/vulns",
	ReportGenerate: "/api/v1/report/generate",
	ProxyStart:     "/api/v1/proxy/start",
	ProxyStop:      "/api/v1/proxy/stop",
	Settings:       "/api/v1/settings",
	WSLog:          "/api/v1/ws/log",
	WSTask:         "/api/v1/ws/task/:task_id",
	POCList:        "/api/v1/poc/list",
	POCExecute:     "/api/v1/poc/execute",
	Compliance:     "/api/v1/compliance",
}

// APIResponse 统一响应格式
type APIResponse struct {
	Code    int         `json:"code"`
	Message string      `json:"message,omitempty"`
	Data    interface{} `json:"data"`
}

// APIError API 错误
type APIError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// 响应码常量
const (
	CodeSuccess        = 0
	CodeError          = 1
	CodeInvalidParam   = 1001
	CodeNotFound       = 1002
	CodeUnauthorized   = 1003
	CodeForbidden      = 1004
	CodeInternalError  = 5000
)

// SuccessResponse 成功响应
func SuccessResponse(data interface{}) APIResponse {
	return APIResponse{Code: CodeSuccess, Data: data}
}

// ErrorResponse 错误响应
func ErrorResponse(code int, msg string) APIResponse {
	return APIResponse{Code: code, Message: msg}
}

// CORSConfig CORS 配置
type CORSConfig struct {
	AllowOrigins     []string
	AllowMethods     []string
	AllowHeaders     []string
	AllowCredentials bool
}

// DefaultCORS 默认 CORS 配置
var DefaultCORS = CORSConfig{
	AllowOrigins:     []string{"*"},
	AllowMethods:     []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
	AllowHeaders:     []string{"Origin", "Content-Type", "Accept", "Authorization", "X-Requested-With"},
	AllowCredentials: false,
}
