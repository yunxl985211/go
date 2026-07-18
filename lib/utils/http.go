// Package utils 中的 http.go 文件封装 HTTP 基础工具函数。
// 提供请求构造、响应解析、Header 处理、状态码判断等通用 HTTP 操作，
// 基于 fasthttp 实现高性能请求与响应处理，供扫描器各模块复用。
package utils

import (
	"time"

	"github.com/valyala/fasthttp"
)

// HTTPRequest 封装一次 HTTP 请求的构造参数。
type HTTPRequest struct {
	Method  string            // 请求方法：GET/POST/PUT/DELETE/HEAD/OPTIONS 等
	URL     string            // 目标 URL
	Headers map[string]string // 自定义请求头
	Body    []byte            // 请求体内容
	Timeout time.Duration     // 单次请求超时
}

// HTTPResponse 封装 HTTP 响应的解析结果。
type HTTPResponse struct {
	StatusCode    int               // HTTP 状态码
	Headers       map[string]string // 响应头
	Body          []byte            // 响应体
	CostDuration  time.Duration     // 请求耗时
	ContentLength int               // 响应内容长度
}

// BuildRequest 根据传入参数构造 fasthttp 请求对象。
func BuildRequest(req *HTTPRequest) (*fasthttp.Request, error) {
	// TODO: 校验 URL 合法性，初始化 fasthttp.Request，
	//  设置 Method/URL/Headers/Body，返回可复用的请求对象
	return nil, nil
}

// ParseResponse 将 fasthttp.Response 解析为 HTTPResponse 结构。
func ParseResponse(resp *fasthttp.Response) (*HTTPResponse, error) {
	// TODO: 提取状态码、响应头、响应体、内容长度等字段，
	//  计算请求耗时，统一封装返回
	return nil, nil
}

// SetHeader 批量设置请求头，支持覆盖默认 User-Agent 等。
func SetHeader(req *fasthttp.Request, headers map[string]string) {
	// TODO: 遍历 headers，调用 req.Header.SetCanonical 写入
}

// IsSuccess 判断 HTTP 状态码是否属于 2xx 成功范围。
func IsSuccess(statusCode int) bool {
	// TODO: 返回 statusCode >= 200 && statusCode < 300
	return false
}

// IsRedirect 判断 HTTP 状态码是否属于 3xx 重定向范围。
func IsRedirect(statusCode int) bool {
	// TODO: 返回 statusCode >= 300 && statusCode < 400
	return false
}

// IsClientError 判断 HTTP 状态码是否属于 4xx 客户端错误范围。
func IsClientError(statusCode int) bool {
	// TODO: 返回 statusCode >= 400 && statusCode < 500
	return false
}

// IsServerError 判断 HTTP 状态码是否属于 5xx 服务端错误范围。
func IsServerError(statusCode int) bool {
	// TODO: 返回 statusCode >= 500 && statusCode < 600
	return false
}

// DoRequest 执行一次 HTTP 请求并返回解析后的响应。
func DoRequest(req *HTTPRequest) (*HTTPResponse, error) {
	// TODO: 构造请求，使用 fasthttp.Client 发起请求，
	//  解析响应并返回，处理超时与网络错误
	return nil, nil
}

// DefaultUserAgent 返回默认 User-Agent 字符串。
func DefaultUserAgent() string {
	// TODO: 返回 GOSM 默认 UA，可包含版本号
	return ""
}
