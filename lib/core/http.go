// Package core 文件 http.go：自定义 HTTP 协议栈核心实现。
//
// 主要职责：
//   - 集成 200+ 协议指纹配置，支持连接池管理与 Keep-Alive
//   - 支持 HTTP/1.1 与 HTTP/2 双协议自动协商
//   - 自动提取目标 Web 指纹（Server、X-Powered-By、框架特征等）
package core

import (
	"gosm/lib/config"
)

// HTTPClient 自定义 HTTP 协议客户端，封装连接池、协议协商与指纹提取能力。
type HTTPClient struct {
	cfg          *config.HTTPConfig
	fingerprints []ProtocolFingerprint
}

// HTTPRequest 表示扫描器内部统一的 HTTP 请求模型。
type HTTPRequest struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    []byte
}

// HTTPResponse 表示扫描器内部统一的 HTTP 响应模型。
type HTTPResponse struct {
	StatusCode int
	Headers    map[string]string
	Body       []byte
}

// ProtocolFingerprint 描述单个协议指纹配置，用于服务识别与特征匹配。
type ProtocolFingerprint struct {
	Name        string
	Pattern     string
	HTTPVersion string
}

// WebFingerprint 表示从 HTTP 响应中提取出的 Web 应用指纹信息。
type WebFingerprint struct {
	Name    string
	Version string
	Source  string
}

// NewHTTPClient 根据配置构造一个新的 HTTPClient 实例。
func NewHTTPClient(cfg *config.HTTPConfig) *HTTPClient {
	return &HTTPClient{
		cfg:          cfg,
		fingerprints: make([]ProtocolFingerprint, 0),
	}
}

// Do 发送 HTTP 请求并返回响应，stub 实现。
func (c *HTTPClient) Do(req *HTTPRequest) (*HTTPResponse, error) {
	return nil, nil
}

// ExtractFingerprint 从 HTTP 响应中提取 Web 应用指纹列表，stub 实现。
func (c *HTTPClient) ExtractFingerprint(resp *HTTPResponse) []WebFingerprint {
	return nil
}
