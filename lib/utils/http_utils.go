// Package utils 文件 http_utils.go：HTTP 增强工具集。
//
// 主要职责：
//   - Cookie 管理、重定向跟踪、会话保持
//   - 代理适配、TLS 配置
//   - 自定义证书与跳过证书验证
package utils

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/cookiejar"
	"net/url"
)

// Session 封装会话保持的 HTTP 客户端，支持 Cookie、代理与 TLS 自定义。
type Session struct {
	client  *http.Client
	jar     *cookiejar.Jar
	proxy   string
	skipTLS bool
}

// CookieJar 扩展的标准库 Cookie 容器。
type CookieJar struct {
	jar *cookiejar.Jar
}

// NewSession 构造一个新的会话客户端实例。
func NewSession() *Session {
	jar, _ := cookiejar.New(nil)
	return &Session{
		client: &http.Client{Jar: jar},
		jar:    jar,
	}
}

// SetProxy 设置会话的代理服务器。
func (s *Session) SetProxy(proxyURL string) {
	s.proxy = proxyURL
	if proxyURL == "" {
		s.client.Transport = nil
		return
	}
	u, err := url.Parse(proxyURL)
	if err != nil {
		return
	}
	s.client.Transport = &http.Transport{
		Proxy: http.ProxyURL(u),
	}
}

// SetTLSConfig 配置 TLS 行为，可选择跳过证书校验或加载自定义 CA 证书。
func (s *Session) SetTLSConfig(skipVerify bool, certFile string) {
	s.skipTLS = skipVerify
	tlsConfig := &tls.Config{InsecureSkipVerify: skipVerify}
	if certFile != "" {
		// stub: 实际项目应读取 certFile 并加入 RootCAs
		_ = x509.NewCertPool()
	}
	s.client.Transport = &http.Transport{
		TLSClientConfig: tlsConfig,
	}
}

// Do 发送 HTTP 请求并返回响应。
func (s *Session) Do(req *http.Request) (*http.Response, error) {
	return s.client.Do(req)
}
