// Package config: http.go HTTP 客户端默认设置。
package config

import (
	"crypto/tls"
	"net"
	"net/http"
	"time"
)

// DefaultHTTPClient 返回默认 HTTP 客户端
func DefaultHTTPClient() *http.Client {
	return &http.Client{
		Timeout: DefaultTimeout,
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			MaxIdleConns:        DefaultMaxConns,
			MaxIdleConnsPerHost: 10,
			IdleConnTimeout:     30 * time.Second,
			DialContext: (&net.Dialer{
				Timeout:   5 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= DefaultMaxRedirects {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

// DefaultHeaders 默认 HTTP 请求头
var DefaultHeaders = map[string]string{
	"User-Agent":      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) gosm/1.0",
	"Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
	"Accept-Language": "en-US,en;q=0.5",
	"Accept-Encoding": "gzip, deflate",
	"Connection":      "keep-alive",
}

// HTTPMethods 标准 HTTP 方法
var HTTPMethods = []string{
	"GET", "POST", "PUT", "DELETE", "PATCH",
	"HEAD", "OPTIONS", "TRACE", "CONNECT",
}

// HTTPPorts 常见 HTTP 端口
var HTTPPorts = []int{80, 81, 82, 88, 8000, 8080, 8081, 8088, 8090, 8443, 9000, 9090, 7001, 7002}

// HTTPSPorts 常见 HTTPS 端口
var HTTPSPorts = []int{443, 8443, 4443}

// BuildRequest 构建默认 HTTP 请求
func BuildRequest(method, url string, extraHeaders map[string]string) (*http.Request, error) {
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range DefaultHeaders {
		req.Header.Set(k, v)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	return req, nil
}
