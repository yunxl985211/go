// Package utils: http.go 通用 HTTP 客户端封装，支持 UA 轮换、超时配置。
package utils

import (
	"crypto/tls"
	"math/rand"
	"net"
	"net/http"
	"time"
)

// NewHTTPClient 创建带超时的 HTTP 客户端，跳过 TLS 验证
func NewHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives:   false,
			MaxIdleConns:        50,
			MaxIdleConnsPerHost: 10,
			IdleConnTimeout:     30 * time.Second,
			DialContext: (&net.Dialer{
				Timeout:   5 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
		},
	}
}

// GetWithUA 发送 GET 请求，使用指定 UA
func GetWithUA(rawURL, ua string, timeout time.Duration) (*http.Response, error) {
	client := NewHTTPClient(timeout)
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		return nil, err
	}
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	return client.Do(req)
}

// RandomUserAgent 从内嵌 UA 列表中随机选择一个
func RandomUserAgent() string {
	r := GetResources()
	if r == nil || len(r.UserAgents) == 0 {
		return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) gosm/1.0"
	}
	return r.UserAgents[rand.Intn(len(r.UserAgents))]
}

// SendRequest 发送 HTTP 请求，附带超时与默认 UA
func SendRequest(method, rawURL string, headers map[string]string, body []byte, timeout time.Duration) (*http.Response, error) {
	client := NewHTTPClient(timeout)
	req, err := http.NewRequest(method, rawURL, nil)
	if err != nil {
		return nil, err
	}
	if headers != nil {
		for k, v := range headers {
			req.Header.Set(k, v)
		}
	}
	if _, ok := headers["User-Agent"]; !ok {
		req.Header.Set("User-Agent", RandomUserAgent())
	}
	return client.Do(req)
}
