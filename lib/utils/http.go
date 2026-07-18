// Package utils 文件 http.go：HTTP 基础工具集。
//
// 主要职责：
//   - 请求构造、响应解析
//   - Header 处理、状态码判断
package utils

import (
	"bytes"
	"io"
	"net/http"
)

// BuildRequest 构造一个标准库 http.Request 实例。
func BuildRequest(method, url string, headers map[string]string, body []byte) (*http.Request, error) {
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, bodyReader)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return req, nil
}

// ParseResponse 解析 HTTP 响应，返回响应体、Header、状态码。
func ParseResponse(resp *http.Response) ([]byte, map[string]string, int, error) {
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, 0, err
	}
	headers := make(map[string]string)
	for k, v := range resp.Header {
		if len(v) > 0 {
			headers[k] = v[0]
		}
	}
	return body, headers, resp.StatusCode, nil
}

// IsSuccessStatus 判断 HTTP 状态码是否为成功（2xx）。
func IsSuccessStatus(code int) bool {
	return code >= 200 && code < 300
}
