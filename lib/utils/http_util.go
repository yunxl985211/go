// Package utils 封装全项目复用的公共工具方法，
// 包括 HTTP 工具、网络工具、密码学工具、字典管理、资源嵌入等，
// 同时包含主动与被动扫描的调度入口。
package utils

import (
	"compress/gzip"
	"compress/zlib"
	"io"
	"strings"
)

// GunzipIfNeeded 根据响应体编码自动解压
// 支持 gzip / deflate / identity
func GunzipIfNeeded(encoding string, body []byte) ([]byte, error) {
	encoding = strings.ToLower(strings.TrimSpace(encoding))
	switch encoding {
	case "", "identity":
		return body, nil
	case "gzip":
		r, err := gzip.NewReader(strings.NewReader(string(body)))
		if err != nil {
			return nil, err
		}
		defer r.Close()
		return io.ReadAll(r)
	case "deflate":
		r, err := zlib.NewReader(strings.NewReader(string(body)))
		if err != nil {
			return nil, err
		}
		defer r.Close()
		return io.ReadAll(r)
	default:
		return body, nil
	}
}
