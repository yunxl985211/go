package utils

import (
	"io"
	"net/http"
	"strings"
	"time"
)

// HTTPGet 简单 GET 请求，返回响应体字符串。用于轻量探测。
func HTTPGet(rawURL string, timeoutSec int) (int, string, error) {
	client := &http.Client{Timeout: time.Duration(timeoutSec) * time.Second}
	resp, err := client.Get(rawURL)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, "", err
	}
	return resp.StatusCode, string(body), nil
}

// ExtractTitle 从 HTML 片段提取 <title>。
func ExtractTitle(body string) string {
	lower := strings.ToLower(body)
	start := strings.Index(lower, "<title>")
	if start < 0 {
		return ""
	}
	end := strings.Index(lower[start:], "</title>")
	if end < 0 {
		return ""
	}
	return strings.TrimSpace(body[start+7 : start+end])
}

// MatchBanner 判断 banner 是否包含任意关键字（大小写不敏感）。
func MatchBanner(banner string, keywords []string) bool {
	lower := strings.ToLower(banner)
	for _, k := range keywords {
		if k != "" && strings.Contains(lower, strings.ToLower(k)) {
			return true
		}
	}
	return false
}
