// Package core: http.go HTTP 客户端封装：加载 data/http.JSON 指纹、UA 轮换。
package core

import (
	"crypto/tls"
	"math/rand"
	"net/http"
	"time"

	"gosm/lib/utils"
)

// HTTPClient 封装的 HTTP 客户端
type HTTPClient struct {
	client     *http.Client
	userAgents []string
	mu         struct {
		randSeed int
	}
}

// NewHTTPClient 创建 HTTP 客户端
func NewHTTPClient(timeout time.Duration) *HTTPClient {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	c := &HTTPClient{
		client: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
				MaxIdleConns:        50,
				MaxIdleConnsPerHost: 10,
				IdleConnTimeout:     30 * time.Second,
			},
		},
	}
	// 加载内嵌 UA
	if res := utils.GetResources(); res != nil {
		c.userAgents = res.UserAgents
	}
	return c
}

// Get 发送 GET 请求，自动附加随机 UA
func (c *HTTPClient) Get(url string) (*http.Response, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.RandomUA())
	return c.client.Do(req)
}

// Post 发送 POST 请求
func (c *HTTPClient) Post(url, contentType string, body interface{}) (*http.Response, error) {
	req, err := http.NewRequest("POST", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.RandomUA())
	req.Header.Set("Content-Type", contentType)
	return c.client.Do(req)
}

// RandomUA 随机 User-Agent
func (c *HTTPClient) RandomUA() string {
	if len(c.userAgents) == 0 {
		return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) gosm/1.0"
	}
	return c.userAgents[rand.Intn(len(c.userAgents))]
}

// MatchHTTPFingerprint 匹配 HTTP 服务器指纹
func MatchHTTPFingerprint(serverHeader, body string) []string {
	var matches []string
	res := utils.GetResources()
	if res == nil {
		return matches
	}
	for _, fp := range res.HTTPFingerprints {
		if utils.MatchResponse(serverHeader+body, []string{fp.Pattern}) {
			matches = append(matches, fp.Name)
		}
	}
	return matches
}

// MatchWebFingerprint 匹配 Web 应用指纹
func MatchWebFingerprint(body string) []string {
	var matches []string
	res := utils.GetResources()
	if res == nil {
		return matches
	}
	for _, fp := range res.WebFingerprints {
		if utils.MatchResponse(body, []string{fp.Pattern}) {
			matches = append(matches, fp.Name)
		}
	}
	return matches
}
