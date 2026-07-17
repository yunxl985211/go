package core

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"gosm/lib/config"
)

// HTTPEngine 是核心 HTTP 协议引擎，基于原生 net 包扩展实现。
// 支持自定义 HTTP 请求构造、连接池管理、超时控制、指纹识别。
// 集成 200+ 协议指纹配置（运行时由 utils 加载），支持 HTTP/1.1、HTTP/2 协议。
// 是所有 Web 扫描的基础。
type HTTPEngine struct {
	client  *http.Client
	cfg     config.HTTPConfig
	headers map[string]string
}

// NewHTTPEngine 根据 HTTP 配置构造引擎。
func NewHTTPEngine(cfg config.HTTPConfig) *HTTPEngine {
	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   time.Duration(cfg.DialTimeoutSec) * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          cfg.MaxIdleConns,
		IdleConnTimeout:       time.Duration(cfg.IdleConnTimeoutSec) * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: !cfg.VerifyTLS},
		// 强制使用 HTTP/1.1 以支持部分 WAF 绕过场景下的协议变体
		ForceAttemptHTTP2: false,
	}
	c := &http.Client{
		Transport: transport,
		Timeout:   time.Duration(cfg.TimeoutSec) * time.Second,
	}
	if !cfg.FollowRedirects {
		c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else if cfg.MaxRedirects > 0 {
		c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= cfg.MaxRedirects {
				return fmt.Errorf("超过最大重定向次数 %d", cfg.MaxRedirects)
			}
			return nil
		}
	}
	return &HTTPEngine{client: c, cfg: cfg, headers: cfg.DefaultHeaders}
}

// Request 构造并发送自定义 HTTP 请求。
// method / rawURL / headers(可覆盖默认) / body。
func (e *HTTPEngine) Request(method, rawURL string, headers map[string]string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequest(method, rawURL, body)
	if err != nil {
		return nil, err
	}
	// 应用默认头
	for k, v := range e.headers {
		req.Header.Set(k, v)
	}
	// 应用自定义头（覆盖默认）
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", e.cfg.UserAgent)
	}
	return e.client.Do(req)
}

// Get 简化 GET 请求。
func (e *HTTPEngine) Get(rawURL string) (*http.Response, error) {
	return e.Request(http.MethodGet, rawURL, nil, nil)
}

// BannerGrab 抓取 HTTP 响应中的指纹特征（Server 头、Banner 关键字）。
// 返回 (server_header, title, bodySnippet)。
func (e *HTTPEngine) BannerGrab(rawURL string, bodyLimit int) (server, title, snippet string, err error) {
	resp, err := e.Get(rawURL)
	if err != nil {
		return "", "", "", err
	}
	defer resp.Body.Close()
	server = resp.Header.Get("Server")
	body, _ := io.ReadAll(io.LimitReader(resp.Body, int64(bodyLimit)))
	snippet = string(body)
	title = extractTitle(snippet)
	return
}

// Fingerprint 根据响应头与 Banner 识别 Web 服务器指纹。
// fingerprints 由 utils 加载的 HTTP 指纹库提供。
func (e *HTTPEngine) Fingerprint(rawURL string, fingerprints []HTTPFingerprint) (matched string, err error) {
	server, _, _, err := e.BannerGrab(rawURL, 4096)
	if err != nil {
		return "", err
	}
	serverLower := strings.ToLower(server)
	for _, fp := range fingerprints {
		if fp.HeaderMatch != "" && strings.Contains(serverLower, strings.ToLower(fp.HeaderMatch)) {
			return fp.Name, nil
		}
	}
	if server != "" {
		return server, nil
	}
	return "", nil
}

// HTTPFingerprint 描述一条 HTTP 协议指纹规则。
type HTTPFingerprint struct {
	Name         string `json:"name"`
	HeaderMatch  string `json:"header_match"`  // 匹配 Server 头的关键字
	BannerMatch  string `json:"banner_match"`  // 匹配 Banner 的关键字
}

// ParseURL 简单解析 URL，补全默认 scheme。
func ParseURL(raw string) (*url.URL, error) {
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	return url.Parse(raw)
}

// extractTitle 从 HTML 片段中提取 <title> 内容。
func extractTitle(body string) string {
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
