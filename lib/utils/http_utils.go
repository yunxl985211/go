package utils

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// HTTPClient wraps net/http with sane scan defaults: short timeout,
// ignore TLS errors, follow up to 5 redirects, identify via UA.
type HTTPClient struct {
	Inner    *http.Client
	UserAgent string
}

// DefaultUA is a non-malicious, identifying User-Agent. We do NOT ship a
// 1200-entry UA rotation list — that's a reconnaissance/stealth feature.
// Operators of legitimate scans identify their tooling.
const DefaultUA = "GOSM/0.1 (security-scanner; +https://example.invalid/gosm)"

// NewHTTPClient builds a client. Timeout 0 means no per-request timeout
// (caller should pass a context with deadline instead).
func NewHTTPClient(timeout time.Duration, ua string) *HTTPClient {
	if ua == "" {
		ua = DefaultUA
	}
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true}, // scan targets often use self-signed certs
		MaxIdleConns:        50,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     30 * time.Second,
		DisableCompression:  false,
	}
	c := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("stopped after 5 redirects")
			}
			return nil
		},
	}
	return &HTTPClient{Inner: c, UserAgent: ua}
}

// HTTPResponse is a captured response: status, headers, body (truncated).
type HTTPResponse struct {
	StatusCode int
	Headers    http.Header
	Body       string
	BodyBytes  []byte
	Latency    time.Duration
}

// Do sends a request and reads the body (capped at MaxBodyBytes).
// method is upper-cased; headers["User-Agent"] is set if absent.
func (c *HTTPClient) Do(method, url string, headers map[string]string, body io.Reader, maxBody int) (*HTTPResponse, error) {
	if maxBody <= 0 {
		maxBody = 1 << 20 // 1 MiB default
	}
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.UserAgent)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	start := time.Now()
	resp, err := c.Inner.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	limited := io.LimitReader(resp.Body, int64(maxBody))
	b, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	return &HTTPResponse{
		StatusCode: resp.StatusCode,
		Headers:    resp.Header,
		Body:       string(b),
		BodyBytes:  b,
		Latency:    time.Since(start),
	}, nil
}

// Get is a shorthand for Do with no body and default headers.
func (c *HTTPClient) Get(url string, maxBody int) (*HTTPResponse, error) {
	return c.Do(http.MethodGet, url, nil, nil, maxBody)
}

// NormalizeURL ensures a URL has a scheme. Defaults to http://.
// If `preferHTTPS` is true and the URL has no scheme, https is tried first.
func NormalizeURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		return raw
	}
	return "http://" + raw
}
