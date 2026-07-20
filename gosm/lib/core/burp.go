// Package core: burp.go 被动代理服务器。
// 监听配置端口，接收 Burp/httpx 转发的请求，集成被动扫描模块，
// 对经过代理的流量实时分析，发现漏洞后推送前端。
// 支持 CONNECT 隧道处理 HTTPS。
package core

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"gosm/lib/utils"
)

// BurpProxy 被动代理服务器
type BurpProxy struct {
	port     int
	upstream string
	server   *http.Server
	ln       net.Listener
	logger   *MemoryLogger
	store    *ResultStore
	onFinding func(utils.Finding)
	mu       sync.Mutex
	running  bool
}

// NewBurpProxy 创建被动代理
func NewBurpProxy(port int, upstream string, store *ResultStore, logger *MemoryLogger) *BurpProxy {
	return &BurpProxy{
		port:     port,
		upstream: upstream,
		logger:   logger,
		store:    store,
	}
}

// SetFindingCallback 设置发现回调
func (p *BurpProxy) SetFindingCallback(cb func(utils.Finding)) {
	p.onFinding = cb
}

// Start 启动代理
func (p *BurpProxy) Start() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.running {
		return fmt.Errorf("proxy already running")
	}

	addr := fmt.Sprintf("127.0.0.1:%d", p.port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen failed: %w", err)
	}
	p.ln = ln
	p.running = true

	p.server = &http.Server{
		Handler:           http.HandlerFunc(p.handleRequest),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		if err := p.server.Serve(ln); err != nil && err != http.ErrServerClosed {
			if p.logger != nil {
				p.logger.Errorf("proxy server error: %v", err)
			}
		}
	}()

	if p.logger != nil {
		p.logger.Infof("passive proxy listening on %s", addr)
	}
	return nil
}

// Stop 停止代理
func (p *BurpProxy) Stop() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.running {
		return nil
	}
	p.running = false
	if p.server != nil {
		return p.server.Close()
	}
	return nil
}

// Port 返回实际监听端口
func (p *BurpProxy) Port() int {
	if p.ln == nil {
		return p.port
	}
	return p.ln.Addr().(*net.TCPAddr).Port
}

// handleRequest 处理代理请求
func (p *BurpProxy) handleRequest(w http.ResponseWriter, r *http.Request) {
	// 处理 CONNECT 隧道（HTTPS）
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}

	// 处理普通 HTTP 请求
	p.handleHTTP(w, r)
}

// handleConnect 处理 HTTPS CONNECT 隧道
func (p *BurpProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Host
	if target == "" {
		target = r.Host
	}
	if !strings.Contains(target, ":") {
		target += ":443"
	}

	dstConn, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
	hj, ok := w.(http.Hijacker)
	if !ok {
		dstConn.Close()
		return
	}
	srcConn, _, err := hj.Hijack()
	if err != nil {
		dstConn.Close()
		return
	}
	go pipe(dstConn, srcConn)
	go pipe(srcConn, dstConn)
}

func pipe(dst, src net.Conn) {
	defer dst.Close()
	defer src.Close()
	io.Copy(dst, src)
}

// handleHTTP 处理 HTTP 请求并执行被动扫描
func (p *BurpProxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	// 转发请求到上游
	var resp *http.Response
	var err error

	if p.upstream != "" {
		// 使用上游代理
		transport := &http.Transport{
			Proxy:           http.ProxyURL(mustParseURL(p.upstream)),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		}
		client := &http.Client{Transport: transport, Timeout: 30 * time.Second}
		resp, err = client.Do(r)
	} else {
		// 直接请求
		transport := &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		}
		client := &http.Client{Transport: transport, Timeout: 30 * time.Second}
		resp, err = client.Do(r)
	}

	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		if p.logger != nil {
			p.logger.Warnf("proxy request failed: %v", err)
		}
		return
	}
	defer resp.Body.Close()

	// 被动扫描
	findings := utils.AnalyzeTraffic(r, resp)
	for _, f := range findings {
		if p.logger != nil {
			p.logger.Infof("[passive] %s: %s (%s)", f.Type, f.Name, f.URL)
		}
		if p.onFinding != nil {
			p.onFinding(f)
		}
	}

	// 转发响应给客户端
	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

func copyHeaders(dst, src http.Header) {
	for k, vs := range src {
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

func mustParseURL(s string) *url.URL {
	if u, err := url.Parse(s); err == nil {
		return u
	}
	return nil
}
