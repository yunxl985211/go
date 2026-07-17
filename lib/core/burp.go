package core

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gosm/lib/config"
)

// BurpLinkage Burp Suite 双向联动模块。
// 既能将扫描任务主动推送至 Burp Suite 进行深度手工测试，
// 也可以接收 Burp 代理的 HTTP 流量，实时进行被动漏洞检测。
type BurpLinkage struct {
	eng     *Engine
	cfg     config.BurpConfig
	logger  Logger

	// 接收模式：本地代理服务
	proxyListener net.Listener
	proxyRunning  atomic.Bool
	proxyWG       sync.WaitGroup

	// 流量回调
	onTraffic func(*TrafficFlow)

	// 推送模式：HTTP 客户端
	pushClient *http.Client

	// 统计
	stats *BurpStats
}

// BurpStats Burp 联动统计
type BurpStats struct {
	PushedCount   atomic.Int64 // 推送至 Burp 的数量
	ReceivedCount atomic.Int64 // 从 Burp 接收的流量数
	ActiveFlows   atomic.Int64 // 当前处理中的流量
	PushErrors    atomic.Int64
}

// TrafficFlow 流量记录，被动扫描的基础数据
type TrafficFlow struct {
	ID        string            `json:"id"`
	Time      time.Time         `json:"time"`
	ClientIP  string            `json:"client_ip"`
	Method    string            `json:"method"`
	URL       string            `json:"url"`
	Host      string            `json:"host"`
	Path      string            `json:"path"`
	Query     string            `json:"query"`
	Headers   map[string]string `json:"headers"`
	Body      []byte            `json:"body,omitempty"`
	Source    string            `json:"source"` // burp/manual/mirror
	// 响应（异步填充）
	RespStatus  int               `json:"resp_status,omitempty"`
	RespHeaders map[string]string `json:"resp_headers,omitempty"`
	RespBody    []byte            `json:"resp_body,omitempty"`
}

// NewBurpLinkage 创建 Burp 联动模块
func NewBurpLinkage(eng *Engine, cfg config.BurpConfig) *BurpLinkage {
	b := &BurpLinkage{
		eng:    eng,
		cfg:    cfg,
		logger: eng.logger,
		stats:  &BurpStats{},
		pushClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
	return b
}

// Start 启动 Burp 联动（如配置启用）
func (b *BurpLinkage) Start(ctx context.Context) error {
	if !b.cfg.Enable {
		b.logger.Infof("burp linkage disabled")
		return nil
	}
	// 启动接收代理
	if err := b.startProxy(ctx); err != nil {
		return fmt.Errorf("start burp proxy: %w", err)
	}
	b.logger.Infof("burp linkage started, listen=%s, api=%s", b.cfg.ListenAddr, b.cfg.APIBase)
	return nil
}

// Stop 停止 Burp 联动
func (b *BurpLinkage) Stop() {
	if b.proxyRunning.Swap(false) {
		if b.proxyListener != nil {
			_ = b.proxyListener.Close()
		}
		b.proxyWG.Wait()
	}
}

// startProxy 启动本地代理服务接收 Burp 转发流量
func (b *BurpLinkage) StartProxy(ctx context.Context) error {
	return b.startProxy(ctx)
}

// startProxy 内部启动代理
func (b *BurpLinkage) startProxy(ctx context.Context) error {
	ln, err := net.Listen("tcp", b.cfg.ListenAddr)
	if err != nil {
		return err
	}
	b.proxyListener = ln
	b.proxyRunning.Store(true)
	b.proxyWG.Add(1)
	go func() {
		defer b.proxyWG.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				if !b.proxyRunning.Load() {
					return
				}
				b.logger.Warnf("burp proxy accept: %v", err)
				continue
			}
			if !b.proxyRunning.Load() {
				conn.Close()
				return
			}
			b.proxyWG.Add(1)
			go func(c net.Conn) {
				defer b.proxyWG.Done()
				b.handleProxyConn(ctx, c)
			}(conn)
		}
	}()
	return nil
}

// handleProxyConn 处理一条代理连接
// 支持 HTTP CONNECT 隧道（HTTPS）与普通 HTTP 代理转发
func (b *BurpLinkage) handleProxyConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	// 读取请求行
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	line = strings.TrimRight(line, "\r\n")
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 3 {
		return
	}
	method, rawURL, proto := parts[0], parts[1], parts[2]
	_ = proto

	// 读取头部
	headers := make(map[string]string)
	for {
		hl, err := br.ReadString('\n')
		if err != nil {
			return
		}
		hl = strings.TrimRight(hl, "\r\n")
		if hl == "" {
			break
		}
		idx := strings.Index(hl, ":")
		if idx < 0 {
			continue
		}
		headers[strings.TrimSpace(hl[:idx])] = strings.TrimSpace(hl[idx+1:])
	}

	var body []byte
	if cl := headers["Content-Length"]; cl != "" {
		var length int
		if _, err := fmt.Sscanf(cl, "%d", &length); err == nil && length > 0 {
			body = make([]byte, length)
			_, _ = io.ReadFull(br, body)
		}
	}

	flow := &TrafficFlow{
		ID:       generateFlowID(),
		Time:     time.Now(),
		ClientIP: remoteIP(conn),
		Method:   method,
		Headers:  headers,
		Body:     body,
		Source:   "burp",
	}

	// CONNECT 隧道：HTTPS 流量，此处仅做记录后建立盲转
	if method == "CONNECT" {
		flow.URL = "https://" + rawURL + "/"
		flow.Host = rawURL
		// 告知客户端隧道已建立
		_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		// 无法解密 HTTPS（需要 MITM 证书），这里仅记录元数据
		b.dispatchFlow(flow)
		// 简单字节级双向转发
		b.blindForward(conn, rawURL)
		return
	}

	// 普通 HTTP 请求：解析 URL 并转发
	parsed, err := url.Parse(rawURL)
	if err != nil {
		flow.URL = rawURL
	} else {
		flow.URL = rawURL
		flow.Host = parsed.Host
		flow.Path = parsed.Path
		flow.Query = parsed.RawQuery
	}

	// 转发到真实目标并捕获响应
	resp, err := b.forwardHTTP(method, rawURL, headers, body)
	if err != nil {
		b.logger.Warnf("burp forward %s %s: %v", method, rawURL, err)
		_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
		b.dispatchFlow(flow)
		return
	}
	defer resp.Body.Close()

	flow.RespStatus = resp.StatusCode
	flow.RespHeaders = flattenHeaders(resp.Header)
	respBody, _ := io.ReadAll(resp.Body)
	flow.RespBody = respBody

	// 把响应回写给客户端
	resp.Write(conn)
	b.dispatchFlow(flow)
}

// forwardForward 转发 HTTP 请求到真实目标
func (b *BurpLinkage) forwardHTTP(method, rawURL string, headers map[string]string, body []byte) (*http.Response, error) {
	req, err := http.NewRequest(method, rawURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		// 跳过 hop-by-hop 头
		if strings.EqualFold(k, "Proxy-Connection") {
			continue
		}
		req.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return client.Do(req)
}

// blindForward 盲转（CONNECT 隧道无法解密，纯字节级转发）
func (b *BurpLinkage) blindForward(client net.Conn, target string) {
	server, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		return
	}
	defer server.Close()
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(server, client)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, server)
		done <- struct{}{}
	}()
	<-done
}

// dispatchFlow 派发流量到监听器（被动扫描引擎会订阅）
func (b *BurpLinkage) dispatchFlow(flow *TrafficFlow) {
	b.stats.ReceivedCount.Add(1)
	b.stats.ActiveFlows.Add(1)
	defer b.stats.ActiveFlows.Add(-1)
	if b.onTraffic != nil {
		b.onTraffic(flow)
	}
}

// OnTraffic 注册流量监听器
func (b *BurpLinkage) OnTraffic(fn func(*TrafficFlow)) {
	b.onTraffic = fn
}

// PushToBurp 主动推送目标至 Burp Suite
// target 格式：URL 或 IP:Port，会以 Repeater tab 形式打开
func (b *BurpLinkage) PushToBurp(ctx context.Context, target string, opts PushOptions) error {
	if !b.cfg.Enable {
		return fmt.Errorf("burp linkage disabled")
	}
	if b.cfg.APIBase == "" {
		return fmt.Errorf("burp api base not configured")
	}

	payload := map[string]any{
		"url":     target,
		"method":  opts.Method,
		"headers": opts.Headers,
		"body":    string(opts.Body),
		"mode":    opts.Mode, // repeater / intruder
	}
	data, _ := json.Marshal(payload)

	reqURL := strings.TrimRight(b.cfg.APIBase, "/") + "/v0.1/scan"
	req, err := http.NewRequestWithContext(ctx, "POST", reqURL, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if b.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+b.cfg.APIKey)
	}

	resp, err := b.pushClient.Do(req)
	if err != nil {
		b.stats.PushErrors.Add(1)
		return fmt.Errorf("burp push: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b.stats.PushErrors.Add(1)
		return fmt.Errorf("burp push http %d", resp.StatusCode)
	}
	b.stats.PushedCount.Add(1)
	b.logger.Infof("pushed to burp: %s (mode=%s)", target, opts.Mode)
	return nil
}

// PushResult 发现疑似漏洞时自动推送至 Burp
func (b *BurpLinkage) PushResult(r *Result) error {
	if !b.cfg.Enable || !b.cfg.PushOnFind {
		return nil
	}
	target := r.URL
	if target == "" {
		target = r.Target
	}
	return b.PushToBurp(context.Background(), target, PushOptions{
		Method: r.Method,
		Headers: map[string]string{
			"X-Gosm-Vuln": r.Name,
			"X-Gosm-Risk": string(r.Risk),
		},
		Body: nil,
		Mode: "repeater",
	})
}

// PushOptions 推送至 Burp 的选项
type PushOptions struct {
	Method  string            `json:"method"`
	Headers map[string]string `json:"headers"`
	Body    []byte            `json:"body"`
	Mode    string            `json:"mode"` // repeater / intruder
}

// Stats 返回统计
func (b *BurpLinkage) Stats() *BurpStats {
	return b.stats
}

// IsRunning 代理是否在运行
func (b *BurpLinkage) IsRunning() bool { return b.proxyRunning.Load() }

// flattenHeaders 展平 http.Header 为 map[string]string
func flattenHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		if len(v) > 0 {
			out[k] = v[0]
		}
	}
	return out
}

// remoteIP 提取远端 IP
func remoteIP(conn net.Conn) string {
	if conn == nil {
		return ""
	}
	addr := conn.RemoteAddr().String()
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

// flowIDCounter 流量 ID 计数器
var flowIDCounter atomic.Uint64

// generateFlowID 生成流量 ID
func generateFlowID() string {
	n := flowIDCounter.Add(1)
	return fmt.Sprintf("flow-%d-%d", time.Now().Unix(), n)
}
