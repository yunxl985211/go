package utils

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gosm/lib/config"
	"gosm/lib/core"
)

// BedongEngine 被动式漏洞扫描引擎。
// 通过流量镜像、代理转发解析 HTTP 流量，被动提取请求与响应中的漏洞特征与风险点。
// 全程不主动向目标发包，适用于需要隐蔽检测的场景。
type BedongEngine struct {
	eng    *core.Engine
	cfg    *config.Config
	logger core.Logger

	// 流量来源：代理 / 镜像
	proxyListener  net.Listener
	mirrorListener net.Listener
	running        atomic.Bool
	wg             sync.WaitGroup

	// 流量回调（来自 Burp 联动）
	burpFlowCh chan *core.TrafficFlow

	// 被动检测规则集
	rules []*PassiveRule

	// 统计
	stats *BedongStats
}

// BedongStats 被动扫描统计
type BedongStats struct {
	FlowsReceived  atomic.Int64
	FlowsProcessed atomic.Int64
	VulnsFound     atomic.Int64
	AssetsAdded    atomic.Int64
	ActiveConns    atomic.Int64
}

// PassiveRule 被动检测规则
type PassiveRule struct {
	ID          string
	Name        string
	Category    string
	Risk        core.RiskLevel
	// 匹配条件
	MatchMethod string            // 请求方法过滤，为空表示全部
	MatchHeader map[string]string // 请求头匹配
	MatchBody   []string          // 请求体关键字
	MatchResp   []string          // 响应关键字
	MatchStatus []int             // 响应状态码
	// 提取
	ExtractAsset bool // 是否提取资产信息
}

// NewBedongEngine 创建被动扫描引擎
func NewBedongEngine(eng *core.Engine, cfg *config.Config) *BedongEngine {
	b := &BedongEngine{
		eng:        eng,
		cfg:        cfg,
		logger:     eng.Logger(),
		burpFlowCh: make(chan *core.TrafficFlow, 1024),
		rules:      DefaultPassiveRules(),
		stats:      &BedongStats{},
	}
	return b
}

// Start 启动被动扫描引擎
func (b *BedongEngine) Start(ctx context.Context) error {
	if !b.cfg.Passive.Enable {
		b.logger.Infof("bedong: passive scan disabled")
		return nil
	}

	// 启动代理模式
	if err := b.startProxy(ctx); err != nil {
		b.logger.Warnf("bedong: start proxy on %s: %v", b.cfg.Passive.ProxyAddr, err)
	}

	// 启动镜像模式
	if err := b.startMirror(ctx); err != nil {
		b.logger.Warnf("bedong: start mirror on %s: %v", b.cfg.Passive.MirrorAddr, err)
	}

	// 订阅 Burp 联动流量
	if b.cfg.Burp.Enable {
		b.eng.Burp().OnTraffic(func(flow *core.TrafficFlow) {
			select {
			case b.burpFlowCh <- flow:
			default:
				b.logger.Warnf("bedong: burp flow channel full, dropping")
			}
		})
	}

	// 启动流量处理循环
	b.running.Store(true)
	b.wg.Add(1)
	go b.flowLoop(ctx)

	b.logger.Infof("bedong: passive scan engine started (proxy=%s, mirror=%s)",
		b.cfg.Passive.ProxyAddr, b.cfg.Passive.MirrorAddr)
	return nil
}

// Stop 停止被动扫描引擎
func (b *BedongEngine) Stop() {
	if !b.running.Swap(false) {
		return
	}
	if b.proxyListener != nil {
		_ = b.proxyListener.Close()
	}
	if b.mirrorListener != nil {
		_ = b.mirrorListener.Close()
	}
	b.wg.Wait()
}

// startProxy 启动代理模式监听
func (b *BedongEngine) startProxy(ctx context.Context) error {
	ln, err := net.Listen("tcp", b.cfg.Passive.ProxyAddr)
	if err != nil {
		return err
	}
	b.proxyListener = ln
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				if !b.running.Load() {
					return
				}
				continue
			}
			if !b.running.Load() {
				conn.Close()
				return
			}
			b.wg.Add(1)
			go func(c net.Conn) {
				defer b.wg.Done()
				b.handleProxyConn(ctx, c)
			}(conn)
		}
	}()
	return nil
}

// startMirror 启动流量镜像监听
// 镜像模式下，接收外部传入的原始 HTTP 流量并解析
func (b *BedongEngine) startMirror(ctx context.Context) error {
	ln, err := net.Listen("tcp", b.cfg.Passive.MirrorAddr)
	if err != nil {
		return err
	}
	b.mirrorListener = ln
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				if !b.running.Load() {
					return
				}
				continue
			}
			if !b.running.Load() {
				conn.Close()
				return
			}
			b.wg.Add(1)
			go func(c net.Conn) {
				defer b.wg.Done()
				b.handleMirrorConn(ctx, c)
			}(conn)
		}
	}()
	return nil
}

// handleProxyConn 处理代理连接
// 与 Burp 联动代理不同，此处作为标准 HTTP 代理，
// 转发流量的同时进行被动检测
func (b *BedongEngine) handleProxyConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	b.stats.ActiveConns.Add(1)
	defer b.stats.ActiveConns.Add(-1)

	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	line = strings.TrimRight(line, "\r\n")
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 3 {
		return
	}
	method, rawURL, _ := parts[0], parts[1], parts[2]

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
		if _, err := fmt.Sscanf(cl, "%d", &length); err == nil && length > 0 && length < int(b.cfg.Passive.MaxBodySize) {
			body = make([]byte, length)
			_, _ = br.Read(body)
		}
	}

	flow := &core.TrafficFlow{
		ID:       fmt.Sprintf("bedong-%d", b.stats.FlowsReceived.Add(1)),
		Time:     time.Now(),
		ClientIP: remoteAddr(conn),
		Method:   method,
		URL:      rawURL,
		Headers:  headers,
		Body:     body,
		Source:   "proxy",
	}
	if parsed, err := url.Parse(rawURL); err == nil && parsed != nil {
		flow.Host = parsed.Host
		flow.Path = parsed.Path
		flow.Query = parsed.RawQuery
	}
	b.stats.FlowsReceived.Add(1)

	// 转发到目标（代理模式需要把响应回写给客户端）
	// 此处简化：仅做被动检测，不实际转发
	// 实际转发逻辑与 Burp 联动模块类似，由调用方决定是否启用
	b.processFlow(flow)

	// 响应占位
	_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
}

// handleMirrorConn 处理镜像流量
// 镜像流量是已经抓取的原始 HTTP 请求/响应，直接解析
func (b *BedongEngine) handleMirrorConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	b.stats.ActiveConns.Add(1)
	defer b.stats.ActiveConns.Add(-1)

	// 镜像协议：第一行为 "MIRROR <method> <url>"，之后是标准 HTTP 请求格式
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	line = strings.TrimRight(line, "\r\n")
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 3 {
		return
	}
	method, rawURL := parts[1], parts[2]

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
		if _, err := fmt.Sscanf(cl, "%d", &length); err == nil && length > 0 && length < int(b.cfg.Passive.MaxBodySize) {
			body = make([]byte, length)
			_, _ = br.Read(body)
		}
	}

	flow := &core.TrafficFlow{
		ID:       fmt.Sprintf("bedong-mirror-%d", b.stats.FlowsReceived.Add(1)),
		Time:     time.Now(),
		ClientIP: remoteAddr(conn),
		Method:   method,
		URL:      rawURL,
		Headers:  headers,
		Body:     body,
		Source:   "mirror",
	}
	if parsed, err := url.Parse(rawURL); err == nil && parsed != nil {
		flow.Host = parsed.Host
		flow.Path = parsed.Path
		flow.Query = parsed.RawQuery
	}
	b.stats.FlowsReceived.Add(1)
	b.processFlow(flow)
}

// flowLoop 流量处理循环
// 处理来自 Burp 联动的流量与代理/镜像流量
func (b *BedongEngine) flowLoop(ctx context.Context) {
	defer b.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case flow, ok := <-b.burpFlowCh:
			if !ok {
				return
			}
			b.processFlow(flow)
		}
	}
}

// processFlow 处理单条流量，应用所有被动检测规则
func (b *BedongEngine) processFlow(flow *core.TrafficFlow) {
	b.stats.FlowsProcessed.Add(1)

	// 资产提取
	if flow.Host != "" {
		asset := &core.Asset{
			Type:    "host",
			Target:  flow.Host,
			Service: "http",
			FoundBy: "passive",
		}
		b.eng.Assets().Upsert(asset)
		b.stats.AssetsAdded.Add(1)
	}
	if flow.URL != "" && flow.Path != "" {
		// 提取接口资产
		asset := &core.Asset{
			Type:    "url",
			Target:  flow.URL,
			FoundBy: "passive",
		}
		b.eng.Assets().Upsert(asset)
	}

	// 应用规则
	for _, rule := range b.rules {
		if b.matchRule(flow, rule) {
			r := b.buildResult(flow, rule)
			if _, added := b.eng.Results().Add(r); added {
				b.stats.VulnsFound.Add(1)
				b.eng.Events().Log(core.EventLogEntry{
					Level:   "warn",
					Type:    "passive_finding",
					Message: fmt.Sprintf("被动发现: %s @ %s", r.Name, r.URL),
				})
			}
		}
	}
}

// matchRule 检查流量是否匹配规则
func (b *BedongEngine) matchRule(flow *core.TrafficFlow, rule *PassiveRule) bool {
	if rule.MatchMethod != "" && !strings.EqualFold(flow.Method, rule.MatchMethod) {
		return false
	}
	// 头部匹配
	for k, v := range rule.MatchHeader {
		fv, ok := flow.Headers[k]
		if !ok {
			return false
		}
		if !strings.Contains(strings.ToLower(fv), strings.ToLower(v)) {
			return false
		}
	}
	// 请求体匹配
	bodyText := strings.ToLower(string(flow.Body))
	for _, kw := range rule.MatchBody {
		if !strings.Contains(bodyText, strings.ToLower(kw)) {
			return false
		}
	}
	// 响应匹配
	respText := strings.ToLower(string(flow.RespBody))
	for _, kw := range rule.MatchResp {
		if !strings.Contains(respText, strings.ToLower(kw)) {
			return false
		}
	}
	// 状态码匹配
	if len(rule.MatchStatus) > 0 {
		matched := false
		for _, sc := range rule.MatchStatus {
			if flow.RespStatus == sc {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// buildResult 根据规则与流量构建结果
func (b *BedongEngine) buildResult(flow *core.TrafficFlow, rule *PassiveRule) *core.Result {
	r := &core.Result{
		Name:     rule.Name,
		Category: rule.Category,
		Risk:     rule.Risk,
		Status:   core.ResultStatusSuspected,
		Target:   flow.Host,
		URL:      flow.URL,
		Method:   flow.Method,
		Evidence: []core.Evidence{
			{
				Type:   "request",
				Title:  "原始请求",
				Detail: fmt.Sprintf("%s %s\nHost: %s", flow.Method, flow.URL, flow.Host),
			},
		},
		Remediation: core.Remediation{
			Summary: "请人工复核该流量，确认是否存在安全风险。",
		},
	}
	if len(flow.Body) > 0 {
		r.Evidence = append(r.Evidence, core.Evidence{
			Type:   "payload",
			Title:  "请求体",
			Detail: string(flow.Body),
		})
	}
	if len(flow.RespBody) > 0 {
		r.Evidence = append(r.Evidence, core.Evidence{
			Type:   "response",
			Title:  "响应体",
			Detail: string(flow.RespBody),
		})
	}
	return r
}

// Stats 返回统计
func (b *BedongEngine) Stats() *BedongStats {
	return b.stats
}

// remoteAddr 取远端地址
func remoteAddr(conn net.Conn) string {
	if conn == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return conn.RemoteAddr().String()
	}
	return host
}

// DefaultPassiveRules 默认被动检测规则集
// 覆盖：敏感信息泄露、明文传输、弱密码提交、SQL 注入尝试、XSS 尝试等
func DefaultPassiveRules() []*PassiveRule {
	return []*PassiveRule{
		{
			ID:       "passive-sqli-attempt",
			Name:     "SQL 注入尝试",
			Category: "sql_injection",
			Risk:     core.RiskHigh,
			MatchBody: []string{"' or '1'='1", "union select", "/*", "xp_cmdshell", "information_schema"},
			MatchResp: []string{"sql syntax", "mysql_fetch", "ora-", "odbc", "sqlserver"},
		},
		{
			ID:       "passive-xss-attempt",
			Name:     "XSS 尝试",
			Category: "xss",
			Risk:     core.RiskMedium,
			MatchBody: []string{"<script", "javascript:", "onerror=", "onload=", "<img src=x"},
		},
		{
			ID:       "passive-weak-password",
			Name:     "弱密码提交",
			Category: "weak_password",
			Risk:     core.RiskHigh,
			MatchBody: []string{"password=123456", "password=admin", "passwd=123456", "password=admin123"},
		},
		{
			ID:       "passive-plaintext-auth",
			Name:     "明文传输敏感信息",
			Category: "info_leak",
			Risk:     core.RiskMedium,
			MatchBody: []string{"password=", "passwd=", "credit_card=", "ssn="},
		},
		{
			ID:       "passive-sensitive-path",
			Name:     "敏感路径访问",
			Category: "info_leak",
			Risk:     core.RiskLow,
			MatchResp: []string{"/.git/", "/.svn/", "/.env", "/web.config", "/wp-config.php"},
		},
		{
			ID:       "passive-server-error",
			Name:     "服务器错误信息泄露",
			Category: "info_leak",
			Risk:     core.RiskLow,
			MatchStatus: []int{500, 502, 503},
			MatchResp: []string{"stack trace", "exception", "traceback", "fatal error"},
		},
		{
			ID:       "passive-csrf-missing",
			Name:     "CSRF 防护缺失",
			Category: "csrf",
			Risk:     core.RiskMedium,
			MatchMethod: "POST",
		},
		{
			ID:       "passive-info-leak-header",
			Name:     "敏感响应头泄露",
			Category: "info_leak",
			Risk:     core.RiskInfo,
			MatchHeader: map[string]string{"X-Powered-By": "*"},
		},
		{
			ID:       "passive-idor-attempt",
			Name:     "IDOR 越权尝试",
			Category: "unauth",
			Risk:     core.RiskHigh,
			MatchBody: []string{"id=1", "uid=1", "user_id=1", "account=1"},
		},
		{
			ID:       "passive-command-injection",
			Name:     "命令注入尝试",
			Category: "rce",
			Risk:     core.RiskCritical,
			MatchBody: []string{";cat /etc/passwd", "|whoami", "$(whoami)", ";id", "&whoami"},
		},
	}
}
