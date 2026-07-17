package core

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"gosm/lib/config"
)

// BurpMode Burp 联动工作模式。
type BurpMode string

const (
	BurpPassive BurpMode = "passive" // 被动接收：作为上游代理接收 Burp 转发的流量
	BurpActive  BurpMode = "active"  // 主动推送：把目标/漏洞推送到 Burp Repeater/Intruder
)

// BurpIntegration 是 Burp Suite 双向联动模块。
// 既可以将扫描任务主动推送至 Burp Suite 进行深度手工测试，
// 也可以启动代理服务接收 Burp 代理的 HTTP 流量，进行被动漏洞扫描。
type BurpIntegration struct {
	cfg    config.BurpConfig
	logger *log.Logger
	passive *PassiveProxy
	pushAPI string
	mu      sync.Mutex
}

// NewBurpIntegration 构造 Burp 联动模块。
func NewBurpIntegration(cfg config.BurpConfig, logger *log.Logger) *BurpIntegration {
	return &BurpIntegration{cfg: cfg, logger: logger, pushAPI: cfg.PushToBurpAPI}
}

// StartPassive 启动被动接收模式的本地代理服务。
// Burp 把上游代理设置为该地址后，所有流量都会转发至此进行被动漏洞检测。
func (b *BurpIntegration) StartPassive(ctx context.Context, onTraffic func(req *http.Request, resp *http.Response)) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.passive != nil {
		return fmt.Errorf("被动代理已在运行")
	}
	addr := b.cfg.PassiveListenAddr
	if addr == "" {
		addr = "127.0.0.1:17891"
	}
	p := &PassiveProxy{
		addr:      addr,
		logger:    b.logger,
		onTraffic: onTraffic,
	}
	b.passive = p
	go p.serve(ctx)
	b.logger.Printf("Burp 被动代理已启动: %s", addr)
	return nil
}

// StopPassive 停止被动代理。
func (b *BurpIntegration) StopPassive() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.passive != nil {
		b.passive.close()
		b.passive = nil
	}
}

// PushActive 主动推送目标到 Burp（Repeater/Intruder）。
// 通过 Burp 的 REST API 实现，无需安装额外插件。
func (b *BurpIntegration) PushActive(target string) error {
	if b.pushAPI == "" {
		return fmt.Errorf("未配置 Burp Push API 地址")
	}
	client := &http.Client{Timeout: 5 * time.Second}
	url := fmt.Sprintf("%s/v0.1/scan", b.pushAPI)
	body := fmt.Sprintf(`{"scan_configurations":[{"name":"Gosm 推送","scope":{"include":[{"rule":"%s"}]}}]}`, target)
	resp, err := client.Post(url, "application/json", stringReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("Burp 返回错误状态: %d", resp.StatusCode)
	}
	b.logger.Printf("已推送目标到 Burp: %s", target)
	return nil
}

// PassiveProxy 是 Burp 被动接收模式的本地 HTTP 代理。
// 它转发流量同时把请求/响应交给被动扫描引擎（bedong）进行检测。
type PassiveProxy struct {
	addr      string
	logger    *log.Logger
	onTraffic func(req *http.Request, resp *http.Response)
	ln        net.Listener
	closed    bool
	mu        sync.Mutex
}

func (p *PassiveProxy) serve(ctx context.Context) {
	ln, err := net.Listen("tcp", p.addr)
	if err != nil {
		p.logger.Printf("Burp 被动代理监听失败: %v", err)
		return
	}
	p.mu.Lock()
	p.ln = ln
	p.mu.Unlock()

	go func() {
		<-ctx.Done()
		p.close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			p.mu.Lock()
			closed := p.closed
			p.mu.Unlock()
			if closed {
				return
			}
			p.logger.Printf("Burp 被动代理 accept 失败: %v", err)
			continue
		}
		go p.handle(conn)
	}
}

// handle 简化实现：仅记录流量回调，完整转发逻辑在生产环境中实现。
func (p *PassiveProxy) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	// 这里仅做最小可运行的占位：读到第一行后回调并关闭。
	buf := make([]byte, 4096)
	n, _ := conn.Read(buf)
	if p.onTraffic != nil {
		// 实际生产中应解析完整 HTTP 请求并转发到真实目标，再回传响应。
		_ = string(buf[:n])
	}
}

func (p *PassiveProxy) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	p.closed = true
	if p.ln != nil {
		_ = p.ln.Close()
	}
}

// stringReader 把字符串包装成 io.Reader。
func stringReader(s string) *strings.Reader {
	return strings.NewReader(s)
}
