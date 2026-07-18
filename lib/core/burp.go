// Package core 文件 burp.go：Burp Suite 双向联动模块。
//
// 主要职责：
//   - 与 Burp Suite 双向数据同步
//   - 主动推送 Burp Repeater/Scanner
//   - 被动模式开启本地代理接收 Burp 转发流量
//   - HTTP/HTTPS 流量解析、被动漏洞检测
package core

import "context"

// BurpMode 表示 Burp 联动工作模式。
type BurpMode int

const (
	// BurpActive 主动模式。
	BurpActive BurpMode = iota
	// BurpPassive 被动模式。
	BurpPassive
)

// BurpProxyConfig 描述 Burp 被动代理监听配置。
type BurpProxyConfig struct {
	Addr    string
	Mode    BurpMode
	APIKey  string
	APIBase string
}

// BurpIntegration 封装与 Burp Suite 的双向联动能力。
type BurpIntegration struct {
	cfg BurpProxyConfig
}

// NewBurpIntegration 根据配置构造 Burp 联动实例。
func NewBurpIntegration(cfg BurpProxyConfig) *BurpIntegration {
	return &BurpIntegration{cfg: cfg}
}

// PushToRepeater 将指定目标推送到 Burp Repeater，stub 实现。
func (b *BurpIntegration) PushToRepeater(target string) error {
	return nil
}

// PushToScanner 将指定目标推送到 Burp Scanner，stub 实现。
func (b *BurpIntegration) PushToScanner(target string) error {
	return nil
}

// StartPassiveProxy 启动被动代理接收 Burp 转发流量，stub 实现。
func (b *BurpIntegration) StartPassiveProxy(ctx context.Context, addr string) error {
	return nil
}

// SyncSiteMap 与 Burp 同步站点地图，stub 实现。
func (b *BurpIntegration) SyncSiteMap() error {
	return nil
}
