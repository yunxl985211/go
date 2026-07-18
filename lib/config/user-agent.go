// Package config 文件 user-agent.go：UA 配置管理。
//
// 主要职责：
//   - 定义 User-Agent 池加载与轮换策略
//   - 提供随机 UA 与按浏览器类型获取 UA 的能力
package config

import "math/rand"

// UserAgentConfig 是 UA 配置结构体。
type UserAgentConfig struct {
	Pool     []string `json:"pool"`     // UA 池
	Rotate   bool     `json:"rotate"`   // 是否随机轮换
	Browsers []string `json:"browsers"` // 伪装浏览器类型
}

// UAPool 是 UA 池运行时管理器，支持随机获取与按浏览器类型获取。
type UAPool struct {
	cfg UserAgentConfig
}

// NewUAPool 根据给定配置创建 UA 池实例。
func NewUAPool(cfg UserAgentConfig) *UAPool {
	return &UAPool{cfg: cfg}
}

// Random 从 UA 池中随机返回一个 UA 字符串，池为空时返回空串。
func (p *UAPool) Random() string {
	if len(p.cfg.Pool) == 0 {
		return ""
	}
	return p.cfg.Pool[rand.Intn(len(p.cfg.Pool))]
}

// GetByBrowser 按浏览器类型返回对应 UA，未匹配时返回空串。
func (p *UAPool) GetByBrowser(browser string) string {
	// 骨架实现：后续按浏览器类型映射具体 UA
	if len(p.cfg.Pool) == 0 {
		return ""
	}
	return p.cfg.Pool[0]
}
