// Package config 定义 User-Agent 配置管理。
// 本文件包含 UA 池加载、随机轮换、自定义 UA、伪装策略配置，
// 用于扫描过程中模拟真实浏览器流量，规避基于 UA 的检测。
package config

// UserAgentConfig 是 User-Agent 配置管理结构体。
type UserAgentConfig struct {
	// UAPool 内置 UA 池
	UAPool []string
	// CustomUA 用户自定义 UA 列表（优先于 UAPool）
	CustomUA []string
	// RotationStrategy 轮换策略（random、round-robin、fixed）
	RotationStrategy string
	// FixedUA 固定 UA（RotationStrategy 为 fixed 时生效）
	FixedUA string
	// DisguiseBrowser 伪装浏览器类型（chrome、firefox、safari、edge）
	DisguiseBrowser string
}

// NewUserAgentConfig 创建并返回默认的 UserAgentConfig 实例。
func NewUserAgentConfig() *UserAgentConfig {
	// TODO: 加载默认 UA 池（嵌入式内置常见浏览器 UA）
	return &UserAgentConfig{}
}

// NextUA 根据轮换策略返回下一个 User-Agent。
func (u *UserAgentConfig) NextUA() string {
	// TODO: 按 RotationStrategy 选择 UA
	// TODO: random 随机选取、round-robin 顺序轮换、fixed 返回 FixedUA
	return ""
}

// Validate 校验 UserAgentConfig 字段合法性。
func (u *UserAgentConfig) Validate() error {
	// TODO: 校验 RotationStrategy 取值在 {random, round-robin, fixed} 范围内
	// TODO: 若策略为 fixed，校验 FixedUA 非空
	return nil
}
