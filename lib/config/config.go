// Package config 提供 GOSM 全局配置的加载与管理。
// 仅作为 controller 包编译依赖的最小桩实现，完整字段与加载逻辑待后续补充。
package config

// Config 表示 GOSM 的全局运行配置。
type Config struct {
	// TODO: 补充 API 监听地址、扫描默认参数、日志级别等配置字段
}

// Load 加载全局配置（默认配置与用户配置合并，仅驻留内存）。
func Load() (*Config, error) {
	// TODO: 读取内置默认配置，合并用户配置文件，返回 Config 实例
	return &Config{}, nil
}
