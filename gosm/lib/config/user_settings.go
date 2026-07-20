// Package config: user_settings.go 用户设置加载/保存。
// 注意：Go 后端不主动写文件，仅序列化为 JSON 由前端通过 Electron 写入用户数据目录。
package config

import (
	"encoding/json"
	"fmt"
)

// SerializeConfig 将配置序列化为 JSON 字节
func SerializeConfig(c *Config) ([]byte, error) {
	return json.MarshalIndent(c, "", "  ")
}

// DeserializeConfig 从 JSON 字节反序列化配置
func DeserializeConfig(data []byte) (*Config, error) {
	c := &Config{}
	if err := json.Unmarshal(data, c); err != nil {
		return nil, fmt.Errorf("deserialize config: %w", err)
	}
	return c, nil
}

// MergeFrom 用 src 覆盖 dst 中的非零值字段（简化版：直接替换）
func MergeFrom(dst, src *Config) *Config {
	if src == nil {
		return dst
	}
	if src.HTTP.Timeout > 0 {
		dst.HTTP.Timeout = src.HTTP.Timeout
	}
	if src.HTTP.UserAgent != "" {
		dst.HTTP.UserAgent = src.HTTP.UserAgent
	}
	if src.Scan.Concurrency > 0 {
		dst.Scan.Concurrency = src.Scan.Concurrency
	}
	if src.Brute.Concurrency > 0 {
		dst.Brute.Concurrency = src.Brute.Concurrency
	}
	if src.API.APIToken != "" {
		dst.API.Auth = true
		dst.API.APIToken = src.API.APIToken
	}
	return dst
}

// Validate 校验配置合法性
func Validate(c *Config) error {
	if c == nil {
		return fmt.Errorf("config is nil")
	}
	if c.Scan.Concurrency <= 0 {
		return fmt.Errorf("concurrency must be positive")
	}
	if c.Scan.Concurrency > 1000 {
		return fmt.Errorf("concurrency too large (>1000)")
	}
	if c.HTTP.Timeout <= 0 {
		return fmt.Errorf("http timeout must be positive")
	}
	if c.Brute.Concurrency > 100 {
		return fmt.Errorf("brute concurrency too large (>100)")
	}
	return nil
}

// Snapshot 返回当前配置的快照（深拷贝）
func Snapshot() *Config {
	c := GetGlobalConfig()
	// 简化处理：序列化再反序列化
	data, _ := SerializeConfig(c)
	snap, _ := DeserializeConfig(data)
	return snap
}
