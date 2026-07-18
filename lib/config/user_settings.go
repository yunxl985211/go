// Package config 文件 user_settings.go：用户自定义配置内存存储。
//
// 主要职责：
//   - 提供用户层运行时自定义配置的内存存储结构 UserSettings
//   - 支持键值读写与热重载，不落盘
package config

import "sync"

// UserSettings 是用户自定义配置的线程安全内存存储。
type UserSettings struct {
	mu   sync.RWMutex
	data map[string]interface{}
}

// NewUserSettings 创建一个空的 UserSettings 实例。
func NewUserSettings() *UserSettings {
	return &UserSettings{
		data: make(map[string]interface{}),
	}
}

// Get 按键读取用户配置值，不存在时返回 nil。
func (u *UserSettings) Get(key string) interface{} {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return u.data[key]
}

// Set 写入用户配置键值。
func (u *UserSettings) Set(key string, value interface{}) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.data == nil {
		u.data = make(map[string]interface{})
	}
	u.data[key] = value
}

// Reload 重新加载用户配置，骨架阶段为空操作占位。
func (u *UserSettings) Reload() {
	// 骨架实现：后续接入持久化源后实现热重载
}
