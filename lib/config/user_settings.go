// Package config 提供用户自定义配置的内存存储与读取。
// 本文件管理用户个性化配置（GUI/CLI 输入或运行时调整），
// 通过读写锁保障并发安全，支持配置实时生效。
package config

import "sync"

// UserSettings 是用户自定义配置的内存存储容器。
// 通过读写锁保障并发安全，支持运行时动态更新与实时生效。
type UserSettings struct {
	// mu 读写锁，保障并发读写安全
	mu sync.RWMutex
	// settings 原始键值对存储（key 为配置项路径，value 为用户设定值）
	settings map[string]any
}

// NewUserSettings 创建并返回一个空的 UserSettings 实例。
func NewUserSettings() *UserSettings {
	// TODO: 初始化内部 map 与锁
	return &UserSettings{}
}

// Get 根据键读取用户配置值，返回值与是否存在标志。
func (u *UserSettings) Get(key string) (any, bool) {
	// TODO: 加读锁，从 settings 中读取 key 对应值
	// TODO: 返回值与存在性标志
	return nil, false
}

// Set 写入或更新用户配置项，触发实时生效。
func (u *UserSettings) Set(key string, value any) {
	// TODO: 加写锁，写入 settings
	// TODO: 触发配置变更通知（通知订阅者实时生效）
}

// Delete 删除指定用户配置项，恢复为默认值。
func (u *UserSettings) Delete(key string) {
	// TODO: 加写锁，从 settings 中删除 key
}

// Snapshot 返回当前用户配置的快照副本，用于配置合并。
func (u *UserSettings) Snapshot() map[string]any {
	// TODO: 加读锁，深拷贝 settings 返回
	return nil
}
