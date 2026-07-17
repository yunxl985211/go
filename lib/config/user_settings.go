package config

import "sync"

// UserSettings 用户个性化配置的内存存储
// 不写入磁盘，进程退出后自动清除
type UserSettings struct {
	mu     sync.RWMutex
	values map[string]any
}

// NewUserSettings 创建用户设置实例
func NewUserSettings() *UserSettings {
	return &UserSettings{values: make(map[string]any)}
}

// Set 设置配置项
func (u *UserSettings) Set(key string, value any) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.values[key] = value
}

// Get 获取配置项
func (u *UserSettings) Get(key string) (any, bool) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	v, ok := u.values[key]
	return v, ok
}

// GetString 获取字符串配置
func (u *UserSettings) GetString(key, def string) string {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if v, ok := u.values[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return def
}

// GetBool 获取布尔配置
func (u *UserSettings) GetBool(key string, def bool) bool {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if v, ok := u.values[key]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return def
}

// GetInt 获取整数配置
func (u *UserSettings) GetInt(key string, def int) int {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if v, ok := u.values[key]; ok {
		switch n := v.(type) {
		case int:
			return n
		case int32:
			return int(n)
		case int64:
			return int(n)
		case float64:
			return int(n)
		}
	}
	return def
}

// Delete 删除配置项
func (u *UserSettings) Delete(key string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.values, key)
}

// All 返回所有配置项快照
func (u *UserSettings) All() map[string]any {
	u.mu.RLock()
	defer u.mu.RUnlock()
	out := make(map[string]any, len(u.values))
	for k, v := range u.values {
		out[k] = v
	}
	return out
}

// Clear 清空所有配置
func (u *UserSettings) Clear() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.values = make(map[string]any)
}
