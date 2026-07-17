package utils

import (
	"strings"
	"sync"
)

// DictManager 字典管理工具：加载、查询内置用户名/密码字典，支持运行时扩展。
// 字典通过 embed 嵌入，运行时仅存内存。
type DictManager struct {
	mu        sync.RWMutex
	usernames []string
	passwords []string
}

var (
	dictOnce sync.Once
	dictMgr  *DictManager
)

// Dict 返回全局字典管理器单例。
func Dict() *DictManager {
	dictOnce.Do(func() {
		dictMgr = &DictManager{}
		dictMgr.loadDefaults()
	})
	return dictMgr
}

func (d *DictManager) loadDefaults() {
	ua, err := assetsFS.ReadFile("assets/default_dicts/usernames.txt")
	if err == nil {
		d.usernames = splitLines(string(ua))
	}
	pa, err := assetsFS.ReadFile("assets/default_dicts/passwords.txt")
	if err == nil {
		d.passwords = splitLines(string(pa))
	}
}

func splitLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}

// Usernames 返回用户名字典副本。
func (d *DictManager) Usernames() []string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]string, len(d.usernames))
	copy(out, d.usernames)
	return out
}

// Passwords 返回密码字典副本。
func (d *DictManager) Passwords() []string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]string, len(d.passwords))
	copy(out, d.passwords)
	return out
}

// AddUsernames 追加自定义用户名。
func (d *DictManager) AddUsernames(names []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.usernames = append(d.usernames, names...)
}

// AddPasswords 追加自定义密码。
func (d *DictManager) AddPasswords(pwds []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.passwords = append(d.passwords, pwds...)
}
