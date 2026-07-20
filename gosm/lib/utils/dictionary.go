// Package utils: dictionary.go 提供字典加载、去重、迭代器功能，全部内存操作。
package utils

import (
	"embed"
	"strings"
)

// LoadDictionary 从 embed FS 加载字典文件，自动去重去空行
func LoadDictionary(fs embed.FS, path string) ([]string, error) {
	data, err := fs.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseDictionary(string(data)), nil
}

// ParseDictionary 解析字典文本，去重去空行
func ParseDictionary(raw string) []string {
	seen := make(map[string]struct{})
	result := make([]string, 0)
	for _, l := range strings.Split(raw, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if _, exists := seen[l]; exists {
			continue
		}
		seen[l] = struct{}{}
		result = append(result, l)
	}
	return result
}

// DictIterator 字典迭代器，支持重置
type DictIterator struct {
	items []string
	index int
}

// NewIterator 创建字典迭代器
func NewIterator(items []string) *DictIterator {
	return &DictIterator{items: items, index: 0}
}

// HasNext 是否还有下一个
func (it *DictIterator) HasNext() bool {
	return it.index < len(it.items)
}

// Next 返回下一个元素
func (it *DictIterator) Next() string {
	if !it.HasNext() {
		return ""
	}
	v := it.items[it.index]
	it.index++
	return v
}

// Reset 重置迭代器
func (it *DictIterator) Reset() {
	it.index = 0
}

// Len 返回字典长度
func (it *DictIterator) Len() int {
	return len(it.items)
}

// All 返回所有元素
func (it *DictIterator) All() []string {
	out := make([]string, len(it.items))
	copy(out, it.items)
	return out
}
