// Package utils 文件 dictionary.go：字典管理工具。
//
// 主要职责：
//   - 字典文件读取、分片加载
//   - 批量生成、去重管理、流式加载
package utils

import (
	"bytes"
	"sync"
)

// Dictionary 字典管理器，封装字典数据加载与迭代能力。
type Dictionary struct {
	name   string
	data   []byte
	items  []string
	mu     sync.Mutex
	loaded bool
}

// DictionaryIterator 字典流式迭代器。
type DictionaryIterator struct {
	dict  *Dictionary
	index int
}

// NewDictionary 根据名称与原始数据构造字典实例。
func NewDictionary(name string, data []byte) *Dictionary {
	return &Dictionary{
		name: name,
		data: data,
	}
}

// Load 解析字典数据并加载到内存。
func (d *Dictionary) Load() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	lines := bytes.Split(d.data, []byte("\n"))
	d.items = make([]string, 0, len(lines))
	for _, line := range lines {
		d.items = append(d.items, string(line))
	}
	d.loaded = true
	return nil
}

// Iterator 返回字典的流式迭代器。
func (d *Dictionary) Iterator() *DictionaryIterator {
	return &DictionaryIterator{dict: d, index: 0}
}

// Next 返回下一条字典条目，迭代结束时返回空字符串与 false。
func (it *DictionaryIterator) Next() (string, bool) {
	it.dict.mu.Lock()
	defer it.dict.mu.Unlock()
	if it.index >= len(it.dict.items) {
		return "", false
	}
	item := it.dict.items[it.index]
	it.index++
	return item, true
}

// Count 返回字典中条目数量。
func (d *Dictionary) Count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.items)
}

// Deduplicate 对字典条目去重。
func (d *Dictionary) Deduplicate() {
	d.mu.Lock()
	defer d.mu.Unlock()
	seen := make(map[string]struct{})
	unique := make([]string, 0, len(d.items))
	for _, item := range d.items {
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		unique = append(unique, item)
	}
	d.items = unique
}
