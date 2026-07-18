// Package utils 中的 dictionary.go 文件提供字典管理工具。
// 支持字典文件读取、分片加载、批量生成、去重管理，
// 针对大字典提供流式加载能力，避免一次性占用过多内存。
package utils

import (
	"bufio"
	"io"
)

// Dictionary 表示一个加载到内存的字典实例。
type Dictionary struct {
	Name   string            // 字典名称
	Items  []string          // 字典条目
	Index  map[string]int    // 条目索引（用于去重与快速查找）
	Size   int               // 条目总数
	Source string            // 来源路径或嵌入资源名
}

// DictionaryLoader 字典加载器，支持流式读取。
type DictionaryLoader struct {
	reader    *bufio.Scanner // 底层行扫描器
	shard     int            // 当前分片序号
	shardSize int            // 分片大小
}

// DictionaryShard 表示字典的一个分片。
type DictionaryShard struct {
	Index int      // 分片序号
	Items []string // 分片内的条目
	Total int      // 字典总条目数
}

// LoadDictionary 从指定路径加载完整字典到内存。
func LoadDictionary(path string) (*Dictionary, error) {
	// TODO: 打开文件，逐行读取并去重，
	//  构造 Dictionary 返回
	return nil, nil
}

// LoadDictionaryFromBytes 从字节流加载字典。
func LoadDictionaryFromBytes(data []byte) (*Dictionary, error) {
	// TODO: 按行解析字节流，去重后构造 Dictionary
	return nil, nil
}

// NewDictionaryLoader 创建流式字典加载器。
func NewDictionaryLoader(reader io.Reader, shardSize int) *DictionaryLoader {
	// TODO: 初始化 bufio.Scanner 与分片参数返回
	return nil
}

// NextShard 读取下一个分片，返回 io.EOF 表示读取完成。
func (l *DictionaryLoader) NextShard() (*DictionaryShard, error) {
	// TODO: 连续读取 shardSize 行，
	//  构造 DictionaryShard 返回
	return nil, nil
}

// Deduplicate 对字典条目去重并返回新字典。
func Deduplicate(items []string) []string {
	// TODO: 使用 map 去重，保持原始顺序
	return nil
}

// MergeDictionaries 合并多个字典并去重。
func MergeDictionaries(dicts ...*Dictionary) *Dictionary {
	// TODO: 合并 items 与索引，统一去重
	return nil
}

// GenerateBatch 根据模板与变量列表批量生成字典条目。
func GenerateBatch(template string, variables []string) []string {
	// TODO: 将模板中 {var} 占位符依次替换为 variables 中每个值，
	//  返回生成结果
	return nil
}

// Filter 按谓词过滤字典条目。
func (d *Dictionary) Filter(predicate func(string) bool) []string {
	// TODO: 遍历 Items，按 predicate 过滤返回
	return nil
}

// Contains 判断字典中是否包含指定条目。
func (d *Dictionary) Contains(item string) bool {
	// TODO: 查询 Index 判断是否存在
	return false
}

// Slice 返回字典的指定区间条目。
func (d *Dictionary) Slice(start, end int) []string {
	// TODO: 边界校验后返回切片
	return nil
}
