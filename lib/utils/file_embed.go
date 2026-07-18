// Package utils 中的 file_embed.go 文件实现静态资源的编译时嵌入。
// 基于 go embed 机制将 data 目录下的指纹库、字典库、POC 库等
// 资源嵌入二进制文件，提供统一的资源读取接口，保障无文件落地扫描。
package utils

import (
	"embed"
	"io/fs"
)

// embeddedFS 通过 go embed 嵌入 data 目录下的全部静态资源。
//
//go:embed data/*
var embeddedFS embed.FS

// EmbeddedResources 表示已加载的静态资源集合。
type EmbeddedResources struct {
	Fingerprints map[string][]byte // 指纹库
	Dictionaries map[string][]byte // 字典库
	POCs         map[string][]byte // POC 库
	Templates    map[string][]byte // 报告模板
	Rules        map[string][]byte // 检测规则
}

// LoadEmbeddedResources 加载并初始化所有嵌入的静态资源。
// 由 main.go 在程序启动阶段调用，加载失败将导致程序退出。
func LoadEmbeddedResources() error {
	// TODO: 遍历 embeddedFS 中 data/ 下各子目录，
	//  按类型加载到 EmbeddedResources，初始化全局 resource 实例
	return nil
}

// GetResource 按路径读取嵌入资源原始字节。
func GetResource(path string) ([]byte, error) {
	// TODO: 调用 embeddedFS.ReadFile 读取指定路径资源
	return nil, nil
}

// ListResource 列出指定目录下的所有嵌入资源路径。
func ListResource(dir string) ([]string, error) {
	// TODO: 调用 embeddedFS.ReadDir 递归列出文件路径
	return nil, nil
}

// ReadFingerprint 读取指纹库资源。
func ReadFingerprint(name string) ([]byte, error) {
	// TODO: 从已加载资源中按 name 读取指纹库
	return nil, nil
}

// ReadDictionary 读取字典库资源。
func ReadDictionary(name string) ([]byte, error) {
	// TODO: 从已加载资源中按 name 读取字典库
	return nil, nil
}

// ReadPOC 读取 POC 库资源。
func ReadPOC(name string) ([]byte, error) {
	// TODO: 从已加载资源中按 name 读取 POC
	return nil, nil
}

// WalkResources 遍历所有嵌入资源并对每个文件执行回调。
func WalkResources(fn func(path string, data []byte) error) error {
	// TODO: 使用 fs.WalkDir 遍历 embeddedFS，
	//  对每个文件读取内容并调用 fn
	return nil
}

// MatchResource 按通配符匹配嵌入资源路径。
func MatchResource(pattern string) ([]string, error) {
	// TODO: 使用 fs.WalkDir 遍历并用 path.Match 匹配
	return nil, nil
}

// ensureEmbeddedFS 校验嵌入文件系统是否可用。
func ensureEmbeddedFS() (fs.FS, error) {
	// TODO: 调用 fs.Sub 获取 data 子树，校验可读
	return nil, nil
}
