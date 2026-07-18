// Package utils 文件 file_embed.go：静态资源嵌入工具。
//
// 主要职责：
//   - 基于 go embed 实现资源编译时嵌入
//   - 提供统一资源读取接口
//   - 屏蔽内存资源与磁盘资源差异
//
// 说明：由于 lib/utils/ 位于子目录，go:embed 不支持 ".." 上溯路径，
// 故骨架阶段以全局 map 持有预定义占位资源。
// TODO: 实际项目应通过根目录 //go:embed 指令将 data 目录资源传递至本包，
// 或由 main 包加载后注入。
package utils

import (
	"errors"
	"sort"
)

// embeddedFiles 存储编译时嵌入的静态资源，键为文件名，值为文件内容字节。
var embeddedFiles = make(map[string][]byte)

// EmbeddedFS 封装嵌入资源文件系统的访问接口。
type EmbeddedFS struct {
	files map[string][]byte
}

// LoadEmbeddedResources 加载所有内嵌静态资源到全局变量。
// 该函数被 main.go 在启动阶段调用。
func LoadEmbeddedResources() error {
	// 骨架阶段：初始化少量占位示例资源，保证编译通过
	embeddedFiles["fingerprints.txt"] = []byte("# fingerprint placeholder\n")
	embeddedFiles["dictionary.txt"] = []byte("# dictionary placeholder\n")
	embeddedFiles["pocs.txt"] = []byte("# poc placeholder\n")
	return nil
}

// GetEmbeddedFile 按名称获取内嵌资源内容。
func GetEmbeddedFile(name string) ([]byte, error) {
	data, ok := embeddedFiles[name]
	if !ok {
		return nil, errors.New("embedded file not found: " + name)
	}
	return data, nil
}

// ListEmbeddedFiles 返回所有内嵌资源的名称列表（已排序）。
func ListEmbeddedFiles() []string {
	names := make([]string, 0, len(embeddedFiles))
	for name := range embeddedFiles {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
