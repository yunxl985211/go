// fileutil.go 提供只读的文件读取辅助函数。
//
// !!! 重要约束 !!!
// 本文件严禁任何写文件操作。具体禁止调用:
//   - os.Create
//   - os.WriteFile
//   - os.OpenFile(..., O_WRONLY|O_RDWR|O_APPEND|O_TRUNC, ...)
//   - os.Mkdir / os.MkdirAll
//   - 文件 *os.File 的 Write/WriteString/Close 后再写入
//   - ioutil.WriteFile
//
// 本文件仅用于从内嵌资源(embed.FS)与磁盘已有文件读取内容。
// 无影扫描器全局禁止落盘日志/缓存,所有写入需求必须使用
// logger.Hub(内存)或显式用户授权的导出接口。
//
// 任何对本文件的修改都不得引入写文件能力。如需新增写文件功能,
// 请改在其他文件中实现,并明确说明业务理由。
package utils

import (
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
)

// embedFS 是包级内嵌资源 FS 句柄,默认指向 shadowless/backend/embed 包导出的 FS。
// 通过 SetEmbedFS 可在测试中替换为自定义 FS。空值时 ReadLines/ReadJSON
// 会回退到 os.ReadFile 读取磁盘文件。
var embedFS embed.FS

// SetEmbedFS 替换包级内嵌资源 FS。主要供测试与定制化场景使用。
// 传入零值 embed.FS 等同于取消设置,后续读取将回退到磁盘文件。
func SetEmbedFS(fsys embed.FS) {
	embedFS = fsys
}

// ReadLines 从内嵌资源(优先)或磁盘文件读取文本内容,
// 按行切分,去除每行首尾空白与 Windows 换行符 \r,
// 丢弃空行。文件不存在或读取失败时返回错误。
//
// 当 filename 在内嵌 FS 中存在时优先使用内嵌数据;
// 否则回退到 os.ReadFile 读取磁盘文件。
func ReadLines(filename string) ([]string, error) {
	data, err := readFileFromEmbedOrDisk(filename)
	if err != nil {
		return nil, err
	}
	return splitNonEmptyLines(string(data)), nil
}

// ReadJSON 从内嵌资源(优先)或磁盘文件读取 JSON 数据并解析到 v。
// 当 filename 在内嵌 FS 中存在时优先使用内嵌数据;
// 否则回退到 os.ReadFile 读取磁盘文件。
func ReadJSON(filename string, v interface{}) error {
	data, err := readFileFromEmbedOrDisk(filename)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// FileExists 仅检查文件是否存在,严禁任何写操作。
// 文件存在(且非目录)返回 true;不存在或为目录返回 false。
// 调用此函数不会创建或修改任何文件。
func FileExists(path string) bool {
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return !info.IsDir()
}

// readFileFromEmbedOrDisk 优先从内嵌 FS 读取,失败则回退到磁盘。
// 内嵌 FS 为零值时直接走磁盘路径。
// 内嵌 FS 不存在该文件时(fs.ErrNotExist)也会回退到磁盘,
// 以保证兼容性。
func readFileFromEmbedOrDisk(filename string) ([]byte, error) {
	if embedFS != (embed.FS{}) {
		data, err := embedFS.ReadFile(filename)
		if err == nil {
			return data, nil
		}
		// 仅当不是"文件不存在"错误时才直接返回,否则尝试磁盘。
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	// 磁盘读取,显式使用 O_RDONLY 标志确保不写入。
	// #nosec G304 - 文件名由调用方控制,属受信任上下文。
	f, err := os.OpenFile(filename, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// splitNonEmptyLines 按行切分字符串,去除每行首尾空白与 \r,丢弃空行。
func splitNonEmptyLines(s string) []string {
	parts := strings.Split(s, "\n")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		line := strings.TrimSpace(strings.TrimRight(p, "\r"))
		if line == "" {
			continue
		}
		out = append(out, line)
	}
	return out
}
