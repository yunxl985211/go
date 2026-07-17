package utils

import (
	"bufio"
	"embed"
	"fmt"
	"io/fs"
	"strings"
	"sync"
)

// EmbedFS 全局嵌入文件系统，由 main.go 通过 SetEmbedFS 注入
// 用于在编译期将 data/ 静态资源嵌入二进制
type EmbedFS struct {
	mu sync.RWMutex
	fs embed.FS
	ok bool
}

var globalEmbedFS = &EmbedFS{}

// SetEmbedFS 设置全局嵌入文件系统
func SetEmbedFS(fsys embed.FS) {
	globalEmbedFS.mu.Lock()
	defer globalEmbedFS.mu.Unlock()
	globalEmbedFS.fs = fsys
	globalEmbedFS.ok = true
}

// HasEmbedFS 是否已设置嵌入文件系统
func HasEmbedFS() bool {
	globalEmbedFS.mu.RLock()
	defer globalEmbedFS.mu.RUnlock()
	return globalEmbedFS.ok
}

// ReadEmbedFile 从嵌入文件系统读取文件
func ReadEmbedFile(path string) ([]byte, error) {
	globalEmbedFS.mu.RLock()
	defer globalEmbedFS.mu.RUnlock()
	if !globalEmbedFS.ok {
		return nil, fmt.Errorf("embed fs not set")
	}
	return globalEmbedFS.fs.ReadFile(path)
}

// ReadEmbedLines 按行读取嵌入文件
func ReadEmbedLines(path string) ([]string, error) {
	data, err := ReadEmbedFile(path)
	if err != nil {
		return nil, err
	}
	var lines []string
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
	}
	return lines, sc.Err()
}

// WalkEmbedDir 遍历嵌入目录
func WalkEmbedDir(root string, fn func(path string, d fs.DirEntry) error) error {
	globalEmbedFS.mu.RLock()
	defer globalEmbedFS.mu.RUnlock()
	if !globalEmbedFS.ok {
		return fmt.Errorf("embed fs not set")
	}
	return fs.WalkDir(globalEmbedFS.fs, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return fn(p, d)
	})
}

// ListEmbedDir 列出嵌入目录下的所有文件
func ListEmbedDir(root string) ([]string, error) {
	var files []string
	err := WalkEmbedDir(root, func(path string, d fs.DirEntry) error {
		if !d.IsDir() {
			files = append(files, path)
		}
		return nil
	})
	return files, err
}
