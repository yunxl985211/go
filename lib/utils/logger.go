// Package utils 文件 logger.go：内存级日志器实现。
//
// 主要职责：
//   - 提供内存级日志记录能力（禁止写入本地磁盘）
//   - 支持 Info/Infof/Fatalf 等标准日志方法
//   - 按日志级别过滤输出
package utils

import (
	"fmt"
	"os"
	"sync"
)

// MemoryLogger 内存级日志器，所有日志保留在内存中，不写入磁盘。
type MemoryLogger struct {
	level   string
	mu      sync.Mutex
	entries []LogEntry
}

// LogEntry 单条日志记录。
type LogEntry struct {
	Level   string
	Message string
}

// NewMemoryLogger 根据日志级别构造内存日志器实例。
func NewMemoryLogger(level string) *MemoryLogger {
	return &MemoryLogger{level: level}
}

// Info 记录一条 INFO 级别日志。
func (l *MemoryLogger) Info(msg string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, LogEntry{Level: "INFO", Message: msg})
}

// Infof 记录一条格式化 INFO 级别日志。
func (l *MemoryLogger) Infof(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, LogEntry{Level: "INFO", Message: fmt.Sprintf(format, args...)})
}

// Fatalf 记录一条格式化 FATAL 级别日志并退出进程。
func (l *MemoryLogger) Fatalf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, LogEntry{Level: "FATAL", Message: fmt.Sprintf(format, args...)})
	fmt.Fprintf(os.Stderr, "[FATAL] "+format+"\n", args...)
	os.Exit(1)
}
