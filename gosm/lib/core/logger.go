// Package core 提供扫描引擎核心：内存日志、结果存储、任务调度、引擎主控、被动代理等。
//
// logger.go 内存日志器：环形缓冲区 + WebSocket 广播，零本地文件。
package core

import (
	"fmt"
	"sync"
	"time"
)

// LogLevel 日志级别
type LogLevel int

const (
	LevelDebug LogLevel = iota
	LevelInfo
	LevelWarn
	LevelError
)

func (l LogLevel) String() string {
	switch l {
	case LevelDebug:
		return "DEBUG"
	case LevelInfo:
		return "INFO"
	case LevelWarn:
		return "WARN"
	case LevelError:
		return "ERROR"
	default:
		return "UNKNOWN"
	}
}

// LogEntry 日志条目
type LogEntry struct {
	Level   LogLevel `json:"level"`
	Message string   `json:"message"`
	Time    string   `json:"time"`
}

// MemoryLogger 内存日志器，环形缓冲区
type MemoryLogger struct {
	mu         sync.RWMutex
	entries    []LogEntry
	capacity   int
	pos        int // 下一个写入位置
	full       bool
	subscribers []chan LogEntry
	subMu      sync.RWMutex
}

// NewMemoryLogger 创建内存日志器
func NewMemoryLogger(capacity int) *MemoryLogger {
	if capacity <= 0 {
		capacity = 10000
	}
	return &MemoryLogger{
		entries:  make([]LogEntry, capacity),
		capacity: capacity,
	}
}

// log 写入一条日志
func (l *MemoryLogger) log(level LogLevel, msg string) {
	entry := LogEntry{
		Level:   level,
		Message: msg,
		Time:    time.Now().Format(time.RFC3339),
	}

	l.mu.Lock()
	l.entries[l.pos] = entry
	l.pos = (l.pos + 1) % l.capacity
	if l.pos == 0 {
		l.full = true
	}
	l.mu.Unlock()

	// 广播给订阅者
	l.subMu.RLock()
	for _, ch := range l.subscribers {
		select {
		case ch <- entry:
		default:
			// 订阅者阻塞则跳过
		}
	}
	l.subMu.RUnlock()
}

// Info 记录 INFO 日志
func (l *MemoryLogger) Info(msg string) {
	l.log(LevelInfo, msg)
}

// Debug 记录 DEBUG 日志
func (l *MemoryLogger) Debug(msg string) {
	l.log(LevelDebug, msg)
}

// Warn 记录 WARN 日志
func (l *MemoryLogger) Warn(msg string) {
	l.log(LevelWarn, msg)
}

// Error 记录 ERROR 日志
func (l *MemoryLogger) Error(msg string) {
	l.log(LevelError, msg)
}

// Infof 格式化记录 INFO 日志
func (l *MemoryLogger) Infof(format string, args ...interface{}) {
	l.log(LevelInfo, fmt.Sprintf(format, args...))
}

// Warnf 格式化记录 WARN 日志
func (l *MemoryLogger) Warnf(format string, args ...interface{}) {
	l.log(LevelWarn, fmt.Sprintf(format, args...))
}

// Errorf 格式化记录 ERROR 日志
func (l *MemoryLogger) Errorf(format string, args ...interface{}) {
	l.log(LevelError, fmt.Sprintf(format, args...))
}

// Debugf 格式化记录 DEBUG 日志
func (l *MemoryLogger) Debugf(format string, args ...interface{}) {
	l.log(LevelDebug, fmt.Sprintf(format, args...))
}

// Entries 返回所有日志条目（按时间顺序）
func (l *MemoryLogger) Entries() []LogEntry {
	l.mu.RLock()
	defer l.mu.RUnlock()

	var result []LogEntry
	if l.full {
		// 缓冲区已满，从 pos 开始读
		result = make([]LogEntry, l.capacity)
		copy(result, l.entries[l.pos:])
		copy(result[l.capacity-l.pos:], l.entries[:l.pos])
	} else {
		// 缓冲区未满，读 [0, pos)
		result = make([]LogEntry, l.pos)
		copy(result, l.entries[:l.pos])
	}
	return result
}

// Subscribe 订阅日志流（返回 channel）
func (l *MemoryLogger) Subscribe() <-chan LogEntry {
	ch := make(chan LogEntry, 100)
	l.subMu.Lock()
	l.subscribers = append(l.subscribers, ch)
	l.subMu.Unlock()
	return ch
}

// Unsubscribe 取消订阅
func (l *MemoryLogger) Unsubscribe(ch <-chan LogEntry) {
	l.subMu.Lock()
	defer l.subMu.Unlock()
	for i, c := range l.subscribers {
		if c == ch {
			l.subscribers = append(l.subscribers[:i], l.subscribers[i+1:]...)
			close(c)
			return
		}
	}
}

// Clear 清空日志
func (l *MemoryLogger) Clear() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = make([]LogEntry, l.capacity)
	l.pos = 0
	l.full = false
}
