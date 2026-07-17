package core

import (
	"fmt"
	"log"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Logger 日志接口，零本地日志设计：所有日志仅输出到 stdout/stderr，
// 不写入任何本地磁盘文件，进程退出后自动消失。
type Logger interface {
	Debugf(format string, args ...any)
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
	Errorf(format string, args ...any)
}

// LogLevel 日志等级
type LogLevel int32

const (
	LogLevelDebug LogLevel = iota
	LogLevelInfo
	LogLevelWarn
	LogLevelError
)

// stdLogger 标准输出日志实现
type stdLogger struct {
	level  atomic.Int32
	debug  *log.Logger
	info   *log.Logger
	warn   *log.Logger
	errLog *log.Logger
	mu     sync.Mutex
}

// NewLogger 创建日志器，默认 Info 级别
func NewLogger() Logger {
	l := &stdLogger{
		debug:  log.New(os.Stdout, "[DEBUG] ", log.LstdFlags|log.Lshortfile),
		info:   log.New(os.Stdout, "[INFO]  ", log.LstdFlags),
		warn:   log.New(os.Stdout, "[WARN]  ", log.LstdFlags),
		errLog: log.New(os.Stderr, "[ERROR] ", log.LstdFlags|log.Lshortfile),
	}
	l.level.Store(int32(LogLevelInfo))
	return l
}

// SetLevel 设置日志等级
func (l *stdLogger) SetLevel(level LogLevel) {
	l.level.Store(int32(level))
}

func (l *stdLogger) Debugf(format string, args ...any) {
	if LogLevel(l.level.Load()) <= LogLevelDebug {
		l.debug.Output(2, fmt.Sprintf(format, args...))
	}
}

func (l *stdLogger) Infof(format string, args ...any) {
	if LogLevel(l.level.Load()) <= LogLevelInfo {
		l.info.Output(2, fmt.Sprintf(format, args...))
	}
}

func (l *stdLogger) Warnf(format string, args ...any) {
	if LogLevel(l.level.Load()) <= LogLevelWarn {
		l.warn.Output(2, fmt.Sprintf(format, args...))
	}
}

func (l *stdLogger) Errorf(format string, args ...any) {
	if LogLevel(l.level.Load()) <= LogLevelError {
		l.errLog.Output(2, fmt.Sprintf(format, args...))
	}
}

// noopLogger 空日志实现
type noopLogger struct{}

// NewNoopLogger 创建空日志器
func NewNoopLogger() Logger { return &noopLogger{} }

func (noopLogger) Debugf(string, ...any) {}
func (noopLogger) Infof(string, ...any)  {}
func (noopLogger) Warnf(string, ...any)  {}
func (noopLogger) Errorf(string, ...any) {}

// EventLogger 事件日志器，用于记录扫描过程中的关键事件
// 仅存于内存，进程退出后自动清除
type EventLogger struct {
	mu     sync.RWMutex
	entries []EventLogEntry
	maxSize int
	listeners []func(EventLogEntry)
}

// EventLogEntry 事件日志条目
type EventLogEntry struct {
	Time    time.Time `json:"time"`
	Level   string    `json:"level"`
	Type    string    `json:"type"`    // 事件类型：task_start/result_found/waf_bypass/...
	TaskID  string    `json:"task_id"`
	Message string    `json:"message"`
}

// NewEventLogger 创建事件日志器
func NewEventLogger(maxSize int) *EventLogger {
	if maxSize <= 0 {
		maxSize = 10000
	}
	return &EventLogger{maxSize: maxSize}
}

// Log 记录事件
func (el *EventLogger) Log(entry EventLogEntry) {
	if entry.Time.IsZero() {
		entry.Time = time.Now()
	}
	el.mu.Lock()
	el.entries = append(el.entries, entry)
	if len(el.entries) > el.maxSize {
		el.entries = el.entries[len(el.entries)-el.maxSize:]
	}
	listeners := el.listeners
	el.mu.Unlock()
	for _, fn := range listeners {
		fn(entry)
	}
}

// Recent 返回最近 N 条事件
func (el *EventLogger) Recent(n int) []EventLogEntry {
	el.mu.RLock()
	defer el.mu.RUnlock()
	if n <= 0 || n > len(el.entries) {
		n = len(el.entries)
	}
	out := make([]EventLogEntry, n)
	copy(out, el.entries[len(el.entries)-n:])
	return out
}

// OnEvent 注册事件监听器
func (el *EventLogger) OnEvent(fn func(EventLogEntry)) {
	el.mu.Lock()
	defer el.mu.Unlock()
	el.listeners = append(el.listeners, fn)
}

// Clear 清空事件日志
func (el *EventLogger) Clear() {
	el.mu.Lock()
	defer el.mu.Unlock()
	el.entries = el.entries[:0]
}
