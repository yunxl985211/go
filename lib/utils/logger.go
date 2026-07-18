// Package utils provides shared helpers: an in-memory logger, network
// parsing helpers, and HTTP utilities. No disk I/O happens implicitly.
package utils

import (
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// LogLevel orders severities for filtering.
type LogLevel int

const (
	LevelDebug LogLevel = iota
	LevelInfo
	LevelWarn
	LevelError
)

// LogEntry is one record. Stored in memory; optionally exported as JSON.
type LogEntry struct {
	Time    time.Time `json:"time"`
	Level   string    `json:"level"`
	Message string    `json:"message"`
}

// Logger is a session-scoped, in-memory logger. It is safe for concurrent use.
//
// Note: this is intentionally NOT an anti-forensic component. It keeps an
// audit trail in memory so operators can export it explicitly. Not writing
// to disk silently is a side effect of being a CLI tool, not a design goal
// of "tracelessness".
type Logger struct {
	mu      sync.Mutex
	entries []LogEntry
	level   LogLevel
	out     func(string) // optional sink (e.g. stderr) for live tailing
}

// NewLogger returns a logger at Info level. `out` may be nil.
func NewLogger(level LogLevel, out func(string)) *Logger {
	return &Logger{level: level, out: out}
}

func (l *Logger) log(level LogLevel, levelName, format string, args ...any) {
	if level < l.level {
		return
	}
	e := LogEntry{
		Time:    time.Now(),
		Level:   levelName,
		Message: fmt.Sprintf(format, args...),
	}
	l.mu.Lock()
	l.entries = append(l.entries, e)
	l.mu.Unlock()
	if l.out != nil {
		l.out(fmt.Sprintf("[%s] %s", levelName, e.Message))
	}
}

func (l *Logger) Debugf(f string, a ...any) { l.log(LevelDebug, "DEBUG", f, a...) }
func (l *Logger) Infof(f string, a ...any)  { l.log(LevelInfo, "INFO", f, a...) }
func (l *Logger) Warnf(f string, a ...any)  { l.log(LevelWarn, "WARN", f, a...) }
func (l *Logger) Errorf(f string, a ...any) { l.log(LevelError, "ERROR", f, a...) }

// Entries returns a snapshot of all log entries.
func (l *Logger) Entries() []LogEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]LogEntry, len(l.entries))
	copy(out, l.entries)
	return out
}

// ExportJSON marshals all entries to indented JSON. Caller decides whether
// to write it to disk, print it, or send it elsewhere.
func (l *Logger) ExportJSON() ([]byte, error) {
	return json.MarshalIndent(l.Entries(), "", "  ")
}
