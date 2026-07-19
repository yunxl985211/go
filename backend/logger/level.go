// Package logger 提供无影漏洞扫描器的统一日志中心,
// 通过内存环形缓冲暂存日志,并支持订阅者通道广播与
// Wails 事件机制实时推送至前端。所有日志均不写入本地文件,
// 严禁使用 log.Printf、fmt.Fprintf(os.File) 等写文件行为。
package logger

import "strings"

// Level 表示日志级别,按严重程度递增。
type Level int

const (
	// LevelDebug 调试级别,生产环境通常关闭。
	LevelDebug Level = iota
	// LevelInfo 信息级别,记录常规运行信息。
	LevelInfo
	// LevelWarn 警告级别,记录可恢复的异常情况。
	LevelWarn
	// LevelError 错误级别,记录需要关注的错误。
	LevelError
)

// String 返回日志级别的小写字符串表示,
// 与 types.LogEntry.Level 字段约定一致(debug/info/warn/error)。
func (l Level) String() string {
	switch l {
	case LevelDebug:
		return "debug"
	case LevelInfo:
		return "info"
	case LevelWarn:
		return "warn"
	case LevelError:
		return "error"
	default:
		return "unknown"
	}
}

// ParseLevel 将字符串解析为 Level,返回解析结果与是否成功。
// 支持 debug/info/warn/warning/error/err(大小写不敏感),
// 无法识别时返回 (LevelInfo, false)。
func ParseLevel(s string) (Level, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return LevelDebug, true
	case "info":
		return LevelInfo, true
	case "warn", "warning":
		return LevelWarn, true
	case "error", "err":
		return LevelError, true
	default:
		return LevelInfo, false
	}
}
