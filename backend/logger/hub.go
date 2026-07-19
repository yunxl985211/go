package logger

import (
	"container/list"
	"sync"
	"time"

	"shadowless/backend/types"
)

// DefaultBufferSize 是 Hub 内存环形缓冲的默认大小(字节,20MB)。
const DefaultBufferSize = 20 * 1024 * 1024

// subscriberBuffer 是每个订阅者通道的缓冲大小。
// 慢消费者超过此容量后新日志会被自动丢弃,不影响其他订阅者。
const subscriberBuffer = 256

// subscriber 表示一个日志订阅者,持有自己的缓冲通道。
type subscriber struct {
	ch chan types.LogEntry
}

// Hub 是无影扫描器的全局日志中心,维护内存环形缓冲并广播日志给订阅者。
// 所有操作均通过 sync.Mutex 保护,支持并发安全。
// Hub 严禁写入本地文件,所有日志仅存在于内存中。
type Hub struct {
	mu          sync.Mutex
	entries     *list.List
	bytes       int
	maxBytes    int
	subscribers map[*subscriber]struct{}
	minLevel    Level
}

// NewHub 创建一个新的日志 Hub,缓冲大小由 maxBytes 指定(字节)。
// 若 maxBytes <= 0,使用 DefaultBufferSize。
func NewHub(maxBytes int) *Hub {
	if maxBytes <= 0 {
		maxBytes = DefaultBufferSize
	}
	return &Hub{
		entries:     list.New(),
		maxBytes:    maxBytes,
		subscribers: make(map[*subscriber]struct{}),
		minLevel:    LevelInfo,
	}
}

// Debug 记录一条 DEBUG 级别日志。
func (h *Hub) Debug(module, message string) {
	h.log(LevelDebug, module, message)
}

// Info 记录一条 INFO 级别日志。
func (h *Hub) Info(module, message string) {
	h.log(LevelInfo, module, message)
}

// Warn 记录一条 WARN 级别日志。
func (h *Hub) Warn(module, message string) {
	h.log(LevelWarn, module, message)
}

// Error 记录一条 ERROR 级别日志。
func (h *Hub) Error(module, message string) {
	h.log(LevelError, module, message)
}

// log 是内部日志写入实现,先进行级别过滤,再追加到环形缓冲并广播。
// 广播采用非阻塞发送,慢消费者的新日志会被自动丢弃。
func (h *Hub) log(level Level, module, message string) {
	h.mu.Lock()
	if level < h.minLevel {
		h.mu.Unlock()
		return
	}
	entry := types.LogEntry{
		Timestamp: time.Now(),
		Level:     level.String(),
		Module:    module,
		Message:   message,
	}
	entrySize := estimateEntrySize(entry)
	h.entries.PushBack(entry)
	h.bytes += entrySize
	// 超过阈值时从最旧端丢弃,保证内存不溢出。
	for h.bytes > h.maxBytes && h.entries.Len() > 0 {
		front := h.entries.Front()
		if front == nil {
			break
		}
		oldest := front.Value.(types.LogEntry)
		h.bytes -= estimateEntrySize(oldest)
		h.entries.Remove(front)
	}
	// 在锁内快照订阅者列表,避免广播时长时间持锁。
	subs := make([]*subscriber, 0, len(h.subscribers))
	for s := range h.subscribers {
		subs = append(subs, s)
	}
	h.mu.Unlock()

	// 非阻塞广播,慢消费者不影响其他订阅者。
	for _, s := range subs {
		select {
		case s.ch <- entry:
		default:
			// 慢消费者,丢弃该条日志。
		}
	}
}

// Subscribe 创建一个订阅者,返回只读日志通道与取消订阅函数。
// 取消订阅后通道会被关闭,可重复调用 unsubscribe 安全退出。
// 慢消费者不会阻塞其他订阅者,其通道满时新日志会被自动丢弃。
func (h *Hub) Subscribe() (<-chan types.LogEntry, func()) {
	sub := &subscriber{
		ch: make(chan types.LogEntry, subscriberBuffer),
	}
	h.mu.Lock()
	h.subscribers[sub] = struct{}{}
	h.mu.Unlock()

	var once sync.Once
	unsubscribe := func() {
		once.Do(func() {
			h.mu.Lock()
			if _, ok := h.subscribers[sub]; ok {
				delete(h.subscribers, sub)
				close(sub.ch)
			}
			h.mu.Unlock()
		})
	}
	return sub.ch, unsubscribe
}

// GetRecentLogs 返回最近 count 条日志,按时间正序排列(旧→新)。
// 若 count 大于缓冲中日志数,返回全部。若 count <= 0 返回 nil。
func (h *Hub) GetRecentLogs(count int) []types.LogEntry {
	if count <= 0 {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()

	n := h.entries.Len()
	if count > n {
		count = n
	}
	if count == 0 {
		return []types.LogEntry{}
	}
	result := make([]types.LogEntry, count)
	// 从链表尾部向前取最近 count 条,填入结果数组使其按旧→新排列。
	i := count - 1
	for e := h.entries.Back(); e != nil && i >= 0; e = e.Prev() {
		result[i] = e.Value.(types.LogEntry)
		i--
	}
	return result
}

// SetBufferSize 动态调整环形缓冲的最大字节数。
// 若新大小小于当前已用字节,会立即丢弃最旧的日志直至满足限制。
// size <= 0 时忽略。
func (h *Hub) SetBufferSize(size int) {
	if size <= 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.maxBytes = size
	for h.bytes > h.maxBytes && h.entries.Len() > 0 {
		front := h.entries.Front()
		if front == nil {
			break
		}
		oldest := front.Value.(types.LogEntry)
		h.bytes -= estimateEntrySize(oldest)
		h.entries.Remove(front)
	}
}

// SetLevel 设置日志最低级别,低于此级别的日志将被丢弃。
func (h *Hub) SetLevel(level Level) {
	h.mu.Lock()
	h.minLevel = level
	h.mu.Unlock()
}

// Level 返回当前最低日志级别。
func (h *Hub) Level() Level {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.minLevel
}

// BufferBytes 返回当前缓冲已用字节数。
func (h *Hub) BufferBytes() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.bytes
}

// MaxBufferBytes 返回当前缓冲的最大字节数。
func (h *Hub) MaxBufferBytes() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.maxBytes
}

// estimateEntrySize 估算一条日志的字节占用,用于缓冲大小管理。
// 估算包含 time.Time、字符串字段以及 list element 与 map 开销。
func estimateEntrySize(entry types.LogEntry) int {
	return 64 + len(entry.Level) + len(entry.Module) + len(entry.Message)
}

// defaultHub 是包级默认 Hub 实例,便于全局使用。
var defaultHub = NewHub(DefaultBufferSize)

// Default 返回包级默认 Hub 实例,便于不显式传递 Hub 的场景下使用。
// 业务上推荐由 App 持有自己的 Hub 实例以便统一管理生命周期,
// Default 仅作为便捷入口。
func Default() *Hub {
	return defaultHub
}
