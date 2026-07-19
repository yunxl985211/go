package logger

import (
	"sync"
	"testing"
	"time"

	"shadowless/backend/types"
)

// TestLevelStringAndParse 验证 Level 的 String 与 ParseLevel。
func TestLevelStringAndParse(t *testing.T) {
	cases := []struct {
		level Level
		str   string
	}{
		{LevelDebug, "debug"},
		{LevelInfo, "info"},
		{LevelWarn, "warn"},
		{LevelError, "error"},
	}
	for _, c := range cases {
		if got := c.level.String(); got != c.str {
			t.Errorf("Level(%d).String() = %q, want %q", c.level, got, c.str)
		}
		parsed, ok := ParseLevel(c.str)
		if !ok {
			t.Errorf("ParseLevel(%q) ok = false, want true", c.str)
		}
		if parsed != c.level {
			t.Errorf("ParseLevel(%q) = %v, want %v", c.str, parsed, c.level)
		}
	}

	// 大小写不敏感与别名
	aliasCases := []struct {
		input string
		want  Level
	}{
		{"DEBUG", LevelDebug},
		{"Info", LevelInfo},
		{"WARNING", LevelWarn},
		{"err", LevelError},
	}
	for _, c := range aliasCases {
		got, ok := ParseLevel(c.input)
		if !ok {
			t.Errorf("ParseLevel(%q) ok = false, want true", c.input)
		}
		if got != c.want {
			t.Errorf("ParseLevel(%q) = %v, want %v", c.input, got, c.want)
		}
	}

	// 非法输入
	if _, ok := ParseLevel("unknown"); ok {
		t.Error("ParseLevel(unknown) ok = true, want false")
	}
}

// TestHubBasicLogging 验证四个级别方法的基本写入与字段填充。
func TestHubBasicLogging(t *testing.T) {
	h := NewHub(DefaultBufferSize)
	h.SetLevel(LevelDebug)

	h.Debug("mod", "debug msg")
	h.Info("mod", "info msg")
	h.Warn("mod", "warn msg")
	h.Error("mod", "error msg")

	logs := h.GetRecentLogs(10)
	if len(logs) != 4 {
		t.Fatalf("expected 4 logs, got %d", len(logs))
	}

	expected := []string{"debug", "info", "warn", "error"}
	for i, l := range logs {
		if l.Level != expected[i] {
			t.Errorf("log[%d].Level = %q, want %q", i, l.Level, expected[i])
		}
		if l.Module != "mod" {
			t.Errorf("log[%d].Module = %q, want mod", i, l.Module)
		}
		if l.Timestamp.IsZero() {
			t.Errorf("log[%d].Timestamp is zero", i)
		}
	}
}

// TestHubLevelFilter 验证低于最低级别的日志会被丢弃。
func TestHubLevelFilter(t *testing.T) {
	h := NewHub(DefaultBufferSize)
	h.SetLevel(LevelWarn)

	h.Debug("mod", "should be filtered")
	h.Info("mod", "should be filtered")
	h.Warn("mod", "should pass")
	h.Error("mod", "should pass")

	logs := h.GetRecentLogs(10)
	if len(logs) != 2 {
		t.Fatalf("expected 2 logs after filtering, got %d", len(logs))
	}
	if logs[0].Level != "warn" || logs[1].Level != "error" {
		t.Errorf("unexpected log levels: %s, %s", logs[0].Level, logs[1].Level)
	}
}

// TestHubSubscribe 验证订阅能实时收到新日志。
func TestHubSubscribe(t *testing.T) {
	h := NewHub(DefaultBufferSize)
	h.SetLevel(LevelDebug)

	ch, unsub := h.Subscribe()
	defer unsub()

	h.Info("mod", "test msg")

	select {
	case entry := <-ch:
		if entry.Message != "test msg" {
			t.Errorf("expected 'test msg', got %q", entry.Message)
		}
		if entry.Level != "info" {
			t.Errorf("expected level info, got %q", entry.Level)
		}
	case <-time.After(time.Second):
		t.Fatal("did not receive log entry within timeout")
	}
}

// TestHubUnsubscribe 验证取消订阅后通道被关闭。
func TestHubUnsubscribe(t *testing.T) {
	h := NewHub(DefaultBufferSize)
	ch, unsub := h.Subscribe()
	unsub()

	// 取消订阅后再写日志,通道不应收到(且应被关闭)。
	h.Info("mod", "after unsub")

	select {
	case _, ok := <-ch:
		if ok {
			t.Fatal("expected channel to be closed after unsubscribe")
		}
	case <-time.After(time.Second):
		t.Fatal("channel not closed after unsubscribe")
	}

	// 重复调用 unsubscribe 应是安全的(no-op)。
	unsub()
}

// TestHubGetRecentLogsOrder 验证 GetRecentLogs 返回顺序为旧→新。
func TestHubGetRecentLogsOrder(t *testing.T) {
	h := NewHub(DefaultBufferSize)
	h.SetLevel(LevelDebug)

	for i := 0; i < 10; i++ {
		h.Info("mod", "msg")
	}

	logs := h.GetRecentLogs(3)
	if len(logs) != 3 {
		t.Fatalf("expected 3 logs, got %d", len(logs))
	}
	// 由于 GetRecentLogs 返回最近 N 条,应该是最后 3 条。
	// 这里我们只能验证数量与时间非递减。
	for i := 1; i < len(logs); i++ {
		if logs[i].Timestamp.Before(logs[i-1].Timestamp) {
			t.Errorf("logs not in chronological order at index %d", i)
		}
	}

	// count 大于已有日志数,应返回全部。
	all := h.GetRecentLogs(1000)
	if len(all) != 10 {
		t.Errorf("expected 10 logs, got %d", len(all))
	}

	// count <= 0 应返回 nil。
	if got := h.GetRecentLogs(0); got != nil {
		t.Errorf("expected nil for count=0, got %v", got)
	}
	if got := h.GetRecentLogs(-1); got != nil {
		t.Errorf("expected nil for count=-1, got %v", got)
	}
}

// TestHubBufferSizeTrim 验证缓冲超过阈值时丢弃最旧日志。
func TestHubBufferSizeTrim(t *testing.T) {
	// 用很小的缓冲,确保会触发丢弃。
	h := NewHub(512)
	h.SetLevel(LevelDebug)

	for i := 0; i < 200; i++ {
		h.Info("mod", "this is a log message that fills the buffer")
	}

	// 验证总字节数不超过阈值。
	if used := h.BufferBytes(); used > h.MaxBufferBytes() {
		t.Errorf("buffer bytes %d > max %d", used, h.MaxBufferBytes())
	}

	logs := h.GetRecentLogs(10000)
	if len(logs) == 0 {
		t.Fatal("expected some logs after trim, got 0")
	}
	if len(logs) == 200 {
		t.Error("expected trimming, but all 200 logs retained")
	}
}

// TestHubSetBufferSize 验证动态调整缓冲大小会触发立即裁剪。
func TestHubSetBufferSize(t *testing.T) {
	h := NewHub(10 * 1024 * 1024)
	h.SetLevel(LevelDebug)

	for i := 0; i < 100; i++ {
		h.Info("mod", "msg")
	}
	if got := len(h.GetRecentLogs(10000)); got != 100 {
		t.Fatalf("expected 100 logs before shrink, got %d", got)
	}

	// 缩小缓冲到很小,应立即裁剪。
	h.SetBufferSize(256)
	logs := h.GetRecentLogs(10000)
	if len(logs) >= 100 {
		t.Errorf("expected fewer logs after shrink, got %d", len(logs))
	}
	if used := h.BufferBytes(); used > h.MaxBufferBytes() {
		t.Errorf("after shrink, buffer bytes %d > max %d", used, h.MaxBufferBytes())
	}

	// size <= 0 应被忽略,不影响当前缓冲。
	prevMax := h.MaxBufferBytes()
	h.SetBufferSize(0)
	if h.MaxBufferBytes() != prevMax {
		t.Errorf("SetBufferSize(0) should be ignored, max changed from %d to %d",
			prevMax, h.MaxBufferBytes())
	}
}

// TestHubSlowConsumerDrop 验证慢消费者的新日志会被丢弃,
// 不影响其他订阅者,且 Hub 自身的环形缓冲仍保留日志。
func TestHubSlowConsumerDrop(t *testing.T) {
	h := NewHub(DefaultBufferSize)
	h.SetLevel(LevelDebug)

	ch, unsub := h.Subscribe()
	defer unsub()

	// 不消费,持续写入,订阅者通道(缓冲 256)满后会丢弃。
	for i := 0; i < 1000; i++ {
		h.Info("mod", "msg")
	}

	// 排空订阅者通道。
	received := 0
drain:
	for {
		select {
		case <-ch:
			received++
		default:
			break drain
		}
	}

	// 订阅者缓冲为 256,应最多收到 256 条,其余被丢弃。
	if received > subscriberBuffer {
		t.Errorf("expected at most %d received, got %d", subscriberBuffer, received)
	}
	if received == 1000 {
		t.Error("expected slow consumer drops, but received all 1000")
	}

	// Hub 自身的环形缓冲应保留全部 1000 条日志(因为缓冲远大于占用)。
	if got := len(h.GetRecentLogs(10000)); got != 1000 {
		t.Errorf("Hub buffer should retain all 1000 logs, got %d", got)
	}
}

// TestHubMultipleSubscribers 验证多个订阅者各自独立收日志,
// 其中一个慢消费者不影响其他订阅者。
func TestHubMultipleSubscribers(t *testing.T) {
	h := NewHub(DefaultBufferSize)
	h.SetLevel(LevelDebug)

	ch1, unsub1 := h.Subscribe()
	ch2, unsub2 := h.Subscribe()
	defer unsub1()
	defer unsub2()

	// ch1 正常消费,ch2 不消费(模拟慢消费者)。
	var received1 int
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case _, ok := <-ch1:
				if !ok {
					return
				}
				received1++
			case <-time.After(200 * time.Millisecond):
				return
			}
		}
	}()

	// 写入 50 条,ch1 应能收到大部分,ch2 通道(缓冲 256)足以容纳不会丢。
	for i := 0; i < 50; i++ {
		h.Info("mod", "msg")
	}

	wg.Wait()

	if received1 < 50 {
		t.Errorf("ch1 expected 50 received, got %d", received1)
	}

	// ch2 应能从通道读到 50 条(因为缓冲足够)。
	received2 := 0
drain2:
	for {
		select {
		case <-ch2:
			received2++
		default:
			break drain2
		}
	}
	if received2 != 50 {
		t.Errorf("ch2 expected 50 received, got %d", received2)
	}
}

// TestHubConcurrent 验证并发写入下日志数量正确,无竞态。
func TestHubConcurrent(t *testing.T) {
	h := NewHub(10 * 1024 * 1024)
	h.SetLevel(LevelDebug)

	const goroutines = 10
	const perG = 100
	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < perG; j++ {
				h.Info("mod", "concurrent msg")
			}
		}()
	}
	wg.Wait()

	logs := h.GetRecentLogs(goroutines * perG * 10)
	if len(logs) != goroutines*perG {
		t.Errorf("expected %d logs, got %d", goroutines*perG, len(logs))
	}
}

// TestHubEmptyBufferGetRecent 验证空缓冲时 GetRecentLogs 返回空切片。
func TestHubEmptyBufferGetRecent(t *testing.T) {
	h := NewHub(DefaultBufferSize)
	logs := h.GetRecentLogs(10)
	if len(logs) != 0 {
		t.Errorf("expected 0 logs from empty hub, got %d", len(logs))
	}
}

// TestDefaultHub 验证包级默认 Hub 可用。
func TestDefaultHub(t *testing.T) {
	if Default() == nil {
		t.Fatal("Default() returned nil")
	}
	// 仅验证可调用,不验证内容(避免污染全局状态)。
	Default().Info("test", "default hub sanity")
}

// 确保类型实现了预期接口(编译期检查)。
var _ types.LogEntry = types.LogEntry{}
