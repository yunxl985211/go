package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// TestDefaultConfig 验证 DefaultConfig 返回值与各默认常量一致。
func TestDefaultConfig(t *testing.T) {
	c := DefaultConfig()
	if c.Concurrency != DefaultConcurrency {
		t.Errorf("Concurrency = %d, want %d", c.Concurrency, DefaultConcurrency)
	}
	if c.Timeout != DefaultTimeout {
		t.Errorf("Timeout = %d, want %d", c.Timeout, DefaultTimeout)
	}
	if c.Strategy != DefaultStrategy {
		t.Errorf("Strategy = %q, want %q", c.Strategy, DefaultStrategy)
	}
	if c.LogLevel != DefaultLogLevel {
		t.Errorf("LogLevel = %q, want %q", c.LogLevel, DefaultLogLevel)
	}
	if c.PassivePort != DefaultPassivePort {
		t.Errorf("PassivePort = %d, want %d", c.PassivePort, DefaultPassivePort)
	}
	if c.LogBufferSize != DefaultLogBufferSize {
		t.Errorf("LogBufferSize = %d, want %d", c.LogBufferSize, DefaultLogBufferSize)
	}
	if c.Proxy != "" || c.DNS != "" {
		t.Errorf("Proxy/DNS should be empty in defaults, got %q/%q", c.Proxy, c.DNS)
	}
}

// TestLoadMissingFile 验证文件不存在时使用默认值且不报错。
func TestLoadMissingFile(t *testing.T) {
	dir, err := os.MkdirTemp("", "shadowless-cfg-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	c := Config{}
	c.SetPath(filepath.Join(dir, "nested", "config.json"))

	if err := c.Load(); err != nil {
		t.Fatalf("Load returned error for missing file: %v", err)
	}
	// 应填上默认值。
	if c.Concurrency != DefaultConcurrency {
		t.Errorf("Concurrency = %d, want default %d", c.Concurrency, DefaultConcurrency)
	}
	if c.Strategy != DefaultStrategy {
		t.Errorf("Strategy = %q, want default %q", c.Strategy, DefaultStrategy)
	}
	// path 应被记录。
	if c.Path() == "" {
		t.Error("Path() should be set after Load")
	}
}

// TestSaveAndLoad 验证保存后能完整读回。
func TestSaveAndLoad(t *testing.T) {
	dir, err := os.MkdirTemp("", "shadowless-cfg-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	orig := Config{
		Concurrency:   100,
		Timeout:       60,
		Strategy:      "aggressive",
		Proxy:         "http://127.0.0.1:8080",
		DNS:           "8.8.8.8:53",
		LogLevel:      "DEBUG",
		PassivePort:   9999,
		LogBufferSize: 1024 * 1024,
	}
	orig.SetPath(filepath.Join(dir, "config.json"))

	if err := orig.Save(); err != nil {
		t.Fatalf("Save returned error: %v", err)
	}

	// 验证文件实际存在。
	if _, err := os.Stat(orig.Path()); err != nil {
		t.Fatalf("config file not created: %v", err)
	}

	// 用新实例读回。
	var loaded Config
	loaded.SetPath(orig.Path())
	if err := loaded.Load(); err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	// 同包下 reflect.DeepEqual 可见非导出字段 path,
	// 两者 path 经上面 SetPath(orig.Path()) 与 Load 内部赋值后一致。
	if !reflect.DeepEqual(loaded, orig) {
		t.Errorf("loaded = %+v, want %+v", loaded, orig)
	}
}

// TestLoadFillsDefaults 验证读取的 JSON 缺失字段时会被填上默认值。
func TestLoadFillsDefaults(t *testing.T) {
	dir, err := os.MkdirTemp("", "shadowless-cfg-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	// 写入一个仅含部分字段的 JSON。
	partial := map[string]interface{}{
		"proxy":    "http://127.0.0.1:8080",
		"strategy": "aggressive",
	}
	data, _ := json.Marshal(partial)
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	var c Config
	c.SetPath(path)
	if err := c.Load(); err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	// 已有字段保留。
	if c.Proxy != "http://127.0.0.1:8080" {
		t.Errorf("Proxy = %q, want preserved", c.Proxy)
	}
	if c.Strategy != "aggressive" {
		t.Errorf("Strategy = %q, want preserved", c.Strategy)
	}
	// 缺失字段填默认。
	if c.Concurrency != DefaultConcurrency {
		t.Errorf("Concurrency = %d, want default %d", c.Concurrency, DefaultConcurrency)
	}
	if c.Timeout != DefaultTimeout {
		t.Errorf("Timeout = %d, want default %d", c.Timeout, DefaultTimeout)
	}
	if c.LogLevel != DefaultLogLevel {
		t.Errorf("LogLevel = %q, want default %q", c.LogLevel, DefaultLogLevel)
	}
	if c.PassivePort != DefaultPassivePort {
		t.Errorf("PassivePort = %d, want default %d", c.PassivePort, DefaultPassivePort)
	}
	if c.LogBufferSize != DefaultLogBufferSize {
		t.Errorf("LogBufferSize = %d, want default %d", c.LogBufferSize, DefaultLogBufferSize)
	}
}

// TestReset 验证 Reset 恢复默认值且保留 path。
func TestReset(t *testing.T) {
	c := Config{
		Concurrency:   999,
		Timeout:       999,
		Strategy:      "aggressive",
		Proxy:         "http://1.2.3.4",
		DNS:           "1.1.1.1",
		LogLevel:      "ERROR",
		PassivePort:   1,
		LogBufferSize: 1,
	}
	c.SetPath("/tmp/some-path.json")

	c.Reset()

	if c.Concurrency != DefaultConcurrency {
		t.Errorf("Concurrency = %d, want default", c.Concurrency)
	}
	if c.Timeout != DefaultTimeout {
		t.Errorf("Timeout = %d, want default", c.Timeout)
	}
	if c.Strategy != DefaultStrategy {
		t.Errorf("Strategy = %q, want default", c.Strategy)
	}
	if c.LogLevel != DefaultLogLevel {
		t.Errorf("LogLevel = %q, want default", c.LogLevel)
	}
	if c.PassivePort != DefaultPassivePort {
		t.Errorf("PassivePort = %d, want default", c.PassivePort)
	}
	if c.LogBufferSize != DefaultLogBufferSize {
		t.Errorf("LogBufferSize = %d, want default", c.LogBufferSize)
	}
	if c.Proxy != "" || c.DNS != "" {
		t.Errorf("Proxy/DNS should be cleared, got %q/%q", c.Proxy, c.DNS)
	}
	// path 应保留。
	if c.Path() != "/tmp/some-path.json" {
		t.Errorf("Path() = %q, want preserved", c.Path())
	}
}

// TestSaveCreatesDirectory 验证 Save 会自动创建嵌套目录。
func TestSaveCreatesDirectory(t *testing.T) {
	dir, err := os.MkdirTemp("", "shadowless-cfg-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	c := DefaultConfig()
	c.SetPath(filepath.Join(dir, "a", "b", "c", "config.json"))
	if err := c.Save(); err != nil {
		t.Fatalf("Save failed to create nested dir: %v", err)
	}
	if _, err := os.Stat(c.Path()); err != nil {
		t.Errorf("config file not created at nested path: %v", err)
	}
}

// TestProfiles 验证三档 profile 返回不同的 ScanOptions。
func TestProfiles(t *testing.T) {
	safe := SafeProfile()
	normal := NormalProfile()
	aggressive := AggressiveProfile()

	if safe.Strategy != "safe" {
		t.Errorf("SafeProfile().Strategy = %q, want safe", safe.Strategy)
	}
	if normal.Strategy != "normal" {
		t.Errorf("NormalProfile().Strategy = %q, want normal", normal.Strategy)
	}
	if aggressive.Strategy != "aggressive" {
		t.Errorf("AggressiveProfile().Strategy = %q, want aggressive", aggressive.Strategy)
	}

	// 三档并发应递增。
	if !(safe.Concurrency < normal.Concurrency && normal.Concurrency < aggressive.Concurrency) {
		t.Errorf("concurrency not increasing: safe=%d normal=%d aggressive=%d",
			safe.Concurrency, normal.Concurrency, aggressive.Concurrency)
	}
	// 三档超时应递减(激进模式超时最短)。
	if !(safe.Timeout > normal.Timeout && normal.Timeout > aggressive.Timeout) {
		t.Errorf("timeout not decreasing: safe=%d normal=%d aggressive=%d",
			safe.Timeout, normal.Timeout, aggressive.Timeout)
	}
	// 三档 payload 变异应不同。
	if safe.PayloadMutation == normal.PayloadMutation ||
		normal.PayloadMutation == aggressive.PayloadMutation {
		t.Errorf("payload mutation not distinct: %s/%s/%s",
			safe.PayloadMutation, normal.PayloadMutation, aggressive.PayloadMutation)
	}
	// 三档请求间隔应递减。
	if !(safe.RequestInterval > normal.RequestInterval &&
		normal.RequestInterval > aggressive.RequestInterval) {
		t.Errorf("request interval not decreasing: safe=%d normal=%d aggressive=%d",
			safe.RequestInterval, normal.RequestInterval, aggressive.RequestInterval)
	}
}

// TestProfileFor 验证 ProfileFor 路由正确。
func TestProfileFor(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{"safe", "safe"},
		{"normal", "normal"},
		{"aggressive", "aggressive"},
		{"unknown", "normal"}, // 未识别回退到 normal
		{"", "normal"},
	}
	for _, c := range cases {
		got := ProfileFor(c.input)
		if got.Strategy != c.want {
			t.Errorf("ProfileFor(%q).Strategy = %q, want %q", c.input, got.Strategy, c.want)
		}
	}
}
