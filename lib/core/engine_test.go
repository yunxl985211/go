package core

import (
	"context"
	"testing"
	"time"

	"gosm/lib/config"
)

// TestEngineInitShutdown 验证引擎初始化与关闭
func TestEngineInitShutdown(t *testing.T) {
	cfg := config.Default()
	eng := NewEngine(cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := eng.Init(ctx); err != nil {
		t.Fatalf("init: %v", err)
	}
	defer eng.Shutdown()

	if eng.HTTP() == nil {
		t.Fatal("expected http engine")
	}
	if eng.Results() == nil {
		t.Fatal("expected result store")
	}
	if eng.Modules() == nil {
		t.Fatal("expected module registry")
	}
	if eng.Scheduler() == nil {
		t.Fatal("expected scheduler")
	}
	if eng.Assets() == nil {
		t.Fatal("expected asset store")
	}
}

// TestEngineStats 验证引擎统计
func TestEngineStats(t *testing.T) {
	cfg := config.Default()
	eng := NewEngine(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = eng.Init(ctx)
	defer eng.Shutdown()

	time.Sleep(50 * time.Millisecond) // 让调度器循环跑一次

	stats := eng.Stats()
	if stats.Workers != cfg.Scan.Concurrency {
		t.Errorf("expected %d workers, got %d", cfg.Scan.Concurrency, stats.Workers)
	}
	if stats.StartedAt.IsZero() {
		t.Error("expected non-zero started_at")
	}
}

// TestAssetStore 验证资产存储
func TestAssetStore(t *testing.T) {
	store := NewAssetStore()

	a1 := &Asset{Type: "host", Target: "10.0.0.1", Product: "nginx", FoundBy: "active"}
	store.Upsert(a1)
	if a1.ID == "" {
		t.Fatal("expected ID assigned")
	}
	if store.Count() != 1 {
		t.Errorf("expected 1 asset, got %d", store.Count())
	}

	// 同 Target 应合并
	a2 := &Asset{Type: "host", Target: "10.0.0.1", Product: "apache", FoundBy: "active"}
	store.Upsert(a2)
	if store.Count() != 1 {
		t.Errorf("expected 1 asset after upsert, got %d", store.Count())
	}
	got, ok := store.GetByTarget("10.0.0.1")
	if !ok {
		t.Fatal("expected asset found")
	}
	if got.Product != "apache" {
		t.Errorf("expected product updated to apache, got %s", got.Product)
	}

	// 删除
	if !store.Delete(a1.ID) {
		t.Error("expected delete success")
	}
	if store.Count() != 0 {
		t.Errorf("expected 0 after delete, got %d", store.Count())
	}
}

// TestModuleRegistry 验证模块注册
func TestModuleRegistry(t *testing.T) {
	reg := NewModuleRegistry()

	m := &mockModule{name: "test_mod"}
	if err := reg.Register(m); err != nil {
		t.Fatalf("register: %v", err)
	}
	if err := reg.Register(m); err == nil {
		t.Error("expected duplicate register error")
	}
	got, ok := reg.Get("test_mod")
	if !ok || got != m {
		t.Error("expected get returns registered module")
	}
	if all := reg.All(); len(all) != 1 {
		t.Errorf("expected 1 module, got %d", len(all))
	}
	reg.Unregister("test_mod")
	if _, ok := reg.Get("test_mod"); ok {
		t.Error("expected unregistered")
	}
}

// mockModule 测试用 mock 模块
type mockModule struct {
	name string
}

func (m *mockModule) Name() string { return m.name }
func (m *mockModule) Init(*Engine) error { return nil }
func (m *mockModule) Execute(context.Context, *Task, *Engine) error { return nil }
func (m *mockModule) Destroy() error { return nil }
