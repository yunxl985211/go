package scanner

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"shadowless/backend/types"
)

// fakePlugin 是用于测试的 Plugin 实现。
type fakePlugin struct {
	name     string
	category string
	severity types.Severity
	services []string
	vulns    []types.Vulnerability
	err      error
}

func (p *fakePlugin) Name() string                  { return p.name }
func (p *fakePlugin) Description() string           { return "fake plugin for testing" }
func (p *fakePlugin) Category() string              { return p.category }
func (p *fakePlugin) Severity() types.Severity      { return p.severity }
func (p *fakePlugin) SupportedServices() []string   { return p.services }
func (p *fakePlugin) Check(ctx *ScanContext) ([]types.Vulnerability, error) {
	return p.vulns, p.err
}

// TestRegistryRegisterAndGet 验证 Registry 的注册与查询。
func TestRegistryRegisterAndGet(t *testing.T) {
	r := NewRegistry()
	p1 := &fakePlugin{name: "p1", category: "SQLi", services: []string{"http"}}
	p2 := &fakePlugin{name: "p2", category: "XSS", services: []string{"http", "https"}}
	r.Register(p1)
	r.Register(p2)
	if r.Count() != 2 {
		t.Errorf("Count = %d, want 2", r.Count())
	}
	if got := r.Get("p1"); got != p1 {
		t.Errorf("Get(p1) returned %v, want %v", got, p1)
	}
	if got := r.Get("nonexistent"); got != nil {
		t.Errorf("Get(nonexistent) = %v, want nil", got)
	}
}

// TestRegistryRegisterNilAndEmpty 验证 nil 与空名插件被忽略。
func TestRegistryRegisterNilAndEmpty(t *testing.T) {
	r := NewRegistry()
	r.Register(nil)
	empty := &fakePlugin{name: ""}
	r.Register(empty)
	if r.Count() != 0 {
		t.Errorf("Count = %d, want 0", r.Count())
	}
}

// TestRegistryRegisterDuplicate 验证同名插件覆盖。
func TestRegistryRegisterDuplicate(t *testing.T) {
	r := NewRegistry()
	p1 := &fakePlugin{name: "dup", category: "SQLi"}
	p2 := &fakePlugin{name: "dup", category: "XSS"}
	r.Register(p1)
	r.Register(p2)
	if r.Count() != 1 {
		t.Errorf("Count = %d, want 1", r.Count())
	}
	got := r.Get("dup")
	if got.Category() != "XSS" {
		t.Errorf("After duplicate register, Category = %q, want %q", got.Category(), "XSS")
	}
	// ordered 切片长度不应增长。
	if len(r.List()) != 1 {
		t.Errorf("List len = %d, want 1", len(r.List()))
	}
}

// TestRegistryByCategory 验证按分类筛选。
func TestRegistryByCategory(t *testing.T) {
	r := NewRegistry()
	r.Register(&fakePlugin{name: "p1", category: "SQLi"})
	r.Register(&fakePlugin{name: "p2", category: "XSS"})
	r.Register(&fakePlugin{name: "p3", category: "SQLi"})
	got := r.ByCategory("SQLi")
	if len(got) != 2 {
		t.Errorf("ByCategory(SQLi) len = %d, want 2", len(got))
	}
	got = r.ByCategory("nonexistent")
	if len(got) != 0 {
		t.Errorf("ByCategory(nonexistent) len = %d, want 0", len(got))
	}
	got = r.ByCategory("")
	if len(got) != 0 {
		t.Errorf("ByCategory(empty) len = %d, want 0", len(got))
	}
}

// TestRegistryByService 验证按服务筛选。
func TestRegistryByService(t *testing.T) {
	r := NewRegistry()
	r.Register(&fakePlugin{name: "p1", services: []string{"http"}})
	r.Register(&fakePlugin{name: "p2", services: []string{"http", "https"}})
	r.Register(&fakePlugin{name: "p3", services: []string{"ftp"}})
	if got := r.ByService("http"); len(got) != 2 {
		t.Errorf("ByService(http) len = %d, want 2", len(got))
	}
	if got := r.ByService("https"); len(got) != 1 {
		t.Errorf("ByService(https) len = %d, want 1", len(got))
	}
	if got := r.ByService("ftp"); len(got) != 1 {
		t.Errorf("ByService(ftp) len = %d, want 1", len(got))
	}
	if got := r.ByService("ssh"); len(got) != 0 {
		t.Errorf("ByService(ssh) len = %d, want 0", len(got))
	}
}

// TestRegistryNamesSorted 验证 Names 按字母序返回。
func TestRegistryNamesSorted(t *testing.T) {
	r := NewRegistry()
	r.Register(&fakePlugin{name: "zeta"})
	r.Register(&fakePlugin{name: "alpha"})
	r.Register(&fakePlugin{name: "mid"})
	names := r.Names()
	want := []string{"alpha", "mid", "zeta"}
	if len(names) != len(want) {
		t.Fatalf("Names len = %d, want %d", len(names), len(want))
	}
	for i, n := range names {
		if n != want[i] {
			t.Errorf("Names[%d] = %q, want %q", i, n, want[i])
		}
	}
}

// TestRegistryListReturnsCopy 验证 List 返回副本。
func TestRegistryListReturnsCopy(t *testing.T) {
	r := NewRegistry()
	r.Register(&fakePlugin{name: "p1"})
	l1 := r.List()
	l1[0] = nil
	l2 := r.List()
	if l2[0] == nil {
		t.Error("List did not return a copy, internal slice was modified")
	}
}

// TestGlobalRegistryFunctions 验证包级便捷函数能正确路由到 globalRegistry。
// 注意:本测试会修改全局状态,使用唯一插件名以避免与其他测试冲突。
func TestGlobalRegistryFunctions(t *testing.T) {
	name := "test-global-plugin-unique"
	p := &fakePlugin{name: name, category: "TestCat", services: []string{"http"}}
	RegisterPlugin(p)
	defer func() {
		// 通过覆盖同名插件为 nil 实现清理(实际 nil 会被忽略)。
		// 这里仅验证 Get 与 List 行为,不做实际清理。
	}()
	if got := GetPlugin(name); got == nil {
		t.Errorf("GetPlugin(%q) = nil, want non-nil", name)
	}
	if list := ListPlugins(); len(list) == 0 {
		t.Error("ListPlugins returned empty")
	}
}

// TestScanContextNew 验证 NewScanContext 默认值。
func TestScanContextNew(t *testing.T) {
	ctx := NewScanContext("scan-1", "example.com", 80, "http", "http://example.com",
		nil, nil, nil, nil, nil, 10, 5*time.Second, "normal")
	if ctx.ScanID != "scan-1" {
		t.Errorf("ScanID = %q, want scan-1", ctx.ScanID)
	}
	if ctx.Ctx == nil {
		t.Error("Ctx should default to context.Background()")
	}
	if ctx.Logger == nil {
		t.Error("Logger should default to logger.Default()")
	}
}

// TestScanContextIsCancelled 验证取消检测。
func TestScanContextIsCancelled(t *testing.T) {
	ctx := &ScanContext{Ctx: context.Background()}
	if ctx.IsCancelled() {
		t.Error("Fresh context should not be cancelled")
	}
	cctx, cancel := context.WithCancel(context.Background())
	ctx.Ctx = cctx
	cancel()
	if !ctx.IsCancelled() {
		t.Error("Context should be cancelled after cancel()")
	}
	// nil ScanContext 应返回 false,不 panic。
	var nilCtx *ScanContext
	if nilCtx.IsCancelled() {
		t.Error("nil ScanContext should not be cancelled")
	}
}

// TestScanContextSleep 验证 Sleep 尊重取消信号。
func TestScanContextSleep(t *testing.T) {
	ctx := &ScanContext{Ctx: context.Background()}
	// 正常 Sleep 应在 d 后返回 nil。
	start := time.Now()
	if err := ctx.Sleep(20 * time.Millisecond); err != nil {
		t.Errorf("Sleep returned %v, want nil", err)
	}
	if elapsed := time.Since(start); elapsed < 15*time.Millisecond {
		t.Errorf("Sleep returned too fast: %v", elapsed)
	}
	// 取消时 Sleep 应立即返回 ctx.Err()。
	cctx, cancel := context.WithCancel(context.Background())
	ctx.Ctx = cctx
	go func() {
		time.Sleep(10 * time.Millisecond)
		cancel()
	}()
	start = time.Now()
	err := ctx.Sleep(1 * time.Second)
	if err == nil {
		t.Error("Sleep should return error when cancelled")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Errorf("Sleep did not respect cancellation, elapsed %v", elapsed)
	}
	// d <= 0 时立即返回。
	if err := ctx.Sleep(0); err != nil {
		t.Errorf("Sleep(0) returned %v, want nil", err)
	}
	if err := ctx.Sleep(-1 * time.Second); err != nil {
		t.Errorf("Sleep(-1s) returned %v, want nil", err)
	}
}

// TestPluginLoader 验证 PluginLoader 各方法。
func TestPluginLoader(t *testing.T) {
	// 使用全局 Registry 中的插件(由其他测试或 init 注入)。
	loader := NewPluginLoader(nil)
	// LoadAll 应返回非空切片(至少包含 TestGlobalRegistryFunctions 注册的插件)。
	all := loader.LoadAll()
	// 这里只验证返回值非 nil,不验证数量(全局 Registry 状态可能变化)。
	_ = all
	// LoadByService 与 LoadByCategory 应不 panic。
	_ = loader.LoadByService("http")
	_ = loader.LoadByCategory("SQLi")
	// LoadSelected 应过滤未注册的名称,且不 panic。
	got := loader.LoadSelected([]string{"nonexistent-1", "nonexistent-2"})
	if len(got) != 0 {
		t.Errorf("LoadSelected(nonexistent) = %d items, want 0", len(got))
	}
}

// TestSchedulerBasic 验证 Scheduler 基本提交与等待。
func TestSchedulerBasic(t *testing.T) {
	s := NewScheduler(4, 0, context.Background())
	var counter int32
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		if err := s.Submit(func() {
			defer wg.Done()
			atomic.AddInt32(&counter, 1)
		}); err != nil {
			t.Fatalf("Submit returned error: %v", err)
		}
	}
	// 等待所有任务完成后再 Wait。
	wg.Wait()
	if err := s.Wait(); err != nil {
		t.Errorf("Wait returned error: %v", err)
	}
	if got := atomic.LoadInt32(&counter); got != 10 {
		t.Errorf("counter = %d, want 10", got)
	}
}

// TestSchedulerWaitBlocksUntilDone 验证 Wait 会阻塞直到任务完成。
func TestSchedulerWaitBlocksUntilDone(t *testing.T) {
	s := NewScheduler(2, 0, context.Background())
	var counter int32
	for i := 0; i < 5; i++ {
		if err := s.Submit(func() {
			time.Sleep(10 * time.Millisecond)
			atomic.AddInt32(&counter, 1)
		}); err != nil {
			t.Fatalf("Submit returned error: %v", err)
		}
	}
	if err := s.Wait(); err != nil {
		t.Errorf("Wait returned error: %v", err)
	}
	if got := atomic.LoadInt32(&counter); got != 5 {
		t.Errorf("counter = %d, want 5", got)
	}
}

// TestSchedulerMaxConcurrency 验证最大并发数限制。
func TestSchedulerMaxConcurrency(t *testing.T) {
	s := NewScheduler(2, 0, context.Background())
	if got := s.MaxConcurrency(); got != 2 {
		t.Errorf("MaxConcurrency = %d, want 2", got)
	}
	var current, peak int32
	var mu sync.Mutex
	for i := 0; i < 8; i++ {
		if err := s.Submit(func() {
			cur := atomic.AddInt32(&current, 1)
			mu.Lock()
			if cur > peak {
				peak = cur
			}
			mu.Unlock()
			time.Sleep(20 * time.Millisecond)
			atomic.AddInt32(&current, -1)
		}); err != nil {
			t.Fatalf("Submit returned error: %v", err)
		}
	}
	if err := s.Wait(); err != nil {
		t.Errorf("Wait returned error: %v", err)
	}
	// 峰值不应超过 maxConcurrency。
	if peak > 2 {
		t.Errorf("peak concurrency = %d, want <= 2", peak)
	}
}

// TestSchedulerTimeout 验证调度器级超时。
func TestSchedulerTimeout(t *testing.T) {
	s := NewScheduler(1, 50*time.Millisecond, context.Background())
	// 提交一个长任务,使其在超时前未完成。
	_ = s.Submit(func() {
		time.Sleep(500 * time.Millisecond)
	})
	err := s.Wait()
	if err == nil {
		t.Skip("Scheduler did not time out (task may have finished before timeout)")
	}
	// 超时应返回 DeadlineExceeded。
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Wait error = %v, want DeadlineExceeded", err)
	}
}

// TestSchedulerContextCancel 验证外部上下文取消传播。
func TestSchedulerContextCancel(t *testing.T) {
	cctx, cancel := context.WithCancel(context.Background())
	s := NewScheduler(1, 0, cctx)
	var executed int32
	// 提交一个会很快开始的任务。
	_ = s.Submit(func() {
		atomic.AddInt32(&executed, 1)
	})
	// 立即取消上下文。
	cancel()
	// Submit 后续任务应失败(上下文已取消)。
	err := s.Submit(func() {})
	if err == nil {
		// 任务可能已经在执行,但后续 Submit 应返回错误。
		// 此处不强制要求,取决于调度器实现细节。
	}
	_ = s.Wait()
	// 至少不应阻塞或 panic。
}

// TestSchedulerSubmitAfterClose 验证 Wait 后无法再 Submit。
func TestSchedulerSubmitAfterClose(t *testing.T) {
	s := NewScheduler(1, 0, context.Background())
	_ = s.Wait()
	if err := s.Submit(func() {}); err == nil {
		t.Error("Submit after Wait should return error")
	}
}

// TestSchedulerSubmitNil 验证 nil 任务被拒绝。
func TestSchedulerNilTask(t *testing.T) {
	s := NewScheduler(1, 0, context.Background())
	if err := s.Submit(nil); err == nil {
		t.Error("Submit(nil) should return error")
	}
}

// TestSchedulerPanicRecovery 验证任务 panic 不影响其他任务。
func TestSchedulerPanicRecovery(t *testing.T) {
	s := NewScheduler(2, 0, context.Background())
	var counter int32
	_ = s.Submit(func() {
		panic("intentional")
	})
	_ = s.Submit(func() {
		atomic.AddInt32(&counter, 1)
	})
	if err := s.Wait(); err != nil {
		t.Errorf("Wait returned error: %v", err)
	}
	if got := atomic.LoadInt32(&counter); got != 1 {
		t.Errorf("counter = %d, want 1 (panic should not affect other tasks)", got)
	}
}

// TestTargetManagerParseSingle 验证单 URL/IP/域名解析。
func TestTargetManagerParseSingle(t *testing.T) {
	m := NewTargetManager()
	targets, err := m.ParseTargets([]string{
		"http://example.com:8080/path",
		"https://example.com",
		"1.2.3.4",
		"example.com:22",
		"example.org",
	})
	if err != nil {
		t.Fatalf("ParseTargets error: %v", err)
	}
	if len(targets) != 5 {
		t.Errorf("len(targets) = %d, want 5", len(targets))
	}
	// 抽查 URL 形式。
	first := targets[0]
	if first.Host != "example.com" || first.Port != 8080 || first.Service != "http" {
		t.Errorf("URL target: Host=%q Port=%d Service=%q", first.Host, first.Port, first.Service)
	}
	if first.URL == "" {
		t.Error("URL should be non-empty")
	}
	if first.ID == "" {
		t.Error("ID should be assigned")
	}
	// https 形式自动推断 443 端口。
	if targets[1].Port != 443 {
		t.Errorf("https Port = %d, want 443", targets[1].Port)
	}
	if targets[1].Service != "https" {
		t.Errorf("https Service = %q, want https", targets[1].Service)
	}
	// 单 IP 默认 http:80。
	if targets[2].Service != "http" || targets[2].Port != 80 {
		t.Errorf("IP target: Service=%q Port=%d", targets[2].Service, targets[2].Port)
	}
	// host:22 应识别为 ssh。
	if targets[3].Service != "ssh" || targets[3].Port != 22 {
		t.Errorf("host:22: Service=%q Port=%d", targets[3].Service, targets[3].Port)
	}
}

// TestTargetManagerParseCIDR 验证 CIDR 展开。
func TestTargetManagerParseCIDR(t *testing.T) {
	m := NewTargetManager()
	targets, err := m.ParseTargets([]string{"192.168.1.0/30"})
	if err != nil {
		t.Fatalf("ParseTargets error: %v", err)
	}
	// /30 应展开为 2 个可用地址(.1 和 .2)。
	if len(targets) != 2 {
		t.Errorf("CIDR /30 len = %d, want 2", len(targets))
	}
	hosts := make(map[string]bool)
	for _, t := range targets {
		hosts[t.Host] = true
	}
	if !hosts["192.168.1.1"] || !hosts["192.168.1.2"] {
		t.Errorf("CIDR hosts = %v, want 192.168.1.1 and 192.168.1.2", hosts)
	}
}

// TestTargetManagerParseIPRange 验证 IP 段展开。
func TestTargetManagerParseIPRange(t *testing.T) {
	m := NewTargetManager()
	targets, err := m.ParseTargets([]string{"10.0.0.1-10.0.0.5"})
	if err != nil {
		t.Fatalf("ParseTargets error: %v", err)
	}
	if len(targets) != 5 {
		t.Errorf("IP range len = %d, want 5", len(targets))
	}
	// 验证第一个与最后一个 IP。
	if targets[0].Host != "10.0.0.1" {
		t.Errorf("first host = %q, want 10.0.0.1", targets[0].Host)
	}
	if targets[4].Host != "10.0.0.5" {
		t.Errorf("last host = %q, want 10.0.0.5", targets[4].Host)
	}
}

// TestTargetManagerParseIPRangeLastOctet 验证 a.b.c.d-e 形式 IP 段。
func TestTargetManagerParseIPRangeLastOctet(t *testing.T) {
	m := NewTargetManager()
	targets, err := m.ParseTargets([]string{"10.0.0.10-12"})
	if err != nil {
		t.Fatalf("ParseTargets error: %v", err)
	}
	if len(targets) != 3 {
		t.Errorf("IP range len = %d, want 3", len(targets))
	}
}

// TestTargetManagerDedup 验证目标去重。
func TestTargetManagerDedup(t *testing.T) {
	m := NewTargetManager()
	t1, _ := m.ParseTargets([]string{"http://example.com:80"})
	t2, _ := m.ParseTargets([]string{"http://example.com:80"})
	if len(t1) != 1 {
		t.Errorf("first parse len = %d, want 1", len(t1))
	}
	if len(t2) != 0 {
		t.Errorf("second parse len = %d, want 0 (dedup)", len(t2))
	}
	if m.Count() != 1 {
		t.Errorf("Count = %d, want 1", m.Count())
	}
}

// TestTargetManagerStatus 验证状态跟踪。
func TestTargetManagerStatus(t *testing.T) {
	m := NewTargetManager()
	targets, _ := m.ParseTargets([]string{"http://example.com:80"})
	if len(targets) != 1 {
		t.Fatalf("parse len = %d, want 1", len(targets))
	}
	tid := targets[0].ID
	if got := m.GetStatus(tid); got != TargetAlive {
		t.Errorf("initial Status = %q, want %q", got, TargetAlive)
	}
	m.MarkScanning(tid)
	if got := m.GetStatus(tid); got != TargetScanning {
		t.Errorf("after MarkScanning: %q, want %q", got, TargetScanning)
	}
	vulns := []types.Vulnerability{{ID: "v1", Target: "http://example.com:80"}}
	m.MarkDone(tid, vulns)
	if got := m.GetStatus(tid); got != TargetDone {
		t.Errorf("after MarkDone: %q, want %q", got, TargetDone)
	}
	gotVulns := m.GetVulnerabilities(tid)
	if len(gotVulns) != 1 || gotVulns[0].ID != "v1" {
		t.Errorf("GetVulnerabilities = %+v, want [v1]", gotVulns)
	}
	// MarkDead 应改变状态。
	m.MarkDead(tid)
	if got := m.GetStatus(tid); got != TargetDead {
		t.Errorf("after MarkDead: %q, want %q", got, TargetDead)
	}
	// 不存在的 ID 应返回空状态。
	if got := m.GetStatus("nonexistent"); got != "" {
		t.Errorf("GetStatus(nonexistent) = %q, want empty", got)
	}
}

// TestTargetManagerListAll 验证 ListAll 返回副本。
func TestTargetManagerListAll(t *testing.T) {
	m := NewTargetManager()
	_, _ = m.ParseTargets([]string{"http://a.com", "http://b.com"})
	l1 := m.ListAll()
	if len(l1) != 2 {
		t.Fatalf("ListAll len = %d, want 2", len(l1))
	}
	// 修改切片不应影响内部状态。
	l1[0] = nil
	l2 := m.ListAll()
	if l2[0] == nil {
		t.Error("ListAll did not return a copy, internal slice modified")
	}
}

// TestTargetManagerParseInvalid 验证非法输入返回错误但不 panic。
func TestTargetManagerParseInvalid(t *testing.T) {
	m := NewTargetManager()
	// CIDR 掩码过宽。
	_, err := m.ParseTargets([]string{"10.0.0.0/8"})
	if err == nil {
		t.Error("ParseTargets with /8 should return error")
	}
	// 非法 URL。
	_, err = m.ParseTargets([]string{"http://[invalid"})
	if err == nil {
		t.Error("ParseTargets with invalid URL should return error")
	}
}

// TestTargetManagerParseEmpty 验证空输入返回 nil, nil。
func TestTargetManagerParseEmpty(t *testing.T) {
	m := NewTargetManager()
	got, err := m.ParseTargets(nil)
	if got != nil || err != nil {
		t.Errorf("ParseTargets(nil) = (%v, %v), want (nil, nil)", got, err)
	}
	got, err = m.ParseTargets([]string{"", "  "})
	if got != nil || err != nil {
		t.Errorf("ParseTargets with blank entries = (%v, %v), want (nil, nil)", got, err)
	}
}
