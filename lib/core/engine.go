package core

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"gosm/lib/config"
)

// Engine 扫描引擎主逻辑，统筹协程调度、模块加载、任务分发的全局控制器。
// 管理全局工作协程池，负责模块的注册与生命周期管理，是所有扫描任务的总指挥。
type Engine struct {
	cfg      *config.Config
	http     *HTTPEngine
	results  *ResultStore
	modules  *ModuleRegistry
	scheduler *Scheduler
	pool     *workerPool
	logger   Logger
	events   *EventLogger
	burp     *BurpLinkage
	assets   *AssetStore

	// 生命周期
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	startedAt time.Time
	stopped   atomic.Bool

	// 嵌入资源已加载标志
	resourcesLoaded atomic.Bool
}

// EngineStats 引擎统计
type EngineStats struct {
	StartedAt     time.Time      `json:"started_at"`
	Uptime        string         `json:"uptime"`
	Workers       int            `json:"workers"`
	ActiveWorkers int64          `json:"active_workers"`
	QueueLength   int64          `json:"queue_length"`
	TasksSubmitted int64         `json:"tasks_submitted"`
	TasksDone      int64         `json:"tasks_done"`
	TasksFailed    int64         `json:"tasks_failed"`
	HTTPRequests   int64         `json:"http_requests"`
	ResultsTotal   int64         `json:"results_total"`
	Modules        []string      `json:"modules"`
	ResultsByRisk  map[RiskLevel]int `json:"results_by_risk"`
}

// NewEngine 创建扫描引擎实例（不启动）
func NewEngine(cfg *config.Config) *Engine {
	if cfg == nil {
		cfg = config.Default()
	}
	logger := NewLogger()
	return &Engine{
		cfg:      cfg,
		logger:   logger,
		results:  NewResultStore(),
		modules:  NewModuleRegistry(),
		events:   NewEventLogger(10000),
		assets:   NewAssetStore(),
	}
}

// Init 初始化引擎所有组件，启动协程池与调度器
func (e *Engine) Init(ctx context.Context) error {
	if e.cfg == nil {
		return fmt.Errorf("config not loaded")
	}
	if err := e.cfg.Validate(); err != nil {
		return fmt.Errorf("config invalid: %w", err)
	}

	// 绑定根上下文
	e.ctx, e.cancel = context.WithCancel(ctx)
	e.startedAt = time.Now()

	// 初始化指纹库
	fpStore := NewFingerprintStore(DefaultFingerprints())

	// 初始化 HTTP 引擎
	e.http = NewHTTPEngine(HTTPEngineConfig{
		DefaultTimeout:  e.cfg.HTTP.DefaultTimeout,
		MaxIdleConns:    e.cfg.HTTP.MaxIdleConns,
		MaxConnsPerHost: e.cfg.HTTP.MaxConnsPerHost,
		UserAgents:      e.cfg.HTTP.UserAgents,
		TLSInsecure:     e.cfg.HTTP.TLSInsecure,
	}, fpStore)

	// 初始化协程池
	poolSize := e.cfg.Scan.Concurrency
	if poolSize <= 0 {
		poolSize = 50
	}
	e.pool = newWorkerPool(poolSize, e)
	e.pool.Start()

	// 初始化调度器
	e.scheduler = NewScheduler(e)
	e.scheduler.Start(e.ctx)

	// 初始化 Burp 联动
	e.burp = NewBurpLinkage(e, e.cfg.Burp)

	e.logger.Infof("engine initialized: workers=%d, listen=%s, passive=%s",
		poolSize, e.cfg.HTTP.ListenAddr, e.cfg.Passive.ProxyAddr)
	return nil
}

// RegisterModule 注册业务模块（需在 Init 之后调用）
func (e *Engine) RegisterModule(m Module) error {
	if err := e.modules.Register(m); err != nil {
		return err
	}
	if err := m.Init(e); err != nil {
		return fmt.Errorf("init module %s: %w", m.Name(), err)
	}
	e.logger.Infof("module registered: %s", m.Name())
	return nil
}

// SubmitTask 提交扫描任务
func (e *Engine) SubmitTask(task *Task) error {
	if e.stopped.Load() {
		return fmt.Errorf("engine stopped")
	}
	return e.scheduler.Submit(task)
}

// Results 返回结果存储
func (e *Engine) Results() *ResultStore { return e.results }

// HTTP 返回 HTTP 引擎
func (e *Engine) HTTP() *HTTPEngine { return e.http }

// Modules 返回模块注册中心
func (e *Engine) Modules() *ModuleRegistry { return e.modules }

// Scheduler 返回调度器
func (e *Engine) Scheduler() *Scheduler { return e.scheduler }

// Logger 返回日志器
func (e *Engine) Logger() Logger { return e.logger }

// Events 返回事件日志器
func (e *Engine) Events() *EventLogger { return e.events }

// Assets 返回资产存储
func (e *Engine) Assets() *AssetStore { return e.assets }

// Burp 返回 Burp 联动模块
func (e *Engine) Burp() *BurpLinkage { return e.burp }

// Config 返回配置
func (e *Engine) Config() *config.Config { return e.cfg }

// MarkResourcesLoaded 标记静态资源已加载完成
func (e *Engine) MarkResourcesLoaded() { e.resourcesLoaded.Store(true) }

// ResourcesLoaded 静态资源是否已加载
func (e *Engine) ResourcesLoaded() bool { return e.resourcesLoaded.Load() }

// Stats 返回引擎统计
func (e *Engine) Stats() EngineStats {
	schedStats := e.scheduler.Stats()
	httpStats := e.http.Stats()
	resultStats := e.results.Stats()
	return EngineStats{
		StartedAt:      e.startedAt,
		Uptime:         time.Since(e.startedAt).String(),
		Workers:        len(e.pool.workers),
		ActiveWorkers:  schedStats.ActiveWorkers.Load(),
		QueueLength:    schedStats.QueueLength.Load(),
		TasksSubmitted: schedStats.TotalSubmitted.Load(),
		TasksDone:      schedStats.TotalCompleted.Load(),
		TasksFailed:    schedStats.TotalFailed.Load(),
		HTTPRequests:   httpStats.TotalRequests.Load(),
		ResultsTotal:   resultStats.Total,
		Modules:        e.moduleNames(),
		ResultsByRisk:  resultStats.ByRisk,
	}
}

// moduleNames 返回所有已注册模块名
func (e *Engine) moduleNames() []string {
	mods := e.modules.All()
	out := make([]string, 0, len(mods))
	for _, m := range mods {
		out = append(out, m.Name())
	}
	return out
}

// Shutdown 关闭引擎（异步）
func (e *Engine) Shutdown() {
	if e.stopped.Swap(true) {
		return
	}
	e.logger.Infof("engine shutting down...")
	if e.cancel != nil {
		e.cancel()
	}
	if e.scheduler != nil {
		e.scheduler.Stop()
	}
	if e.pool != nil {
		e.pool.Stop()
	}
	if e.http != nil {
		_ = e.http.Close()
	}
	// 销毁所有模块
	for _, m := range e.modules.All() {
		if err := m.Destroy(); err != nil {
			e.logger.Warnf("destroy module %s: %v", m.Name(), err)
		}
	}
	e.logger.Infof("engine stopped, results kept in memory until process exit")
}

// WaitShutdown 等待所有正在执行的任务收尾
func (e *Engine) WaitShutdown(ctx context.Context) {
	done := make(chan struct{})
	go func() {
		e.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		e.logger.Warnf("wait shutdown timeout, forcing exit")
	}
}

// Asset 资产模型
type Asset struct {
	ID         string            `json:"id"`
	Type       string            `json:"type"`        // host/domain/url/service/container
	Target     string            `json:"target"`      // IP / 域名 / URL
	Port       int               `json:"port,omitempty"`
	Service    string            `json:"service,omitempty"`
	Product    string            `json:"product,omitempty"`
	Version    string            `json:"version,omitempty"`
	OS         string            `json:"os,omitempty"`
	Tags       []string          `json:"tags,omitempty"`
	Group      string            `json:"group,omitempty"`
	Attrs      map[string]string `json:"attrs,omitempty"`
	FoundAt    time.Time         `json:"found_at"`
	Updated    time.Time         `json:"updated"`
	FoundBy    string            `json:"found_by,omitempty"` // 来源：active/passive/manual
	vulnCount  int
}

// AssetStore 资产存储（内存）
type AssetStore struct {
	mu       sync.RWMutex
	byID     map[string]*Asset
	byTarget map[string]*Asset
}

// NewAssetStore 创建资产存储
func NewAssetStore() *AssetStore {
	return &AssetStore{
		byID:     make(map[string]*Asset),
		byTarget: make(map[string]*Asset),
	}
}

// Upsert 新增或更新资产
func (s *AssetStore) Upsert(a *Asset) {
	if a.ID == "" {
		a.ID = generateAssetID()
	}
	now := time.Now()
	if a.FoundAt.IsZero() {
		a.FoundAt = now
	}
	a.Updated = now
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.byTarget[a.Target]; ok {
		// 合并字段
		if a.Product != "" {
			existing.Product = a.Product
		}
		if a.Version != "" {
			existing.Version = a.Version
		}
		if a.OS != "" {
			existing.OS = a.OS
		}
		if a.Service != "" {
			existing.Service = a.Service
		}
		existing.Updated = now
		return
	}
	cp := *a
	s.byID[a.ID] = &cp
	s.byTarget[a.Target] = &cp
}

// Get 按 ID 查询
func (s *AssetStore) Get(id string) (*Asset, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.byID[id]
	if !ok {
		return nil, false
	}
	cp := *a
	return &cp, true
}

// GetByTarget 按目标查询
func (s *AssetStore) GetByTarget(target string) (*Asset, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.byTarget[target]
	if !ok {
		return nil, false
	}
	cp := *a
	return &cp, true
}

// List 列出所有资产
func (s *AssetStore) List() []*Asset {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Asset, 0, len(s.byID))
	for _, a := range s.byID {
		cp := *a
		out = append(out, &cp)
	}
	return out
}

// Delete 删除资产
func (s *AssetStore) Delete(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.byID[id]
	if !ok {
		return false
	}
	delete(s.byID, id)
	delete(s.byTarget, a.Target)
	return true
}

// Clear 清空资产
func (s *AssetStore) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byID = make(map[string]*Asset)
	s.byTarget = make(map[string]*Asset)
}

// Count 返回资产总数
func (s *AssetStore) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.byID)
}

// assetIDCounter 资产 ID 计数器
var assetIDCounter atomic.Uint64

// generateAssetID 生成资产 ID
func generateAssetID() string {
	n := assetIDCounter.Add(1)
	return fmt.Sprintf("asset-%d-%d", time.Now().Unix(), n)
}
