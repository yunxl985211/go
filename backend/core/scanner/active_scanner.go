// active_scanner.go 实现无影扫描器的主动扫描主流程与多任务管理器 Manager。
//
// 主要组件:
//   - ActiveScanner: 单个目标的扫描执行器,串联存活探测 → 端口扫描 →
//     服务识别 → 插件加载 → 并发执行 → 结果收集;
//   - Manager: 全局扫描管理器,维护多个 ScanTask,支持启动/停止/暂停/恢复/
//     状态查询/结果获取;通过 sync.RWMutex 保护内部任务映射,所有方法协程安全;
//   - ScanTask: 单个扫描任务的运行时状态,含取消/暂停/恢复控制信号。
//
// 所有网络/插件错误均不 panic,转换为日志或跳过,以保证扫描任务不会因
// 单点错误而终止。
package scanner

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"shadowless/backend/logger"
	"shadowless/backend/network"
	"shadowless/backend/types"
)

// 扫描任务状态常量,与 types.ScanStatus.Status 字段约定一致。
const (
	scanStatusPending  = "pending"
	scanStatusRunning  = "running"
	scanStatusPaused   = "paused"
	scanStatusFinished = "finished"
	scanStatusFailed   = "failed"
	scanStatusStopped  = "stopped"
)

// 默认扫描参数,在 ScanOptions 字段为零值时使用。
const (
	defaultScanConcurrency = 10
	defaultScanTimeoutSec  = 30
	defaultScanStrategy    = "normal"
	defaultTopPorts        = 100
)

// ActiveScannerConfig 是 ActiveScanner 的构造配置,聚合扫描器所需的全部依赖。
type ActiveScannerConfig struct {
	// TargetManager 目标管理器,负责目标解析与状态跟踪。
	TargetManager *TargetManager
	// PluginLoader 插件加载器,按服务筛选插件。
	PluginLoader *PluginLoader
	// Dialer 共享拨号器,可为 nil(各探测器内部回退到 net.Dialer)。
	Dialer *network.Dialer
	// Logger 统一日志中心,严禁使用 log.Printf。
	Logger *logger.Hub
	// Options 扫描配置(策略、并发、超时、端口范围、启用的插件等)。
	Options types.ScanOptions
}

// ActiveScanner 是单个目标的扫描执行器,串联存活探测、端口扫描、
// 服务识别与插件并发执行四个阶段,并将结果回写到 TargetManager。
//
// ActiveScanner 自身状态字段不可变(在 Scan 调用前应配置完毕),
// 同一实例可被多个扫描任务共享,但每次 Scan 调用应使用独立 ScanContext。
type ActiveScanner struct {
	targetManager *TargetManager
	pluginLoader  *PluginLoader
	scheduler     *Scheduler
	dialer        *network.Dialer
	logger        *logger.Hub
	config        types.ScanOptions
	aliveProber   *AliveProber
	portScanner   *PortScanner
	serviceIdent  *ServiceIdentifier
}

// NewActiveScanner 根据配置创建一个新的 ActiveScanner。
// 内部会构造 AliveProber、PortScanner、ServiceIdentifier 三个子组件。
// 配置中缺失的字段(并发/超时)会以默认值填充。
func NewActiveScanner(cfg ActiveScannerConfig) *ActiveScanner {
	if cfg.Logger == nil {
		cfg.Logger = logger.Default()
	}
	if cfg.Options.Concurrency <= 0 {
		cfg.Options.Concurrency = defaultScanConcurrency
	}
	if cfg.Options.Timeout <= 0 {
		cfg.Options.Timeout = defaultScanTimeoutSec
	}
	if cfg.Options.Strategy == "" {
		cfg.Options.Strategy = defaultScanStrategy
	}
	timeout := time.Duration(cfg.Options.Timeout) * time.Second
	if timeout <= 0 {
		timeout = time.Duration(defaultScanTimeoutSec) * time.Second
	}
	return &ActiveScanner{
		targetManager: cfg.TargetManager,
		pluginLoader:  cfg.PluginLoader,
		dialer:        cfg.Dialer,
		logger:        cfg.Logger,
		config:        cfg.Options,
		aliveProber:   NewAliveProber(cfg.Dialer, cfg.Logger, timeout),
		portScanner:   NewPortScanner(cfg.Dialer, cfg.Logger, timeout, cfg.Options.Concurrency),
		serviceIdent:  NewServiceIdentifier(cfg.Dialer, cfg.Logger),
	}
}

// Scan 对单个 target 执行完整扫描流程,返回发现的漏洞列表。
// 流程:
//  1. 存活探测: 失败则标记 TargetDead 并返回 nil;
//  2. 端口扫描: 优先用 ScanOptions.Ports 指定端口,否则扫描 Top N 常用端口;
//  3. 服务识别: 对每个开放端口调用 ServiceIdentifier.Identify;
//  4. 插件执行: 对识别出的服务加载插件,通过 Scheduler 并发执行;
//  5. 结果收集: 汇总所有插件的发现并回写 TargetManager。
//
// ctx 控制取消与超时;target 为 nil 时返回 nil。
func (a *ActiveScanner) Scan(ctx *ScanContext, target *Target) []types.Vulnerability {
	if ctx == nil || target == nil {
		return nil
	}
	if a.logger != nil {
		a.logger.Info("scanner.active",
			fmt.Sprintf("开始扫描目标 %s (id=%s)", target.Raw, target.ID))
	}

	// 1. 存活探测。
	status := a.aliveProber.ProbeAll(target.Raw)
	if status != TargetAlive {
		if a.logger != nil {
			a.logger.Warn("scanner.active",
				fmt.Sprintf("目标 %s 不可达 (status=%s), 跳过扫描", target.Raw, status))
		}
		if a.targetManager != nil {
			a.targetManager.MarkDead(target.ID)
		}
		return nil
	}

	// 2. 端口扫描。
	ports := a.resolvePorts(target)
	var openPorts []OpenPort
	if len(ports) > 0 {
		openPorts = a.portScanner.ScanTCP(target.Host, ports)
	} else {
		openPorts = a.portScanner.ScanTopPorts(target.Host, defaultTopPorts)
	}
	if a.logger != nil {
		a.logger.Info("scanner.active",
			fmt.Sprintf("目标 %s 发现 %d 个开放端口", target.Host, len(openPorts)))
	}
	if len(openPorts) == 0 {
		// 没有开放端口,无可扫描的服务。
		if a.targetManager != nil {
			a.targetManager.MarkDone(target.ID, nil)
		}
		return nil
	}

	// 3. 服务识别 + 4. 插件执行。
	if a.targetManager != nil {
		a.targetManager.MarkScanning(target.ID)
	}
	var allVulns []types.Vulnerability
	var vulnMu sync.Mutex
	sched := NewScheduler(a.config.Concurrency, 0, ctx.Ctx)
	for _, op := range openPorts {
		if ctx.IsCancelled() {
			break
		}
		info, _ := a.serviceIdent.Identify(target.Host, op.Port, op.Protocol)
		if info == nil {
			info = &ServiceInfo{
				Name:      op.Service,
				Protocol:  op.Protocol,
				Confidence: minConfidence,
			}
		}
		serviceName := info.Name
		// 将识别出的服务名映射到插件支持的服务名(http/https 等)。
		pluginService := normalizePluginService(serviceName, op.Port)
		plugins := a.loadPluginsForService(pluginService)
		if a.logger != nil {
			a.logger.Debug("scanner.active",
				fmt.Sprintf("目标 %s:%d 服务 %s 加载 %d 个插件",
					target.Host, op.Port, pluginService, len(plugins)))
		}
		urlStr := buildTargetURL(target.Host, op.Port, pluginService)
		for _, plugin := range plugins {
			p := plugin
			port := op.Port
			svc := pluginService
			urlCopy := urlStr
			infoCopy := info
			err := sched.Submit(func() {
				if ctx.IsCancelled() {
					return
				}
				pluginCtx := NewScanContext(
					ctx.ScanID,
					target.Host,
					port,
					svc,
					urlCopy,
					a.dialer.HTTPClient(),
					a.logger,
					a.dialer,
					ctx.Ctx,
					&a.config.EvasionPipeline,
					a.config.Concurrency,
					time.Duration(a.config.Timeout)*time.Second,
					a.config.Strategy,
				)
				_ = infoCopy // info 已在 urlStr 等中表达,保留引用避免 GC
				vulns, err := p.Check(pluginCtx)
				if err != nil {
					if a.logger != nil {
						a.logger.Warn("scanner.active",
							fmt.Sprintf("插件 %s 在 %s:%d 执行失败: %v",
								p.Name(), target.Host, port, err))
					}
					return
				}
				if len(vulns) == 0 {
					return
				}
				// 关联扫描任务 ID 与目标信息。
				for i := range vulns {
					if vulns[i].ScanID == "" {
						vulns[i].ScanID = ctx.ScanID
					}
					if vulns[i].Target == "" {
						if urlCopy != "" {
							vulns[i].Target = urlCopy
						} else {
							vulns[i].Target = fmt.Sprintf("%s:%d", target.Host, port)
						}
					}
					if vulns[i].PluginName == "" {
						vulns[i].PluginName = p.Name()
					}
					if vulns[i].ID == "" {
						vulns[i].ID = uuid.NewString()
					}
					if vulns[i].DiscoveredAt.IsZero() {
						vulns[i].DiscoveredAt = time.Now()
					}
				}
				vulnMu.Lock()
				allVulns = append(allVulns, vulns...)
				vulnMu.Unlock()
			})
			if err != nil {
				if a.logger != nil {
					a.logger.Warn("scanner.active",
						fmt.Sprintf("提交插件 %s 失败: %v", p.Name(), err))
				}
			}
		}
	}
	_ = sched.Wait()

	// 5. 结果回写。
	if a.targetManager != nil {
		a.targetManager.MarkDone(target.ID, allVulns)
	}
	if a.logger != nil {
		a.logger.Info("scanner.active",
			fmt.Sprintf("目标 %s 扫描完成,发现 %d 个漏洞", target.Raw, len(allVulns)))
	}
	return allVulns
}

// resolvePorts 解析 ScanOptions.Ports 字段,失败时返回 nil(由调用方降级到 TopN)。
func (a *ActiveScanner) resolvePorts(target *Target) []int {
	if a.config.Ports == "" {
		if target != nil && target.Port > 0 {
			return []int{target.Port}
		}
		return nil
	}
	ports, err := ParsePortSpec(a.config.Ports)
	if err != nil {
		if a.logger != nil {
			a.logger.Warn("scanner.active",
				fmt.Sprintf("解析端口范围 %q 失败: %v, 改用 TopN", a.config.Ports, err))
		}
		return nil
	}
	return ports
}

// loadPluginsForService 加载指定服务对应的插件。
// 若 ScanOptions.Plugins 非空,优先使用 LoadSelected 精确加载;
// 否则使用 LoadByService 加载所有支持该服务的插件。
func (a *ActiveScanner) loadPluginsForService(service string) []Plugin {
	if a.pluginLoader == nil {
		return nil
	}
	if len(a.config.Plugins) > 0 {
		// 全局过滤: 仅保留在 ScanOptions.Plugins 列表中且支持当前服务的插件。
		selected := a.pluginLoader.LoadSelected(a.config.Plugins)
		var out []Plugin
		for _, p := range selected {
			for _, s := range p.SupportedServices() {
				if s == service {
					out = append(out, p)
					break
				}
			}
		}
		return out
	}
	return a.pluginLoader.LoadByService(service)
}

// normalizePluginService 将识别出的服务名映射到插件支持的服务名。
// 例如: "SSH" -> "ssh"(插件直接以小写服务名注册);
// "HTTP"/"HTTPS"/"Docker" 等 HTTP 类服务统一映射为 "http" 或 "https"。
func normalizePluginService(name string, port int) string {
	lower := strings.ToLower(name)
	switch lower {
	case "http", "websocket", "couchdb", "elasticsearch", "docker", "k8s-dashboard":
		if port == 443 || port == 8443 {
			return "https"
		}
		return "http"
	case "https", "docker-tls", "mqtt-tls", "sip-tls", "k8s-api", "imaps", "pop3s", "ldaps", "ftps", "sips-tls":
		return "https"
	}
	return lower
}

// buildTargetURL 根据 host/port/service 构造 URL 字符串。
func buildTargetURL(host string, port int, service string) string {
	if service == "https" {
		return fmt.Sprintf("https://%s:%d/", host, port)
	}
	if service == "http" {
		return fmt.Sprintf("http://%s:%d/", host, port)
	}
	return ""
}

// ScanTask 描述单个扫描任务的运行时状态,包含取消/暂停/恢复控制信号
// 与任务当前结果。所有字段通过 mu 保护,可被 Manager 协程安全访问。
type ScanTask struct {
	// ID 任务唯一标识,等价于 ScanStatus.ID。
	ID string
	// cancel 取消函数,调用后通知扫描 goroutine 退出。
	cancel context.CancelFunc
	// pauseCh 暂停信号通道,关闭后扫描 goroutine 进入等待状态。
	pauseCh chan struct{}
	// resumeCh 恢复信号通道,关闭后扫描 goroutine 退出等待。
	resumeCh chan struct{}
	// mu 保护以下可变字段。
	mu sync.Mutex
	// status 任务当前状态(pending/running/paused/finished/failed/stopped)。
	status string
	// results 已收集的漏洞列表。
	results []types.Vulnerability
	// startedAt 任务开始时间。
	startedAt time.Time
	// finishedAt 任务结束时间,未结束时为零值。
	finishedAt time.Time
	// currentTarget 当前正在扫描的目标(Raw 字符串)。
	currentTarget string
	// progress 进度百分比 0-100。
	progress float64
	// paused 标记是否处于暂停状态。
	paused bool
	// done 任务完成通道,关闭后表示扫描 goroutine 已退出。
	done chan struct{}
}

// newScanTask 创建一个新的 ScanTask,初始化所有控制信号通道。
func newScanTask(id string) *ScanTask {
	return &ScanTask{
		ID:       id,
		status:   scanStatusPending,
		pauseCh:  make(chan struct{}),
		resumeCh: make(chan struct{}),
		done:     make(chan struct{}),
	}
}

// setStatus 设置任务状态(协程安全)。
func (t *ScanTask) setStatus(s string) {
	t.mu.Lock()
	t.status = s
	t.mu.Unlock()
}

// getStatus 返回任务当前状态(协程安全)。
func (t *ScanTask) getStatus() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.status
}

// appendResults 追加漏洞列表到任务结果(协程安全)。
func (t *ScanTask) appendResults(vulns []types.Vulnerability) {
	if len(vulns) == 0 {
		return
	}
	t.mu.Lock()
	t.results = append(t.results, vulns...)
	t.mu.Unlock()
}

// setCurrentTarget 设置当前扫描目标并更新进度(协程安全)。
func (t *ScanTask) setCurrentTarget(target string, progress float64) {
	t.mu.Lock()
	t.currentTarget = target
	t.progress = progress
	t.mu.Unlock()
}

// markFinished 标记任务结束并记录结束时间(协程安全)。
func (t *ScanTask) markFinished(finalStatus string) {
	t.mu.Lock()
	t.status = finalStatus
	t.finishedAt = time.Now()
	t.progress = 100
	t.mu.Unlock()
}

// toScanStatus 将任务内部状态转换为 types.ScanStatus(协程安全快照)。
func (t *ScanTask) toScanStatus() types.ScanStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	return types.ScanStatus{
		ID:            t.ID,
		Status:        t.status,
		Progress:      t.progress,
		FoundVulns:    len(t.results),
		CurrentTarget: t.currentTarget,
		StartedAt:     t.startedAt,
		FinishedAt:    t.finishedAt,
	}
}

// getResults 返回任务结果的副本(协程安全)。
func (t *ScanTask) getResults() []types.Vulnerability {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]types.Vulnerability, len(t.results))
	copy(out, t.results)
	return out
}

// Manager 是无影扫描器的全局扫描管理器,维护多个 ScanTask 并提供
// 启动/停止/暂停/恢复/状态查询/结果获取等方法。
// 所有方法协程安全,可被并发调用。
type Manager struct {
	mu           sync.RWMutex
	scans        map[string]*ScanTask
	logger       *logger.Hub
	pluginLoader *PluginLoader
	dialer       *network.Dialer
}

// NewManager 创建一个新的扫描管理器。
// log 为 nil 时使用 logger.Default();pluginLoader/dialer 为 nil 时
// 内部各任务会创建独立实例(基于全局 Registry 与默认 net.Dialer)。
func NewManager(log *logger.Hub, pluginLoader *PluginLoader, dialer *network.Dialer) *Manager {
	if log == nil {
		log = logger.Default()
	}
	if pluginLoader == nil {
		pluginLoader = NewPluginLoader(log)
	}
	return &Manager{
		scans:        make(map[string]*ScanTask),
		logger:       log,
		pluginLoader: pluginLoader,
		dialer:       dialer,
	}
}

// StartScan 启动一次新的扫描任务,返回任务 ID。
// targets 为空或 options 无效时返回错误。
// 扫描在后台 goroutine 中执行,调用方可通过返回的 ID 查询状态与结果。
func (m *Manager) StartScan(targets []string, options types.ScanOptions) (string, error) {
	if len(targets) == 0 {
		return "", fmt.Errorf("scanner: empty target list")
	}
	task := newScanTask(uuid.NewString())
	task.startedAt = time.Now()
	task.status = scanStatusRunning

	tm := NewTargetManager()
	parsed, err := tm.ParseTargets(targets)
	if err != nil && m.logger != nil {
		m.logger.Warn("scanner.manager", fmt.Sprintf("解析目标部分失败: %v", err))
	}
	if len(parsed) == 0 {
		return "", fmt.Errorf("scanner: no valid target parsed")
	}

	m.mu.Lock()
	m.scans[task.ID] = task
	m.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	task.cancel = cancel
	scanCtx := NewScanContext(
		task.ID,
		"",
		0,
		"",
		"",
		nil,
		m.logger,
		m.dialer,
		ctx,
		&options.EvasionPipeline,
		options.Concurrency,
		time.Duration(options.Timeout)*time.Second,
		options.Strategy,
	)
	scanner := NewActiveScanner(ActiveScannerConfig{
		TargetManager: tm,
		PluginLoader:  m.pluginLoader,
		Dialer:         m.dialer,
		Logger:         m.logger,
		Options:        options,
	})
	go m.runScan(task, scanCtx, scanner, tm, parsed)
	return task.ID, nil
}

// runScan 是后台扫描 goroutine 的主循环,顺序扫描每个目标并更新任务状态。
// 顺序扫描可避免单机瞬时连接过高;并发由 ActiveScanner 内部 Scheduler 控制。
func (m *Manager) runScan(task *ScanTask, ctx *ScanContext, scanner *ActiveScanner, tm *TargetManager, targets []*Target) {
	defer close(task.done)
	defer func() {
		if r := recover(); r != nil {
			m.logger.Error("scanner.manager",
				fmt.Sprintf("扫描任务 %s panic: %v", task.ID, r))
			task.markFinished(scanStatusFailed)
		}
	}()
	total := len(targets)
	for i, target := range targets {
		// 检查取消信号。
		if ctx.IsCancelled() {
			task.markFinished(scanStatusStopped)
			return
		}
		// 检查暂停信号: 在持锁状态下读取 paused 与 resumeCh 引用。
		if !m.waitForResume(task, ctx) {
			return
		}
		progress := float64(i) / float64(total) * 100
		task.setCurrentTarget(target.Raw, progress)
		vulns := scanner.Scan(ctx, target)
		task.appendResults(vulns)
	}
	task.markFinished(scanStatusFinished)
}

// waitForResume 在任务处于暂停状态时阻塞等待恢复或取消。
// 返回 true 表示可以继续扫描,false 表示任务已被取消应退出。
// 通过持锁读取 paused 与 resumeCh 引用,避免与 PauseScan/ResumeScan 的竞态。
func (m *Manager) waitForResume(task *ScanTask, ctx *ScanContext) bool {
	for {
		task.mu.Lock()
		paused := task.paused
		resumeCh := task.resumeCh
		task.mu.Unlock()
		if !paused {
			return true
		}
		select {
		case <-resumeCh:
			// ResumeScan 关闭了 resumeCh; 循环重新检查 paused。
		case <-ctx.Ctx.Done():
			return false
		}
	}
}

// StopScan 停止指定 ID 的扫描任务。
// 任务不存在或已结束返回错误。
func (m *Manager) StopScan(scanID string) error {
	task := m.getTask(scanID)
	if task == nil {
		return fmt.Errorf("scanner: scan %s not found", scanID)
	}
	if isTerminalStatus(task.getStatus()) {
		return fmt.Errorf("scanner: scan %s already finished", scanID)
	}
	// 取消上下文会唤醒 waitForResume 中阻塞的 select。
	task.cancel()
	// 等待扫描 goroutine 退出。
	<-task.done
	if m.logger != nil {
		m.logger.Info("scanner.manager", fmt.Sprintf("任务 %s 已停止", scanID))
	}
	return nil
}

// PauseScan 暂停指定 ID 的扫描任务。
// 任务不存在、已结束或已暂停返回错误。
func (m *Manager) PauseScan(scanID string) error {
	task := m.getTask(scanID)
	if task == nil {
		return fmt.Errorf("scanner: scan %s not found", scanID)
	}
	if isTerminalStatus(task.getStatus()) {
		return fmt.Errorf("scanner: scan %s already finished", scanID)
	}
	task.mu.Lock()
	if task.paused {
		task.mu.Unlock()
		return fmt.Errorf("scanner: scan %s already paused", scanID)
	}
	task.paused = true
	task.status = scanStatusPaused
	// 重新创建 resumeCh 以便后续恢复时使用。
	task.resumeCh = make(chan struct{})
	task.mu.Unlock()
	if m.logger != nil {
		m.logger.Info("scanner.manager", fmt.Sprintf("任务 %s 已暂停", scanID))
	}
	return nil
}

// ResumeScan 恢复指定 ID 的暂停扫描任务。
// 任务不存在、未暂停或已结束返回错误。
func (m *Manager) ResumeScan(scanID string) error {
	task := m.getTask(scanID)
	if task == nil {
		return fmt.Errorf("scanner: scan %s not found", scanID)
	}
	task.mu.Lock()
	if !task.paused {
		task.mu.Unlock()
		return fmt.Errorf("scanner: scan %s is not paused", scanID)
	}
	task.paused = false
	task.status = scanStatusRunning
	close(task.resumeCh)
	task.mu.Unlock()
	if m.logger != nil {
		m.logger.Info("scanner.manager", fmt.Sprintf("任务 %s 已恢复", scanID))
	}
	return nil
}

// GetStatus 返回指定扫描任务的状态快照。
// 任务不存在返回错误。
func (m *Manager) GetStatus(scanID string) (types.ScanStatus, error) {
	task := m.getTask(scanID)
	if task == nil {
		return types.ScanStatus{}, fmt.Errorf("scanner: scan %s not found", scanID)
	}
	return task.toScanStatus(), nil
}

// GetResults 返回指定扫描任务发现的漏洞列表副本。
// 任务不存在返回错误。
func (m *Manager) GetResults(scanID string) ([]types.Vulnerability, error) {
	task := m.getTask(scanID)
	if task == nil {
		return nil, fmt.Errorf("scanner: scan %s not found", scanID)
	}
	return task.getResults(), nil
}

// getTask 协程安全地获取任务实例。
func (m *Manager) getTask(scanID string) *ScanTask {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.scans[scanID]
}

// isTerminalStatus 判断状态是否为终态(无法再继续操作)。
func isTerminalStatus(s string) bool {
	switch s {
	case scanStatusFinished, scanStatusFailed, scanStatusStopped:
		return true
	}
	return false
}
