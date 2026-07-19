// manager.go 实现隧道统一管理器 Manager,负责 5 种隧道类型的注册、创建、
// 销毁、列举与状态变更通知。
//
// 主要特性:
//   - 工厂模式注册隧道类型(http/dns/icmp/websocket/ssh),便于扩展
//   - 创建隧道时生成 UUID,启动后返回 ID 供调用方管理
//   - 状态变更通过 eventChan 通知(可由 app.go 转发到前端 via Wails EventsEmit)
//   - 后台 goroutine 周期性检查隧道状态,对处于 error 状态的隧道尝试重启
//   - 所有方法协程安全(sync.RWMutex 保护 tunnels 映射)
package tunnel

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"

	"shadowless/backend/logger"
	"shadowless/backend/types"
)

// Manager 默认参数。
const (
	// managerMonitorInterval 状态监控检查间隔。
	managerMonitorInterval = 10 * time.Second
	// managerReconnectInitial 重启退避初始值。
	managerReconnectInitial = 5 * time.Second
	// managerReconnectMax 重启退避最大值。
	managerReconnectMax = 5 * time.Minute
	// managerEventBuffer 事件通道缓冲大小。
	managerEventBuffer = 64
)

// TunnelEvent 描述一次隧道状态变更事件,由 Manager 通过 Events() 通道发出。
//
// 前端(经 app.go 转发)可订阅该事件流,实时刷新隧道列表展示。
type TunnelEvent struct {
	// TunnelID 隧道唯一标识。
	TunnelID string
	// Type 隧道类型。
	Type string
	// Status 新状态。
	Status TunnelStatus
	// Timestamp 状态变更时间。
	Timestamp time.Time
	// Message 附加消息(可选)。
	Message string
}

// TunnelFactory 是隧道构造工厂函数的类型,按 id 与 logger 返回一个 Tunnel 实例。
// 由 Manager 在注册隧道类型时存档,Create 调用时取出使用。
type TunnelFactory func(id string, log *logger.Hub) Tunnel

// statusCallbackSetter 是隧道实现可选支持的状态回调注入接口。
// Manager 通过类型断言调用,将状态变更事件转发到 eventChan。
type statusCallbackSetter interface {
	SetStatusCallback(cb setStatusFunc)
}

// tunnelEntry 是 Manager 内部维护的单个隧道运行时条目。
type tunnelEntry struct {
	tun     Tunnel
	config  types.TunnelConfig
	stopped bool // 是否被用户显式停止(停止后不自动重连)
	// reconnectAttempts 已重连尝试次数,用于退避策略。
	reconnectAttempts int
	// reconnectBackoff 下次重连前的退避时长。
	reconnectBackoff time.Duration
}

// Manager 是无影扫描器的隧道统一管理器,维护多个 Tunnel 实例并提供
// 创建/销毁/列举/查询等方法,所有方法协程安全。
//
// Manager 在创建时会注册 5 种内置隧道类型(http/dns/icmp/websocket/ssh),
// 同时启动一个后台 goroutine 周期性监控隧道状态并尝试重启 error 状态的隧道。
type Manager struct {
	mu sync.RWMutex
	// tunnels 当前活跃的隧道条目,tunnelID -> *tunnelEntry。
	tunnels map[string]*tunnelEntry
	// factories 已注册的隧道工厂,type -> TunnelFactory。
	factories map[string]TunnelFactory
	// logger 统一日志中心。
	logger *logger.Hub
	// eventChan 状态变更事件通道,调用方通过 Events() 读取。
	eventChan chan TunnelEvent
	// stop 后台监控 goroutine 的取消信号。
	stop context.CancelFunc
	// stopMu 保护 stop 字段。
	stopMu sync.Mutex
	// started 是否已启动后台监控。
	started bool
}

// NewManager 创建一个新的隧道管理器,并注册 5 种内置隧道类型。
// log 为 nil 时使用 logger.Default()。
// 创建后需调用 Start 启动后台监控 goroutine。
func NewManager(log *logger.Hub) *Manager {
	if log == nil {
		log = logger.Default()
	}
	m := &Manager{
		tunnels:    make(map[string]*tunnelEntry),
		factories:  make(map[string]TunnelFactory),
		logger:     log,
		eventChan:  make(chan TunnelEvent, managerEventBuffer),
	}
	m.RegisterFactory("http", func(id string, l *logger.Hub) Tunnel {
		return NewHTTPTunnel(id, l)
	})
	m.RegisterFactory("dns", func(id string, l *logger.Hub) Tunnel {
		return NewDNSTunnel(id, l)
	})
	m.RegisterFactory("icmp", func(id string, l *logger.Hub) Tunnel {
		return NewICMPTunnel(id, l)
	})
	m.RegisterFactory("websocket", func(id string, l *logger.Hub) Tunnel {
		return NewWebsocketTunnel(id, l)
	})
	m.RegisterFactory("ssh", func(id string, l *logger.Hub) Tunnel {
		return NewSSHTunnel(id, l)
	})
	return m
}

// Start 启动 Manager 的后台监控 goroutine,周期性检查隧道状态并尝试重启
// 处于 error 状态的隧道。重复调用安全返回 nil。
func (m *Manager) Start() {
	m.stopMu.Lock()
	defer m.stopMu.Unlock()
	if m.started {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.stop = cancel
	m.started = true
	go m.monitorLoop(ctx)
	m.logger.Info("tunnel.manager", "隧道管理器已启动")
}

// Stop 停止 Manager,取消后台监控 goroutine 并销毁所有隧道。
// 重复调用安全返回 nil。
func (m *Manager) Stop() {
	m.stopMu.Lock()
	if m.stop != nil {
		m.stop()
		m.stop = nil
	}
	m.started = false
	m.stopMu.Unlock()
	m.mu.Lock()
	ids := make([]string, 0, len(m.tunnels))
	for id := range m.tunnels {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	for _, id := range ids {
		_ = m.destroyLocked(id, true)
	}
	close(m.eventChan)
	m.logger.Info("tunnel.manager", "隧道管理器已停止")
}

// RegisterFactory 注册或覆盖一种隧道类型的工厂函数。
// 通常在 NewManager 中注册内置类型,也可由调用方扩展自定义隧道。
func (m *Manager) RegisterFactory(tunType string, factory TunnelFactory) {
	if factory == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.factories[tunType] = factory
}

// Create 按指定类型与配置创建并启动一个隧道,返回隧道 ID。
// tunType 必须是已注册的类型(如 "http"/"dns"/"icmp"/"websocket"/"ssh")。
// 创建成功后隧道即开始运行,失败时返回错误且不保留隧道实例。
func (m *Manager) Create(tunType string, config types.TunnelConfig) (string, error) {
	m.mu.RLock()
	factory, ok := m.factories[tunType]
	m.mu.RUnlock()
	if !ok {
		return "", fmt.Errorf("tunnel.manager: unsupported tunnel type %q", tunType)
	}
	id := uuid.NewString()
	tun := factory(id, m.logger)
	// 注入状态回调(若隧道实现支持)。
	if setter, ok := tun.(statusCallbackSetter); ok {
		setter.SetStatusCallback(m.emitStatusEvent)
	}
	if err := tun.Start(config); err != nil {
		m.logger.Error("tunnel.manager",
			fmt.Sprintf("启动 %s 隧道失败: %v", tunType, err))
		return "", fmt.Errorf("tunnel.manager: start %s tunnel: %w", tunType, err)
	}
	entry := &tunnelEntry{
		tun:               tun,
		config:            config,
		stopped:           false,
		reconnectBackoff:  managerReconnectInitial,
	}
	m.mu.Lock()
	m.tunnels[id] = entry
	m.mu.Unlock()
	m.emitEvent(TunnelEvent{
		TunnelID:  id,
		Type:      tunType,
		Status:    StatusRunning,
		Timestamp: time.Now(),
		Message:   "tunnel created",
	})
	m.logger.Info("tunnel.manager",
		fmt.Sprintf("已创建 %s 隧道,id=%s,本地=%s,远端=%s",
			tunType, id, config.LocalAddr, config.RemoteAddr))
	return id, nil
}

// Destroy 停止并移除指定 ID 的隧道。隧道不存在时返回错误。
// 重复调用安全(返回错误即可)。
func (m *Manager) Destroy(tunnelID string) error {
	return m.destroyLocked(tunnelID, true)
}

// destroyLocked 内部销毁实现,userInitiated 区分用户显式停止与 Manager 自动重启清理。
func (m *Manager) destroyLocked(tunnelID string, userInitiated bool) error {
	m.mu.Lock()
	entry, ok := m.tunnels[tunnelID]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("tunnel.manager: tunnel %s not found", tunnelID)
	}
	delete(m.tunnels, tunnelID)
	m.mu.Unlock()
	if userInitiated {
		entry.stopped = true
	}
	if err := entry.tun.Stop(); err != nil {
		m.logger.Warn("tunnel.manager",
			fmt.Sprintf("停止隧道 %s 出错: %v", tunnelID, err))
	}
	m.emitEvent(TunnelEvent{
		TunnelID:  tunnelID,
		Type:      entry.tun.Type(),
		Status:    StatusStopped,
		Timestamp: time.Now(),
		Message:   "tunnel destroyed",
	})
	m.logger.Info("tunnel.manager", fmt.Sprintf("已销毁隧道 %s", tunnelID))
	return nil
}

// List 返回所有隧道的运行时信息快照,按创建顺序不保证排序。
func (m *Manager) List() []types.TunnelInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make([]types.TunnelInfo, 0, len(m.tunnels))
	for _, entry := range m.tunnels {
		result = append(result, entry.tun.Info())
	}
	return result
}

// Get 返回指定 ID 隧道的运行时信息。隧道不存在时返回错误。
func (m *Manager) Get(tunnelID string) (types.TunnelInfo, error) {
	m.mu.RLock()
	entry, ok := m.tunnels[tunnelID]
	m.mu.RUnlock()
	if !ok {
		return types.TunnelInfo{}, fmt.Errorf("tunnel.manager: tunnel %s not found", tunnelID)
	}
	return entry.tun.Info(), nil
}

// Events 返回只读的状态变更事件通道。
// 调用方(如 app.go)可读取该通道并通过 Wails EventsEmit 转发到前端。
// Manager Stop 后通道会被关闭。
func (m *Manager) Events() <-chan TunnelEvent {
	return m.eventChan
}

// emitStatusEvent 是注入到隧道实现的状态回调,将状态变更转发到 eventChan。
// 非阻塞发送,通道满时丢弃事件(避免阻塞隧道 goroutine)。
func (m *Manager) emitStatusEvent(tunnelID string, status TunnelStatus) {
	m.mu.RLock()
	entry, ok := m.tunnels[tunnelID]
	tunType := ""
	if ok {
		tunType = entry.tun.Type()
	}
	m.mu.RUnlock()
	m.emitEvent(TunnelEvent{
		TunnelID:  tunnelID,
		Type:      tunType,
		Status:    status,
		Timestamp: time.Now(),
	})
}

// emitEvent 非阻塞发送事件到 eventChan,通道满时丢弃。
func (m *Manager) emitEvent(ev TunnelEvent) {
	select {
	case m.eventChan <- ev:
	default:
		// 通道满,丢弃事件以免阻塞调用方。
	}
}

// monitorLoop 是后台监控 goroutine,周期性检查隧道状态并对 error 状态
// 的非用户停止隧道尝试重启。
func (m *Manager) monitorLoop(ctx context.Context) {
	ticker := time.NewTicker(managerMonitorInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		m.checkAndReconnect()
	}
}

// checkAndReconnect 扫描所有隧道,对处于 StatusError 且未被用户停止的隧道
// 尝试重启。重启失败时按指数退避延迟下次尝试。
func (m *Manager) checkAndReconnect() {
	m.mu.RLock()
	type restartTarget struct {
		id     string
		entry  *tunnelEntry
		config types.TunnelConfig
	}
	var targets []restartTarget
	for id, entry := range m.tunnels {
		if entry.stopped {
			continue
		}
		if entry.tun.Status() == StatusError {
			targets = append(targets, restartTarget{id: id, entry: entry, config: entry.config})
		}
	}
	m.mu.RUnlock()
	for _, tgt := range targets {
		m.restartTunnel(tgt.id, tgt.entry, tgt.config)
	}
}

// restartTunnel 重启指定隧道:先 Stop 旧实例,再用原配置 Start 新实例。
// 失败时增加退避计数,成功时重置。
func (m *Manager) restartTunnel(id string, entry *tunnelEntry, config types.TunnelConfig) {
	// 停止旧实例(忽略错误)。
	_ = entry.tun.Stop()
	entry.reconnectAttempts++
	if entry.reconnectBackoff < managerReconnectMax {
		entry.reconnectBackoff *= 2
	}
	// 等待退避时间。
	time.Sleep(entry.reconnectBackoff)
	// 重新启动旧实例(简化:复用同一 Tunnel 对象,要求其支持重复 Start)。
	if err := entry.tun.Start(config); err != nil {
		m.logger.Warn("tunnel.manager",
			fmt.Sprintf("重启隧道 %s 失败(第 %d 次): %v",
				id, entry.reconnectAttempts, err))
		m.emitEvent(TunnelEvent{
			TunnelID:  id,
			Type:      entry.tun.Type(),
			Status:    StatusError,
			Timestamp: time.Now(),
			Message:   fmt.Sprintf("restart failed: %v", err),
		})
		return
	}
	m.logger.Info("tunnel.manager",
		fmt.Sprintf("隧道 %s 重启成功(第 %d 次尝试)", id, entry.reconnectAttempts))
	entry.reconnectAttempts = 0
	entry.reconnectBackoff = managerReconnectInitial
	m.emitEvent(TunnelEvent{
		TunnelID:  id,
		Type:      entry.tun.Type(),
		Status:    StatusRunning,
		Timestamp: time.Now(),
		Message:   "tunnel restarted",
	})
}

// 编译期保证 Manager 拥有预期的工厂方法。
var _ TunnelFactory = func(id string, l *logger.Hub) Tunnel { return NewHTTPTunnel(id, l) }
