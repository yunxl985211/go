// Package tunnel 实现无影扫描器的多协议隧道能力,
// 包含 HTTP、DNS、ICMP、WebSocket、SSH 五种隧道类型,
// 以及统一的 Manager 用于创建/销毁/列举隧道实例并监控状态。
//
// 所有隧道实现均遵循 Tunnel 接口,通过 Manager 统一管理生命周期,
// 网络错误不会导致 panic,均转换为状态变更与日志输出。
package tunnel

import (
	"shadowless/backend/logger"
	"shadowless/backend/types"
)

// TunnelStatus 描述隧道当前运行状态。
type TunnelStatus string

const (
	// StatusStopped 已停止,隧道未运行或已被显式停止。
	StatusStopped TunnelStatus = "stopped"
	// StatusStarting 正在启动,处于 Start 调用后、正式运行前的过渡状态。
	StatusStarting TunnelStatus = "starting"
	// StatusRunning 正在运行,隧道已成功建立并转发流量。
	StatusRunning TunnelStatus = "running"
	// StatusError 错误状态,隧道因不可恢复错误停止。
	StatusError TunnelStatus = "error"
	// StatusReconnecting 正在重连,隧道在断开后进入自动重连流程。
	StatusReconnecting TunnelStatus = "reconnecting"
)

// Tunnel 是所有隧道实现需遵循的统一接口。
// 每种隧道类型(HTTP/DNS/ICMP/WebSocket/SSH)均实现该接口,
// 由 Manager 通过统一接口管理生命周期与状态查询。
type Tunnel interface {
	// Type 返回隧道类型标识,如 "http"、"dns"、"icmp"、"websocket"、"ssh"。
	Type() string
	// Start 按给定配置启动隧道,阻塞直到隧道退出或返回错误。
	// 调用方通常在独立 goroutine 中调用 Start。
	Start(config types.TunnelConfig) error
	// Stop 停止隧道,释放底层监听与连接资源。
	// 重复调用 Stop 应安全返回 nil。
	Stop() error
	// Status 返回隧道当前状态,协程安全。
	Status() TunnelStatus
	// Info 返回隧道的运行时信息快照,协程安全。
	Info() types.TunnelInfo
}

// tunnelBase 是所有隧道实现共享的公共状态,提供状态原子更新与 Info 构造。
// 各隧道类型嵌入 tunnelBase 以复用状态管理与日志能力。
type tunnelBase struct {
	id        string
	tunType   string
	localAddr string
	remoteAddr string
	createdAt int64
	logger    *logger.Hub
}

// setStatusFunc 是隧道内部状态变更回调的类型,由 Manager 注入,
// 用于在状态变化时将事件转发到 eventChan 通知前端。
type setStatusFunc func(tunnelID string, status TunnelStatus)

// statusString 将 TunnelStatus 映射为 types.TunnelInfo.Status 字段使用的字符串。
// 与 TunnelStatus 常量值保持一致,便于前端按字符串识别状态。
func statusString(s TunnelStatus) string {
	return string(s)
}
