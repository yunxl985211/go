package logger

import (
	"context"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// LogEventName 是推送给前端的日志事件名。
const LogEventName = "log:entry"

// WSBroadcaster 通过 Wails 事件机制将 Hub 的日志实时推送至前端。
// 持有 Wails 上下文,监听 Hub 的订阅,通过 runtime.EventsEmit
// 以 "log:entry" 事件名将 LogEntry 推送给前端。
type WSBroadcaster struct {
	hub *Hub
	ctx context.Context
}

// NewWSBroadcaster 创建一个新的 WSBroadcaster,关联指定的 Hub。
func NewWSBroadcaster(hub *Hub) *WSBroadcaster {
	return &WSBroadcaster{hub: hub}
}

// Start 启动广播协程,订阅 Hub 并将日志通过 runtime.EventsEmit 推送给前端。
// 事件名为 "log:entry",载荷为 types.LogEntry。
// 当 ctx 被取消时,广播协程自动退出并取消订阅。
// 该方法立即返回,不阻塞调用方。
func (w *WSBroadcaster) Start(ctx context.Context) {
	w.ctx = ctx
	go w.run()
}

// run 是广播协程的主循环,负责消费 Hub 订阅并通过 Wails 事件推送。
func (w *WSBroadcaster) run() {
	ch, unsubscribe := w.hub.Subscribe()
	defer unsubscribe()
	for {
		select {
		case entry, ok := <-ch:
			if !ok {
				// Hub 关闭了订阅通道(或被取消订阅),退出。
				return
			}
			runtime.EventsEmit(w.ctx, LogEventName, entry)
		case <-w.ctx.Done():
			// 上下文取消,优雅退出。
			return
		}
	}
}
