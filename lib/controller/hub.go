// Package controller 是前后端交互的中间层。
// 封装所有业务场景的统一调用接口，隔离 UI 层与核心逻辑，
// 负责接收 UI 层请求、调用业务模块、返回处理结果。
// 同时承载本地 HTTP + WebSocket 双通信服务。
package controller

import (
	"encoding/json"
	"log"
	"sync"

	"github.com/gorilla/websocket"

	"gosm/lib/core"
)

// WSMessage 是 WebSocket 推送给前端的消息信封。
type WSMessage struct {
	EventType string          `json:"event"` // result | log | progress | task_state
	Data      json.RawMessage `json:"data"`
}

// hub 是 WebSocket 客户端管理中心，同时实现 core.EventSink 接口。
// 所有引擎产生的事件（结果/日志/进度/状态）通过 hub 广播给所有已连接的前端客户端。
type hub struct {
	mu      sync.RWMutex
	clients map[*websocket.Conn]struct{}
	logger  *log.Logger
}

func newHub(logger *log.Logger) *hub {
	return &hub{clients: make(map[*websocket.Conn]struct{}), logger: logger}
}

func (h *hub) register(c *websocket.Conn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.clients[c] = struct{}{}
}

func (h *hub) unregister(c *websocket.Conn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.clients[c]; ok {
		delete(h.clients, c)
		_ = c.Close()
	}
}

// broadcast 向所有已连接客户端广播消息。
func (h *hub) broadcast(msg *WSMessage) {
	data, err := json.Marshal(msg)
	if err != nil {
		return
	}
	h.mu.RLock()
	clients := make([]*websocket.Conn, 0, len(h.clients))
	for c := range h.clients {
		clients = append(clients, c)
	}
	h.mu.RUnlock()
	for _, c := range clients {
		_ = c.WriteMessage(websocket.TextMessage, data)
	}
}

// ---- core.EventSink 实现 ----

// OnResult 推送一条扫描结果。
func (h *hub) OnResult(r *core.Result) {
	h.broadcast(toMessage("result", r))
}

// OnLog 推送一条实时日志。
func (h *hub) OnLog(entry *core.LogEntry) {
	h.broadcast(toMessage("log", entry))
}

// OnProgress 推送任务进度。
func (h *hub) OnProgress(p *core.ProgressUpdate) {
	h.broadcast(toMessage("progress", p))
}

// OnTaskState 推送任务状态变更。
func (h *hub) OnTaskState(taskID string, state core.TaskState, errMsg string) {
	h.broadcast(toMessage("task_state", map[string]any{
		"task_id": taskID,
		"state":   string(state),
		"error":   errMsg,
	}))
}

// toMessage 把任意数据封装为 WSMessage。
func toMessage(event string, v any) *WSMessage {
	data, err := json.Marshal(v)
	if err != nil {
		return &WSMessage{EventType: event}
	}
	return &WSMessage{EventType: event, Data: data}
}
