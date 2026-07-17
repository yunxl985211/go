package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/websocket"
)

// WSMessage WebSocket 推送消息
type WSMessage struct {
	Type string `json:"type"` // event / result / task / log
	Data any    `json:"data"`
}

// WSHub WebSocket 连接管理器，负责实时数据推送到前端
// 适用于扫描进度、实时日志、漏洞结果推送等需要实时更新的场景
type WSHub struct {
	mu      sync.RWMutex
	clients map[*websocket.Conn]struct{}
	stopCh  chan struct{}
	stopped atomic.Bool
}

// NewWSHub 创建 WebSocket hub
func NewWSHub() *WSHub {
	return &WSHub{
		clients: make(map[*websocket.Conn]struct{}),
		stopCh:  make(chan struct{}),
	}
}

// Start 启动 hub
func (h *WSHub) Start(ctx context.Context) {
	// 启动心跳循环
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-h.stopCh:
				return
			case <-ticker.C:
				h.Broadcast(WSMessage{Type: "heartbeat", Data: time.Now().Format(time.RFC3339)})
			}
		}
	}()
}

// Stop 停止 hub，关闭所有连接
func (h *WSHub) Stop() {
	if h.stopped.Swap(true) {
		return
	}
	close(h.stopCh)
	h.mu.Lock()
	defer h.mu.Unlock()
	for conn := range h.clients {
		_ = conn.Close()
	}
	h.clients = make(map[*websocket.Conn]struct{})
}

// HandleWS 处理 WebSocket 升级请求
func (h *WSHub) HandleWS(w http.ResponseWriter, r *http.Request) {
	// 使用 golang.org/x/net/websocket 的 Handler
	handler := websocket.Handler(func(ws *websocket.Conn) {
		// 校验 Origin（仅允许本地）
		origin := r.Header.Get("Origin")
		if origin != "" && !isLocalOrigin(origin) {
			http.Error(w, "origin not allowed", http.StatusForbidden)
			return
		}

		h.mu.Lock()
		h.clients[ws] = struct{}{}
		h.mu.Unlock()

		defer func() {
			h.mu.Lock()
			delete(h.clients, ws)
			h.mu.Unlock()
			_ = ws.Close()
		}()

		// 读取循环（接收客户端消息，主要用于 pong/控制指令）
		for {
			var msg WSMessage
			if err := websocket.JSON.Receive(ws, &msg); err != nil {
				return
			}
			// 处理客户端控制消息（如订阅特定 task 的事件）
			// 当前实现：忽略，仅作为保活
		}
	})
	handler.ServeHTTP(w, r)
}

// Broadcast 广播消息给所有连接
func (h *WSHub) Broadcast(msg WSMessage) {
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
		// 非阻塞写入，写失败则关闭连接
		go func(c *websocket.Conn) {
			if _, err := c.Write(data); err != nil {
				h.mu.Lock()
				delete(h.clients, c)
				h.mu.Unlock()
				_ = c.Close()
			}
		}(c)
	}
}

// isLocalOrigin 判断是否为本地 Origin
func isLocalOrigin(origin string) bool {
	// 允许本地回环与 electron-file 协议
	if origin == "" || origin == "null" {
		return true
	}
	if origin == "file://" || origin == "http://localhost" || origin == "https://localhost" {
		return true
	}
	for _, prefix := range []string{"http://127.0.0.1", "http://localhost:", "https://127.0.0.1", "https://localhost:", "chrome-extension://", "moz-extension://"} {
		if len(origin) >= len(prefix) && origin[:len(prefix)] == prefix {
			return true
		}
	}
	return false
}

// ClientCount 返回当前连接数
func (h *WSHub) ClientCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.clients)
}
