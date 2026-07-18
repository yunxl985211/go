/**
 * GOSM WebSocket 通信封装。
 *
 * 职责：
 *   - 建立与 Go 后端的 WebSocket 连接
 *   - 自动重连机制
 *   - 消息订阅与分发
 *   - 心跳保活
 */

// 默认 WebSocket 服务地址
const DEFAULT_WS_URL = import.meta.env.VITE_WS_URL || 'ws://127.0.0.1:8421/ws'

// 重连配置
const RECONNECT_INTERVAL = 3000
const MAX_RECONNECT_ATTEMPTS = 10
const HEARTBEAT_INTERVAL = 30000

/**
 * GOSMWebSocket WebSocket 客户端封装。
 *
 * 支持自动重连、心跳保活与消息订阅。
 */
class GOSMWebSocket {
  constructor(url = DEFAULT_WS_URL) {
    this.url = url
    this.ws = null
    this.reconnectAttempts = 0
    this.heartbeatTimer = null
    this.reconnectTimer = null
    this.listeners = new Map()
    this.shouldReconnect = true
  }

  /**
   * connect 建立 WebSocket 连接。
   */
  connect() {
    try {
      this.ws = new WebSocket(this.url)
      this.bindEvents()
    } catch (e) {
      console.error('[GOSM WS] 连接失败:', e.message)
      this.scheduleReconnect()
    }
  }

  /**
   * bindEvents 绑定 WebSocket 事件。
   */
  bindEvents() {
    this.ws.onopen = () => {
      console.log('[GOSM WS] 连接已建立')
      this.reconnectAttempts = 0
      this.startHeartbeat()
      this.emit('_open', { url: this.url })
    }

    this.ws.onmessage = (event) => {
      try {
        const message = JSON.parse(event.data)
        // 按事件类型分发
        if (message.type) {
          this.emit(message.type, message.data)
        }
        this.emit('_message', message)
      } catch (e) {
        console.error('[GOSM WS] 消息解析失败:', e.message)
      }
    }

    this.ws.onerror = (err) => {
      console.error('[GOSM WS] 连接错误')
      this.emit('_error', err)
    }

    this.ws.onclose = () => {
      console.log('[GOSM WS] 连接已关闭')
      this.stopHeartbeat()
      this.emit('_close', {})
      if (this.shouldReconnect) {
        this.scheduleReconnect()
      }
    }
  }

  /**
   * scheduleReconnect 安排重连。
   */
  scheduleReconnect() {
    if (this.reconnectAttempts >= MAX_RECONNECT_ATTEMPTS) {
      console.warn('[GOSM WS] 达到最大重连次数，停止重连')
      this.emit('_maxReconnect', {})
      return
    }
    this.reconnectAttempts++
    console.log(`[GOSM WS] ${RECONNECT_INTERVAL}ms 后第 ${this.reconnectAttempts} 次重连...`)
    this.reconnectTimer = setTimeout(() => this.connect(), RECONNECT_INTERVAL)
  }

  /**
   * startHeartbeat 启动心跳。
   */
  startHeartbeat() {
    this.heartbeatTimer = setInterval(() => {
      this.send({ type: 'ping', data: {} })
    }, HEARTBEAT_INTERVAL)
  }

  /**
   * stopHeartbeat 停止心跳。
   */
  stopHeartbeat() {
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer)
      this.heartbeatTimer = null
    }
  }

  /**
   * send 发送消息。
   *
   * @param {object} message 消息对象
   */
  send(message) {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(message))
    }
  }

  /**
   * on 订阅指定类型的事件。
   *
   * @param {string} type 事件类型
   * @param {Function} callback 回调函数
   * @returns {Function} 取消订阅函数
   */
  on(type, callback) {
    if (!this.listeners.has(type)) {
      this.listeners.set(type, new Set())
    }
    this.listeners.get(type).add(callback)
    return () => this.listeners.get(type)?.delete(callback)
  }

  /**
   * emit 触发事件。
   *
   * @param {string} type 事件类型
   * @param {*} data 数据
   */
  emit(type, data) {
    const callbacks = this.listeners.get(type)
    if (callbacks) {
      callbacks.forEach((cb) => {
        try {
          cb(data)
        } catch (e) {
          console.error('[GOSM WS] 回调执行失败:', e.message)
        }
      })
    }
  }

  /**
   * close 关闭连接。
   *
   * @param {boolean} permanent 是否永久关闭（不重连）
   */
  close(permanent = true) {
    if (permanent) {
      this.shouldReconnect = false
    }
    this.stopHeartbeat()
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer)
    }
    if (this.ws) {
      this.ws.close()
    }
  }
}

// 单例实例
let instance = null

/**
 * getWebSocket 获取 WebSocket 单例。
 *
 * @param {string} [url] 服务地址
 * @returns {GOSMWebSocket}
 */
export function getWebSocket(url) {
  if (!instance) {
    instance = new GOSMWebSocket(url)
  }
  return instance
}

export { GOSMWebSocket, DEFAULT_WS_URL }
