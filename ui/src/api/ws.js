// WebSocket 封装：自动重连（指数退避）+ 事件分发
// 后端推送格式：{event: "result"|"log"|"progress"|"task_state", data: <json 字符串>}

// 事件监听器：event -> Set<fn>
const listeners = new Map()
// 连接状态监听器
const statusListeners = new Set()

let ws = null
let reconnectTimer = null
let reconnectAttempts = 0
let manualClose = false

/**
 * 计算 WebSocket 地址
 * - 生产环境（file:// + Electron）：直连后端 ws://127.0.0.1:17890/ws
 *   后端 upgrader.CheckOrigin 放开所有来源，可直连
 * - 开发环境：连接当前 Vite dev server，由其代理 /ws 到后端
 */
function getWsUrl() {
  const isElectron = typeof window !== 'undefined' && !!window.gosm
  const isProd = typeof window !== 'undefined' && window.location.protocol === 'file:'
  if (isProd && isElectron) {
    return `ws://${window.gosm.getBackendAddr()}/ws`
  }
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
  return `${proto}//${window.location.host}/ws`
}

// 触发事件监听器
function emit(event, data) {
  const set = listeners.get(event)
  if (set) {
    set.forEach(fn => {
      try {
        fn(data)
      } catch (e) {
        console.error('[Gosm WS] 监听器执行异常:', e)
      }
    })
  }
}

// 触发连接状态监听器
function emitStatus(connected) {
  statusListeners.forEach(fn => {
    try {
      fn(connected)
    } catch (e) {
      /* 忽略 */
    }
  })
}

// 建立连接
function connect() {
  if (manualClose) return
  const url = getWsUrl()
  try {
    ws = new WebSocket(url)
  } catch (e) {
    console.error('[Gosm WS] 连接失败:', e)
    scheduleReconnect()
    return
  }

  ws.onopen = () => {
    reconnectAttempts = 0
    emitStatus(true)
  }

  ws.onmessage = evt => {
    try {
      const msg = JSON.parse(evt.data)
      const eventName = msg.event
      // data 字段为 JSON 字符串，需二次解析
      let payload = msg.data
      if (typeof payload === 'string') {
        try {
          payload = JSON.parse(payload)
        } catch {
          /* 保留原始字符串 */
        }
      }
      emit(eventName, payload)
      // 通配事件，便于全局订阅
      emit('*', { event: eventName, data: payload })
    } catch (e) {
      console.error('[Gosm WS] 消息解析失败:', e)
    }
  }

  ws.onerror = () => {
    emitStatus(false)
  }

  ws.onclose = () => {
    emitStatus(false)
    if (!manualClose) scheduleReconnect()
  }
}

// 安排重连：指数退避，上限 15 秒
function scheduleReconnect() {
  if (reconnectTimer) return
  reconnectAttempts++
  const delay = Math.min(1000 * Math.pow(1.5, reconnectAttempts), 15000)
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null
    connect()
  }, delay)
}

// 主动发送消息
function send(obj) {
  if (ws && ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(obj))
    return true
  }
  return false
}

// 订阅事件
function on(event, fn) {
  if (!listeners.has(event)) listeners.set(event, new Set())
  listeners.get(event).add(fn)
  return () => off(event, fn)
}

// 取消订阅
function off(event, fn) {
  const set = listeners.get(event)
  if (set) set.delete(fn)
}

// 订阅连接状态变化
function onStatus(fn) {
  statusListeners.add(fn)
  return () => statusListeners.delete(fn)
}

// 主动关闭（不再重连）
function close() {
  manualClose = true
  if (reconnectTimer) {
    clearTimeout(reconnectTimer)
    reconnectTimer = null
  }
  if (ws) {
    ws.close()
    ws = null
  }
}

export default { connect, close, send, on, off, onStatus, getWsUrl }
