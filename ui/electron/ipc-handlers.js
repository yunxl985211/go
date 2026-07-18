/**
 * GOSM Electron IPC 事件处理器。
 *
 * 职责：
 *   - 接收前端 IPC 请求并转发至 Go 后端本地 HTTP 服务
 *   - 回传结果给渲染层
 *   - 请求队列管理、超时控制、错误处理
 *   - WebSocket 实时推送订阅
 *
 * 对应 Go 侧：api.go (UIAPIServer)
 */
const http = require('http')
const { URL } = require('url')

// 默认请求超时时间（毫秒）
const DEFAULT_TIMEOUT = 30000
// 长扫描任务超时时间（毫秒）
const LONG_TASK_TIMEOUT = 300000
// 活跃请求计数器，用于优雅退出时等待
let activeRequests = 0

/**
 * forwardToBackend 将 IPC 请求转发至 Go 后端本地 HTTP 服务。
 *
 * @param {string} channel IPC 通道名，映射为后端 API 路径
 * @param {object} payload 请求载荷
 * @param {object} [options] 额外选项
 * @param {number} [options.timeout] 超时时间（毫秒）
 * @returns {Promise<object>} 后端响应
 */
function forwardToBackend(channel, payload, options = {}) {
  const backendUrl = global.__GOSM_BACKEND_URL__ || 'http://127.0.0.1:8421'
  const apiPath = mapChannelToPath(channel)
  const timeout = options.timeout || DEFAULT_TIMEOUT

  return new Promise((resolve, reject) => {
    const body = Buffer.from(JSON.stringify(payload || {}))
    const target = new URL(apiPath, backendUrl)

    const reqOptions = {
      method: 'POST',
      hostname: target.hostname,
      port: target.port,
      path: target.pathname,
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': body.length,
        'X-GOSM-Source': 'electron-ipc'
      },
      timeout
    }

    activeRequests++
    const req = http.request(reqOptions, (res) => {
      const chunks = []
      res.on('data', (chunk) => chunks.push(chunk))
      res.on('end', () => {
        activeRequests--
        const raw = Buffer.concat(chunks).toString('utf-8')
        try {
          const data = JSON.parse(raw)
          resolve(data)
        } catch (e) {
          resolve({ ok: false, error: '响应解析失败', raw })
        }
      })
    })

    req.on('error', (err) => {
      activeRequests--
      reject(err)
    })

    req.on('timeout', () => {
      activeRequests--
      req.destroy(new Error(`请求超时: ${channel} (${timeout}ms)`))
    })

    req.write(body)
    req.end()
  })
}

/**
 * mapChannelToPath 将 IPC 通道名映射为后端 API 路径。
 *
 * 例如 "scan:createTask" -> "/api/scan/createTask"
 *
 * @param {string} channel IPC 通道名
 * @returns {string} 后端 API 路径
 */
function mapChannelToPath(channel) {
  const [namespace, action] = channel.split(':')
  if (!action) return `/api/${namespace}`
  return `/api/${namespace}/${action}`
}

/**
 * setupWebSocket 建立 WebSocket 连接以接收实时推送。
 *
 * 用于扫描进度、任务状态变更、新漏洞发现等实时事件。
 *
 * @param {string} url WebSocket 服务地址
 * @param {(message: object) => void} onMessage 消息回调
 * @returns {WebSocket|object} WebSocket 实例
 */
function setupWebSocket(url, onMessage) {
  try {
    const WebSocket = require('ws')
    const ws = new WebSocket(url)

    ws.on('open', () => {
      console.log('[GOSM IPC] WebSocket 已连接:', url)
    })

    ws.on('message', (data) => {
      try {
        const message = JSON.parse(data.toString('utf-8'))
        onMessage(message)
      } catch (e) {
        console.error('[GOSM IPC] WebSocket 消息解析失败:', e.message)
      }
    })

    ws.on('close', () => {
      console.log('[GOSM IPC] WebSocket 连接已关闭')
    })

    ws.on('error', (err) => {
      console.error('[GOSM IPC] WebSocket 错误:', err.message)
    })

    return ws
  } catch (e) {
    console.warn('[GOSM IPC] ws 模块不可用，跳过 WebSocket 初始化:', e.message)
    return { send: () => {}, close: () => {} }
  }
}

/**
 * registerIpcHandlers 注册所有 IPC 通道处理器。
 *
 * 按命名空间组织，每个通道将请求转发至 Go 后端并回传结果。
 * 长耗时操作（如扫描启动、报告生成）使用更长的超时时间。
 *
 * @param {import('electron').IpcMain} ipcMain Electron ipcMain 实例
 * @param {string} backendUrl Go 后端服务地址
 */
function registerIpcHandlers(ipcMain, backendUrl) {
  global.__GOSM_BACKEND_URL__ = backendUrl

  // 扫描任务相关
  ipcMain.handle('scan:createTask', (_e, payload) => forwardToBackend('scan:createTask', payload))
  ipcMain.handle('scan:startTask', (_e, payload) => forwardToBackend('scan:startTask', payload, { timeout: LONG_TASK_TIMEOUT }))
  ipcMain.handle('scan:pauseTask', (_e, payload) => forwardToBackend('scan:pauseTask', payload))
  ipcMain.handle('scan:getProgress', (_e, payload) => forwardToBackend('scan:getProgress', payload))
  ipcMain.handle('scan:listTasks', (_e, payload) => forwardToBackend('scan:listTasks', payload))

  // 资产管理相关
  ipcMain.handle('asset:list', (_e, payload) => forwardToBackend('asset:list', payload))
  ipcMain.handle('asset:detail', (_e, payload) => forwardToBackend('asset:detail', payload))
  ipcMain.handle('asset:manageGroups', (_e, payload) => forwardToBackend('asset:manageGroups', payload))

  // 漏洞结果相关
  ipcMain.handle('vuln:list', (_e, payload) => forwardToBackend('vuln:list', payload))
  ipcMain.handle('vuln:detail', (_e, payload) => forwardToBackend('vuln:detail', payload))
  ipcMain.handle('vuln:updateVerifyStatus', (_e, payload) => forwardToBackend('vuln:updateVerifyStatus', payload))

  // 报告管理相关
  ipcMain.handle('report:generate', (_e, payload) => forwardToBackend('report:generate', payload, { timeout: LONG_TASK_TIMEOUT }))
  ipcMain.handle('report:preview', (_e, payload) => forwardToBackend('report:preview', payload))
  ipcMain.handle('report:listTemplates', (_e, payload) => forwardToBackend('report:listTemplates', payload))

  // 合规审计相关
  ipcMain.handle('compliance:runBaselineCheck', (_e, payload) => forwardToBackend('compliance:runBaselineCheck', payload, { timeout: LONG_TASK_TIMEOUT }))
  ipcMain.handle('compliance:getStats', (_e, payload) => forwardToBackend('compliance:getStats', payload))
  ipcMain.handle('compliance:getRemediation', (_e, payload) => forwardToBackend('compliance:getRemediation', payload))

  // POC 管理相关
  ipcMain.handle('poc:list', (_e, payload) => forwardToBackend('poc:list', payload))
  ipcMain.handle('poc:import', (_e, payload) => forwardToBackend('poc:import', payload))
  ipcMain.handle('poc:export', (_e, payload) => forwardToBackend('poc:export', payload))
  ipcMain.handle('poc:delete', (_e, payload) => forwardToBackend('poc:delete', payload))

  // 仪表盘相关
  ipcMain.handle('dashboard:overview', () => forwardToBackend('dashboard:overview', {}))
  ipcMain.handle('dashboard:vulnDistribution', () => forwardToBackend('dashboard:vulnDistribution', {}))
  ipcMain.handle('dashboard:riskTrend', (_e, payload) => forwardToBackend('dashboard:riskTrend', payload))

  // 系统管理相关
  ipcMain.handle('system:getGlobalConfig', () => forwardToBackend('system:getGlobalConfig', {}))
  ipcMain.handle('system:updateGlobalConfig', (_e, payload) => forwardToBackend('system:updateGlobalConfig', payload))
  ipcMain.handle('system:listPlugins', () => forwardToBackend('system:listPlugins', {}))
  ipcMain.handle('system:managePlugin', (_e, payload) => forwardToBackend('system:managePlugin', payload))

  console.log('[GOSM IPC] 所有 IPC 处理器已注册，后端地址:', backendUrl)
}

module.exports = { registerIpcHandlers, forwardToBackend, setupWebSocket }
