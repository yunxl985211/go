// Gosm IPC 事件处理器
// 职责：将渲染进程的请求转发到 Go 后端，规避生产环境（file://）下的同源策略限制
import { ipcMain, shell } from 'electron'

// 后端地址：优先环境变量，默认本地 127.0.0.1:17890
const backendAddr = process.env.GOSM_BACKEND_ADDR || '127.0.0.1:17890'

/**
 * 转发 HTTP 请求到 Go 后端
 * 渲染进程通过 window.gosm.request(config) 调用，主进程使用 Node 内置 fetch 代发
 * config: { method, path, params, body, headers }
 * 返回: { ok, status, data, headers, error }
 */
ipcMain.handle('gosm:http-request', async (event, cfg = {}) => {
  const method = (cfg.method || 'GET').toUpperCase()
  let url = `http://${backendAddr}${cfg.path || '/'}`

  // 拼接 query 参数
  if (cfg.params && typeof cfg.params === 'object') {
    const sp = new URLSearchParams()
    Object.entries(cfg.params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') sp.append(k, v)
    })
    const qs = sp.toString()
    if (qs) url += (url.includes('?') ? '&' : '?') + qs
  }

  const headers = { Accept: 'application/json', ...(cfg.headers || {}) }
  const init = { method, headers }

  // 非 GET/HEAD 请求附带请求体
  if (cfg.body !== undefined && cfg.body !== null && method !== 'GET' && method !== 'HEAD') {
    if (!headers['Content-Type'] && !headers['content-type']) {
      headers['Content-Type'] = 'application/json'
    }
    init.body = typeof cfg.body === 'string' ? cfg.body : JSON.stringify(cfg.body)
  }

  try {
    const res = await fetch(url, init)
    const text = await res.text()
    let data
    try {
      data = text ? JSON.parse(text) : ''
    } catch {
      data = text
    }
    return {
      ok: true,
      status: res.status,
      data,
      headers: Object.fromEntries(res.headers.entries())
    }
  } catch (err) {
    return {
      ok: false,
      status: 0,
      data: null,
      error: err && err.message ? err.message : String(err)
    }
  }
})

/**
 * 在系统默认浏览器打开外部链接（安全实践）
 */
ipcMain.handle('gosm:open-external', (event, url) => {
  if (typeof url === 'string' && /^https?:\/\//.test(url)) {
    shell.openExternal(url)
    return true
  }
  return false
})

/**
 * 后端健康检查（主进程探测，用于启动时判断后端是否就绪）
 */
ipcMain.handle('gosm:backend-health', async () => {
  try {
    const res = await fetch(`http://${backendAddr}/api/health`)
    const data = await res.json()
    return { ok: true, data }
  } catch (err) {
    return { ok: false, error: err && err.message ? err.message : String(err) }
  }
})
