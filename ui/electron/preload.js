// Gosm 预加载脚本
// 严格遵守上下文隔离：通过 contextBridge 暴露最小化、受控的 API
// 不暴露 nodeIntegration / require / ipcRenderer 等底层能力
import { contextBridge, ipcRenderer } from 'electron'

// 后端地址：优先环境变量，默认本地 127.0.0.1:17890
const backendAddr = process.env.GOSM_BACKEND_ADDR || '127.0.0.1:17890'

// 通过 contextBridge 安全暴露 gosm 命名空间到渲染进程
contextBridge.exposeInMainWorld('gosm', {
  /** 获取后端服务地址（host:port 格式） */
  getBackendAddr: () => backendAddr,

  /** 当前操作系统平台（darwin / win32 / linux） */
  platform: process.platform,

  /**
   * 通过主进程转发 HTTP 请求到 Go 后端
   * 生产环境（file://）下渲染进程直连后端受同源策略限制，故由主进程代发
   * @param {Object} config { method, path, params, body, headers }
   * @returns {Promise<{ok, status, data, headers, error}>}
   */
  request: (config) => ipcRenderer.invoke('gosm:http-request', config),

  /** 在系统默认浏览器打开外部链接 */
  openExternal: (url) => ipcRenderer.invoke('gosm:open-external', url)
})
