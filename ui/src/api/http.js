// axios 实例封装
// - 开发环境：baseURL 留空，由 Vite proxy 代理 /api → 127.0.0.1:17890
// - 生产环境（file://）：渲染进程直连后端受同源策略限制，改由主进程通过 IPC 转发
import axios from 'axios'

// 是否运行在 Electron 环境且 preload 已注入 gosm 命名空间
const isElectron = typeof window !== 'undefined' && !!window.gosm
// 生产环境判定：Electron 以 file:// 加载打包产物
const isProd = typeof window !== 'undefined' && window.location.protocol === 'file:'
// 生产环境使用 IPC 适配器转发请求
const useIpc = isElectron && isProd && typeof window.gosm.request === 'function'

// 开发环境 baseURL 留空走代理；生产环境走 IPC 时 baseURL 同样留空（由主进程拼接完整 URL）
const baseURL = useIpc
  ? ''
  : (isElectron && isProd ? `http://${window.gosm.getBackendAddr()}` : '')

const http = axios.create({
  baseURL,
  timeout: 30000,
  headers: { 'Content-Type': 'application/json' }
})

// 生产环境：自定义适配器，通过 IPC 由主进程代发请求，规避同源策略
if (useIpc) {
  http.defaults.adapter = async function ipcAdapter(config) {
    const res = await window.gosm.request({
      method: config.method,
      path: config.url,
      params: config.params,
      body: config.data,
      headers: config.headers
    })
    if (!res.ok) {
      const err = new Error(res.error || '请求失败')
      err.code = 'IPC_ERROR'
      throw err
    }
    // 组装 axios 标准响应对象
    return {
      data: res.data,
      status: res.status,
      statusText: res.status === 200 ? 'OK' : '',
      headers: res.headers || {},
      config,
      request: {}
    }
  }
}

// 响应拦截：直接返回 data，统一错误信息
http.interceptors.response.use(
  res => res.data,
  err => {
    const msg = err.response?.data?.error || err.message || '请求失败'
    return Promise.reject(new Error(msg))
  }
)

export default http
