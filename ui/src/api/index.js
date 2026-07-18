/**
 * GOSM 接口请求层入口。
 *
 * 职责：
 *   - 封装 HTTP 与 WebSocket 双通信
 *   - 请求拦截/响应拦截/错误处理
 *   - 自动适配 Electron IPC 与浏览器 HTTP 两种运行环境
 *
 * 在 Electron 环境下优先使用 window.gosm（基于 IPC 转发至 Go 后端），
 * 在浏览器/开发环境下回退到 fetch 直连 Go 后端本地 HTTP 服务。
 */

// Go 后端本地 HTTP 服务地址
const BACKEND_URL = import.meta.env.VITE_BACKEND_URL || 'http://127.0.0.1:8421'

/**
 * isElectron 判断当前是否运行在 Electron 环境中。
 *
 * @returns {boolean}
 */
export function isElectron() {
  return typeof window !== 'undefined' && !!window.gosm
}

/**
 * httpFetch 通过 fetch 调用后端 HTTP API（浏览器回退方案）。
 *
 * @param {string} path API 路径
 * @param {object} [payload] 请求体
 * @returns {Promise<object>} 响应数据
 */
export async function httpFetch(path, payload = {}) {
  const url = `${BACKEND_URL}${path}`
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    })
    if (!res.ok) {
      return { ok: false, error: `HTTP ${res.status}: ${res.statusText}` }
    }
    return await res.json()
  } catch (err) {
    return { ok: false, error: err.message || String(err) }
  }
}

/**
 * request 统一请求入口。
 *
 * Electron 环境下使用 window.gosm 命名空间方法，
 * 否则回退到 httpFetch。
 *
 * @param {string} namespace API 命名空间（如 scan/asset/report）
 * @param {string} method 方法名
 * @param  {...any} args 方法参数
 * @returns {Promise<object>} 响应数据
 */
export async function request(namespace, method, ...args) {
  // Electron 环境优先使用 IPC 桥接
  if (isElectron() && window.gosm[namespace] && window.gosm[namespace][method]) {
    return await window.gosm[namespace][method](...args)
  }
  // 浏览器回退：直接 HTTP 调用
  const path = `/api/${namespace}/${method}`
  const payload = args.length === 1 ? args[0] : { args }
  return await httpFetch(path, payload)
}

/**
 * 响应拦截：统一处理错误响应。
 *
 * @param {object} res 后端响应
 * @returns {object|null} 成功时返回 data，失败时返回 null
 */
export function unwrap(res) {
  if (!res) return null
  if (res.ok === false) {
    console.error('[GOSM API] 请求失败:', res.error)
    return null
  }
  return res.data !== undefined ? res.data : res
}

export { BACKEND_URL }
