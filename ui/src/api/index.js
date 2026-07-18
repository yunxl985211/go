/**
 * GOSM 接口请求层
 * 封装 HTTP 与 WebSocket 双通信：
 *   - HTTP：通过 window.gosm.backend.request（Electron 主进程代理，规避 CORS）
 *           在浏览器开发模式下回退到 fetch
 *   - WebSocket：通过主进程维护的 ws 连接池，前端订阅 onWsMessage 事件
 */

const hasElectronBridge = typeof window !== 'undefined' && !!window.gosm;

/**
 * 发起 HTTP 请求。
 * @param {string} method HTTP 方法
 * @param {string} path 请求路径（以 / 开头）
 * @param {object|null} data 请求体
 * @param {object} headers 附加请求头
 * @returns {Promise<any>}
 */
async function request(method, path, data = null, headers = {}) {
  if (hasElectronBridge) {
    const res = await window.gosm.backend.request({ method, url: path, data, headers });
    if (res.status >= 200 && res.status < 300) return res.data;
    const err = new Error(`HTTP ${res.status}: ${path}`);
    err.status = res.status;
    err.payload = res.data;
    throw err;
  }
  // 浏览器 / 开发模式回退到 fetch
  const resp = await fetch(path, {
    method,
    headers: { 'Content-Type': 'application/json', ...headers },
    body: data ? JSON.stringify(data) : undefined,
  });
  if (!resp.ok) {
    const err = new Error(`HTTP ${resp.status}: ${path}`);
    err.status = resp.status;
    throw err;
  }
  const ct = resp.headers.get('content-type') || '';
  return ct.includes('application/json') ? resp.json() : resp.text();
}

export const api = {
  get: (path, headers = {}) => request('GET', path, null, headers),
  post: (path, data, headers = {}) => request('POST', path, data, headers),
  put: (path, data, headers = {}) => request('PUT', path, data, headers),
  delete: (path, headers = {}) => request('DELETE', path, null, headers),

  /**
   * 打开 WebSocket 订阅通道。
   * @param {string} url 后端 ws 地址（可选，默认走主进程配置）
   * @param {(msg:any)=>void} onMessage 消息回调
   * @returns {Promise<number>} ws 连接 id（用于后续关闭）
   */
  wsOpen(url, onMessage) {
    if (!hasElectronBridge) {
      // 浏览器开发模式直接连
      const ws = new WebSocket(url);
      ws.onmessage = (ev) => {
        let data = ev.data;
        try { data = JSON.parse(data); } catch (_) { /* keep raw */ }
        onMessage({ id: -1, event: 'message', data });
      };
      return Promise.resolve(-1);
    }
    window.gosm.backend.onWsMessage((msg) => onMessage(msg));
    return window.gosm.backend.wsOpen(url);
  },

  /**
   * 关闭指定 WebSocket 连接。
   */
  wsClose(id) {
    if (hasElectronBridge && id > 0) {
      return window.gosm.backend.wsClose(id);
    }
    return Promise.resolve(false);
  },
};

export default api;
