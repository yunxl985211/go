/**
 * GOSM Electron IPC 事件处理器
 * ============================================================================
 * 职责：
 *   1. 统一接收前端通过 preload.js 桥接上报的 IPC 请求
 *   2. 将请求转发到 Go 后端本地 HTTP 服务（默认 http://127.0.0.1:18966）
 *   3. 维护与后端的 WebSocket 长连接，实现扫描进度、漏洞、日志的实时推送
 *   4. 处理应用/窗口/对话框相关 IPC（与 main.js 协同）
 *
 * 设计原则：
 *   - 业务相关请求统一走 backend:request 通道（config: {method, url, data, headers}）
 *   - 实时数据走 WebSocket（每个 ws 连接分配 id，前端通过 onWsMessage 订阅）
 * ============================================================================
 */

const { ipcMain, app, BrowserWindow, dialog } = require('electron');
const http = require('http');
const WebSocket = require('ws');

// Go 后端本地服务地址
const BACKEND_HOST = process.env.GOSM_BACKEND_HOST || '127.0.0.1';
const BACKEND_PORT = Number(process.env.GOSM_BACKEND_PORT) || 18966;
const BACKEND_BASE = `http://${BACKEND_HOST}:${BACKEND_PORT}`;
const BACKEND_WS_BASE = `ws://${BACKEND_HOST}:${BACKEND_PORT}/ws`;

// 活跃 WebSocket 连接池：id → { ws, channels }
const wsPool = new Map();
let wsIdCounter = 0;

// ---------------------------------------------------------------------------
// 1. 应用 / 窗口 IPC
// ---------------------------------------------------------------------------
ipcMain.handle('app:version', () => app.getVersion());

ipcMain.handle('app:quit', () => {
  app.quit();
});

ipcMain.handle('window:minimize', (event) => {
  BrowserWindow.fromWebContents(event.sender)?.minimize();
});

ipcMain.handle('window:maximize', (event) => {
  const win = BrowserWindow.fromWebContents(event.sender);
  if (!win) return;
  if (win.isMaximized()) win.unmaximize();
  else win.maximize();
});

ipcMain.handle('window:restore', (event) => {
  const win = BrowserWindow.fromWebContents(event.sender);
  if (!win) return;
  if (win.isMinimized()) win.restore();
  if (!win.isVisible()) win.show();
  win.focus();
});

// ---------------------------------------------------------------------------
// 2. 文件对话框
// ---------------------------------------------------------------------------
ipcMain.handle('dialog:openFile', async (event, options = {}) => {
  const win = BrowserWindow.fromWebContents(event.sender);
  const result = await dialog.showOpenDialog(win, {
    title: options.title || '选择文件',
    properties: options.properties || ['openFile'],
    filters: options.filters || [],
  });
  if (result.canceled) return null;
  return result.filePaths;
});

ipcMain.handle('dialog:saveFile', async (event, options = {}) => {
  const win = BrowserWindow.fromWebContents(event.sender);
  const result = await dialog.showSaveDialog(win, {
    title: options.title || '保存文件',
    defaultPath: options.defaultPath,
    filters: options.filters || [],
  });
  if (result.canceled) return null;
  return result.filePath;
});

// ---------------------------------------------------------------------------
// 3. 文件拖拽
// ---------------------------------------------------------------------------
ipcMain.handle('drop:file', async (event, { filePath, hint }) => {
  // TODO: 根据 hint 分发到 POC 导入 / 字典导入 / 模板导入
  // 当前实现：转发到后端通用导入接口
  return safeBackendRequest('POST', '/api/io/import', { path: filePath, hint });
});

ipcMain.handle('drop:directory', async (event, { dirPath }) => {
  return safeBackendRequest('POST', '/api/io/import-dir', { dir: dirPath });
});

// ---------------------------------------------------------------------------
// 4. 后端 HTTP 代理（统一入口）
// ---------------------------------------------------------------------------
// 前端通过 backend:request 调用，避免浏览器侧 CORS 与混合内容限制
ipcMain.handle('backend:request', async (event, config) => {
  const {
    method = 'GET',
    url,
    data = null,
    headers = {},
    timeoutMs = 30000,
  } = config || {};
  return safeBackendRequest(method, url, data, headers, timeoutMs);
});

/**
 * 向 Go 后端发起 HTTP 请求的统一封装。
 * @param {string} method HTTP 方法
 * @param {string} path 请求路径（以 / 开头，将与 BACKEND_BASE 拼接）
 * @param {object|null} body 请求体（自动 JSON 序列化）
 * @param {object} headers 附加请求头
 * @param {number} timeoutMs 超时（毫秒）
 * @returns {Promise<{status:number, data:any, headers:object}>}
 */
function safeBackendRequest(method, path, body = null, headers = {}, timeoutMs = 30000) {
  return new Promise((resolve) => {
    // TODO: 增加：失败重试、限流、统一错误码映射
    const payload = body ? Buffer.from(JSON.stringify(body)) : null;
    const reqHeaders = {
      'Content-Type': 'application/json',
      ...headers,
    };
    if (payload) reqHeaders['Content-Length'] = Buffer.byteLength(payload);

    const req = http.request(
      {
        host: BACKEND_HOST,
        port: BACKEND_PORT,
        path,
        method,
        headers: reqHeaders,
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf-8');
          let parsed = raw;
          const ct = res.headers['content-type'] || '';
          if (ct.includes('application/json')) {
            try { parsed = JSON.parse(raw); } catch (_) { /* keep raw */ }
          }
          resolve({ status: res.statusCode, data: parsed, headers: res.headers });
        });
      },
    );

    req.on('timeout', () => {
      req.destroy();
      resolve({ status: 0, data: null, headers: {}, error: 'timeout' });
    });

    req.on('error', (err) => {
      resolve({ status: 0, data: null, headers: {}, error: err.message });
    });

    if (payload) req.write(payload);
    req.end();
  });
}

// ---------------------------------------------------------------------------
// 5. WebSocket 实时数据推送
// ---------------------------------------------------------------------------
// 每个前端 ws 订阅分配独立 id，主进程维护到后端 ws 的多路复用
ipcMain.handle('backend:ws-open', async (event, targetUrl) => {
  const id = ++wsIdCounter;
  const url = targetUrl || BACKEND_WS_BASE;
  const sender = event.sender;

  const ws = new WebSocket(url);
  const entry = { ws, sender, url, closed: false };
  wsPool.set(id, entry);

  ws.on('open', () => {
    if (!entry.sender.isDestroyed()) {
      entry.sender.send('backend:ws-message', { id, event: 'open' });
    }
  });

  ws.on('message', (raw) => {
    let data = raw.toString('utf-8');
    try { data = JSON.parse(data); } catch (_) { /* keep raw */ }
    if (!entry.sender.isDestroyed()) {
      entry.sender.send('backend:ws-message', { id, event: 'message', data });
    }
  });

  ws.on('close', () => {
    entry.closed = true;
    if (!entry.sender.isDestroyed()) {
      entry.sender.send('backend:ws-message', { id, event: 'close' });
    }
  });

  ws.on('error', (err) => {
    if (!entry.sender.isDestroyed()) {
      entry.sender.send('backend:ws-message', { id, event: 'error', error: err.message });
    }
  });

  return id;
});

ipcMain.handle('backend:ws-close', async (event, id) => {
  const entry = wsPool.get(id);
  if (!entry) return false;
  try { entry.ws.close(); } catch (_) { /* ignore */ }
  wsPool.delete(id);
  return true;
});

// 渲染进程销毁时清理对应 ws 连接，避免句柄泄漏
// TODO: 在 main.js 中监听 webContents.on('destroyed') 并调用 wsPool 清理
