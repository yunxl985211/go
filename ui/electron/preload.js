/**
 * GOSM Electron 预加载脚本
 * ============================================================================
 * 职责：
 *   基于 contextBridge 在隔离的渲染进程上下文中安全暴露 IPC 通信接口，
 *   形成前端可调用 API 白名单。所有 Node 能力必须在此显式桥接，
 *   渲染进程本身无法直接访问 require / process / fs。
 *
 * 设计原则：
 *   1. 仅暴露白名单 API，不直接转发 ipcRenderer.on（避免事件风暴）
 *   2. 入参 / 返回值仅使用可结构化克隆的基础类型
 *   3. 异步 API 返回 Promise，同步 API 仅用于读取只读配置
 * ============================================================================
 */

const { contextBridge, ipcRenderer } = require('electron');

// IPC 通道白名单：仅允许以下 invoke / send / on 通道通过桥接
const INVOKE_WHITELIST = new Set([
  'app:version',
  'app:quit',
  'window:minimize',
  'window:maximize',
  'window:restore',
  'dialog:openFile',
  'dialog:saveFile',
  'drop:file',
  'drop:directory',
  'backend:request', // 通用 HTTP 代理转发
  'backend:ws-open', // 打开 WebSocket 通道
  'backend:ws-close',
]);

const SEND_WHITELIST = new Set([
  'notify:scan-complete',
  'notify:vuln-alert',
  'notify:compliance-fail',
]);

const ON_WHITELIST = new Set([
  'menu:new-scan',
  'menu:pause-all',
  'menu:resume-all',
  'tray:new-scan',
  'tray:pause-all',
  'poc:imported',
  'report:export',
  'system:suspend',
  'system:resume',
  'backend:ws-message', // WebSocket 推送消息
]);

/**
 * 安全调用 ipcRenderer.invoke，仅允许白名单通道。
 */
function safeInvoke(channel, ...args) {
  if (!INVOKE_WHITELIST.has(channel)) {
    throw new Error(`ipc: invoke channel "${channel}" not in whitelist`);
  }
  return ipcRenderer.invoke(channel, ...args);
}

/**
 * 安全调用 ipcRenderer.send，仅允许白名单通道。
 */
function safeSend(channel, ...args) {
  if (!SEND_WHITELIST.has(channel)) {
    throw new Error(`ipc: send channel "${channel}" not in whitelist`);
  }
  ipcRenderer.send(channel, ...args);
}

/**
 * 订阅主进程事件，仅允许白名单通道，返回取消订阅函数。
 */
function safeOn(channel, listener) {
  if (!ON_WHITELIST.has(channel)) {
    throw new Error(`ipc: on channel "${channel}" not in whitelist`);
  }
  const wrapped = (event, ...args) => listener(...args);
  ipcRenderer.on(channel, wrapped);
  return () => ipcRenderer.removeListener(channel, wrapped);
}

// 通过 contextBridge 暴露 gosm 命名空间给渲染进程
contextBridge.exposeInMainWorld('gosm', {
  // --- 应用与窗口控制 ---
  app: {
    getVersion: () => safeInvoke('app:version'),
    quit: () => safeInvoke('app:quit'),
  },
  window: {
    minimize: () => safeInvoke('window:minimize'),
    maximize: () => safeInvoke('window:maximize'),
    restore: () => safeInvoke('window:restore'),
  },
  // --- 文件对话框 ---
  dialog: {
    openFile: (options) => safeInvoke('dialog:openFile', options),
    saveFile: (options) => safeInvoke('dialog:saveFile', options),
  },
  // --- 文件拖拽 ---
  drop: {
    onFile: (listener) => safeOn('drop:file', listener),
    onDirectory: (listener) => safeOn('drop:directory', listener),
  },
  // --- 菜单 / 托盘事件 ---
  menu: {
    onNewScan: (listener) => safeOn('menu:new-scan', listener),
    onPauseAll: (listener) => safeOn('menu:pause-all', listener),
    onResumeAll: (listener) => safeOn('menu:resume-all', listener),
  },
  // --- 后端 HTTP 代理（绕过浏览器 CORS） ---
  backend: {
    request: (config) => safeInvoke('backend:request', config),
    wsOpen: (url) => safeInvoke('backend:ws-open', url),
    wsClose: (id) => safeInvoke('backend:ws-close', id),
    onWsMessage: (listener) => safeOn('backend:ws-message', listener),
  },
  // --- 系统事件 ---
  system: {
    onSuspend: (listener) => safeOn('system:suspend', listener),
    onResume: (listener) => safeOn('system:resume', listener),
  },
  // --- 通知上报（渲染进程 → 主进程） ---
  notify: {
    scanComplete: (payload) => safeSend('notify:scan-complete', payload),
    vulnAlert: (payload) => safeSend('notify:vuln-alert', payload),
    complianceFail: (payload) => safeSend('notify:compliance-fail', payload),
  },
});
