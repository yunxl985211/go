// Gosm Electron 主进程入口
// 职责：创建窗口、管理应用生命周期、设置 CSP 与系统原生能力
import { app, BrowserWindow, shell, session } from 'electron'
import path from 'node:path'
// 引入 IPC 处理器（注册转发到 Go 后端的事件）
import './ipc-handlers.js'

// 后端地址：优先读取环境变量，默认本地 127.0.0.1:17890
const backendAddr = process.env.GOSM_BACKEND_ADDR || '127.0.0.1:17890'
// 开发模式判定：未打包时为开发环境，加载 Vite dev server
const isDev = !app.isPackaged

/**
 * 创建主窗口
 * - 尺寸 1280x800，最小 1024x680
 * - 严格上下文隔离：contextIsolation=true, nodeIntegration=false
 * - 通过 preload 注入受控 API
 */
function createWindow() {
  const win = new BrowserWindow({
    width: 1280,
    height: 800,
    minWidth: 1024,
    minHeight: 680,
    backgroundColor: '#0f1419',
    title: 'Gosm 漏洞扫描平台',
    autoHideMenuBar: true,
    show: false,
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false, // 预加载脚本需要读取 process.env，关闭沙箱；上下文隔离仍生效
      preload: path.join(__dirname, 'preload.js'),
      webSecurity: true
    }
  })

  // 外部链接在系统默认浏览器打开，避免应用内导航到外部站点
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https?:\/\//.test(url)) {
      shell.openExternal(url)
      return { action: 'deny' }
    }
    return { action: 'allow' }
  })

  // 窗口准备好后再显示，避免白屏闪烁
  win.once('ready-to-show', () => win.show())

  if (isDev) {
    // 开发模式：加载 Vite dev server
    win.loadURL('http://localhost:5173')
    win.webContents.openDevTools({ mode: 'detach' })
  } else {
    // 生产模式：加载打包后的本地 index.html
    win.loadFile(path.join(__dirname, '../dist/index.html'))
  }
}

/**
 * 设置内容安全策略（CSP）
 * 开发环境放宽以兼容 Vite HMR；生产环境收紧，仅允许连接本地后端
 */
function setupCSP() {
  const csp = isDev
    ? "default-src 'self' 'unsafe-inline' 'unsafe-eval' data: blob:; connect-src 'self' http://127.0.0.1:17890 ws://127.0.0.1:17890 ws://localhost:5173 http://localhost:5173; img-src 'self' data: blob:; font-src 'self' data:"
    : "default-src 'self' 'unsafe-inline' data: blob:; connect-src 'self' http://127.0.0.1:17890 ws://127.0.0.1:17890; img-src 'self' data: blob:; font-src 'self' data:"
  session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
    callback({
      responseHeaders: {
        ...details.responseHeaders,
        'Content-Security-Policy': [csp]
      }
    })
  })
}

app.whenReady().then(() => {
  setupCSP()
  createWindow()

  // macOS：点击 dock 图标时若无窗口则重建
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow()
  })
})

// 所有窗口关闭时退出（macOS 除外）
app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit()
})

// 导出后端地址供 IPC 处理器复用（通过模块读取环境变量亦可）
export { backendAddr }
