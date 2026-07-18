/**
 * GOSM Electron 主进程入口。
 *
 * 职责：
 *   - 创建应用主窗口，配置窗口尺寸/图标/菜单/托盘
 *   - 管理窗口生命周期（创建、显示、隐藏、销毁）
 *   - 单实例锁，防止多开
 *   - 文件拖拽接收与系统通知
 *   - 启动本地 Go 后端 HTTP 服务并转发 IPC 请求
 *
 * 对应 Go 侧：linux-gui.go / main_window.go / api.go
 */
const { app, BrowserWindow, Tray, Menu, ipcMain, Notification, shell, nativeImage } = require('electron')
const path = require('path')
const { registerIpcHandlers } = require('./ipc-handlers')

// 主窗口实例引用，避免被 GC 回收
let mainWindow = null
// 托盘实例引用
let tray = null
// Go 后端本地 HTTP 服务地址
const BACKEND_URL = process.env.GOSM_BACKEND_URL || 'http://127.0.0.1:8421'

/**
 * enforceSingleInstance 强制单实例运行。
 *
 * 若已有实例运行，则聚焦已有窗口并退出当前进程。
 * @returns {boolean} 是否为首个实例
 */
function enforceSingleInstance() {
  const gotTheLock = app.requestSingleInstanceLock()
  if (!gotTheLock) {
    app.quit()
    return false
  }
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore()
      mainWindow.focus()
    }
  })
  return true
}

/**
 * createWindow 创建应用主窗口。
 *
 * 配置项包括：尺寸、最小尺寸、图标、居中、可调整大小、
 * 安全相关选项（contextIsolation、nodeIntegration 关闭），
 * 加载 Vite 开发服务器或生产构建产物。
 */
function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1440,
    height: 900,
    minWidth: 1024,
    minHeight: 680,
    title: 'GOSM - Go Security Scanner',
    icon: path.join(__dirname, '../build/icon.png'),
    center: true,
    resizable: true,
    show: false,
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true
    }
  })

  // 窗口准备就绪后再显示，避免白屏
  mainWindow.once('ready-to-show', () => {
    mainWindow.show()
  })

  // 开发环境加载 Vite dev server，生产环境加载打包产物
  const isDev = !app.isPackaged
  if (isDev) {
    mainWindow.loadURL('http://localhost:5173')
    mainWindow.webContents.openDevTools({ mode: 'detach' })
  } else {
    mainWindow.loadFile(path.join(__dirname, '../dist/index.html'))
  }

  // 外部链接在系统默认浏览器打开
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    shell.openExternal(url)
    return { action: 'deny' }
  })

  mainWindow.on('closed', () => {
    mainWindow = null
  })
}

/**
 * createTray 创建系统托盘图标与右键菜单。
 *
 * 菜单项包含：显示主窗口、开始快速扫描、退出。
 */
function createTray() {
  const iconPath = path.join(__dirname, '../build/tray.png')
  const trayIcon = nativeImage.createFromPath(iconPath)
  tray = new Tray(trayIcon.isEmpty() ? nativeImage.createEmpty() : trayIcon)

  const contextMenu = Menu.buildFromTemplate([
    {
      label: '显示主窗口',
      click: () => {
        if (mainWindow) {
          mainWindow.show()
          mainWindow.focus()
        }
      }
    },
    {
      label: '开始快速扫描',
      click: () => {
        if (mainWindow) {
          mainWindow.webContents.send('menu:quick-scan')
        }
      }
    },
    { type: 'separator' },
    {
      label: '退出',
      click: () => {
        app.quit()
      }
    }
  ])

  tray.setToolTip('GOSM - Go Security Scanner')
  tray.setContextMenu(contextMenu)
  tray.on('click', () => {
    if (mainWindow) {
      if (mainWindow.isVisible()) {
        mainWindow.hide()
      } else {
        mainWindow.show()
        mainWindow.focus()
      }
    }
  })
}

/**
 * setupApplicationMenu 配置应用顶部原生菜单。
 */
function setupApplicationMenu() {
  const template = [
    {
      label: '文件',
      submenu: [
        {
          label: '新建扫描任务',
          accelerator: 'CmdOrCtrl+N',
          click: () => mainWindow && mainWindow.webContents.send('menu:new-scan')
        },
        { type: 'separator' },
        { role: 'quit' }
      ]
    },
    {
      label: '编辑',
      submenu: [
        { role: 'undo' },
        { role: 'redo' },
        { type: 'separator' },
        { role: 'cut' },
        { role: 'copy' },
        { role: 'paste' },
        { role: 'selectAll' }
      ]
    },
    {
      label: '视图',
      submenu: [
        { role: 'reload' },
        { role: 'forceReload' },
        { role: 'toggleDevTools' },
        { type: 'separator' },
        { role: 'resetZoom' },
        { role: 'zoomIn' },
        { role: 'zoomOut' },
        { type: 'separator' },
        { role: 'togglefullscreen' }
      ]
    },
    {
      label: '帮助',
      submenu: [
        {
          label: '关于 GOSM',
          click: () => mainWindow && mainWindow.webContents.send('menu:about')
        },
        {
          label: '官方文档',
          click: () => shell.openExternal('https://gosm.dev/docs')
        }
      ]
    }
  ]
  Menu.setApplicationMenu(Menu.buildFromTemplate(template))
}

/**
 * setupFileDragDrop 配置文件拖拽接收。
 *
 * 将拖入的文件路径转发给渲染层处理（POC 导入、配置加载等）。
 */
function setupFileDragDrop() {
  if (!mainWindow) return
  mainWindow.webContents.on('will-navigate', (event) => {
    event.preventDefault()
  })
}

/**
 * showNotification 显示系统通知。
 *
 * @param {string} title 通知标题
 * @param {string} body 通知正文
 */
function showNotification(title, body) {
  if (!Notification.isSupported()) return
  new Notification({ title, body, silent: false }).show()
}

/**
 * bootstrap 主进程启动入口。
 *
 * 串联单实例锁、窗口创建、托盘、菜单、IPC 注册等初始化流程。
 */
function bootstrap() {
  if (!enforceSingleInstance()) return

  app.whenReady().then(() => {
    createWindow()
    createTray()
    setupApplicationMenu()
    setupFileDragDrop()
    registerIpcHandlers(ipcMain, BACKEND_URL)

    showNotification('GOSM 已启动', 'Go Security Scanner 正在后台运行')

    app.on('activate', () => {
      if (BrowserWindow.getAllWindows().length === 0) {
        createWindow()
      }
    })
  })

  app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') {
      app.quit()
    }
  })

  app.on('before-quit', () => {
    // 通知 Go 后端优雅退出
    if (mainWindow) {
      mainWindow.webContents.send('app:quitting')
    }
  })
}

// 启动主进程
bootstrap()

module.exports = { bootstrap, createWindow, createTray, enforceSingleInstance }
