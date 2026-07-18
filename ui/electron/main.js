/**
 * GOSM Electron 主进程入口
 * ============================================================================
 * 职责概览：
 *   1. 应用生命周期管理（single instance lock、ready、window-all-closed、activate）
 *   2. 主窗口创建与 BrowserWindow 配置（preload、context isolation、CSP）
 *   3. 应用菜单（文件 / 扫描 / 视图 / 帮助）与上下文菜单
 *   4. 系统托盘（最小化到托盘、恢复、退出）
 *   5. 文件拖拽（POC 导入、字典导入、报告导出目录）
 *   6. 系统通知（扫描完成、漏洞告警、合规失败）
 *   7. 自动更新（electron-updater 集成）
 *   8. 日志收集与崩溃上报
 *   9. 开发工具与生产构建差异处理
 *
 * 本文件为骨架实现，所有功能以注释 + TODO 标记的形式描述，
 * 实际业务实现将在后续迭代中按区块填充。
 * ============================================================================
 */

const {
  app,
  BrowserWindow,
  Menu,
  Tray,
  ipcMain,
  Notification,
  nativeImage,
  shell,
  dialog,
  powerMonitor,
  session,
} = require('electron');

const path = require('path');
const url = require('url');
const fs = require('fs');

// ---------------------------------------------------------------------------
// 全局引用（避免被 GC 回收导致托盘/窗口消失）
// ---------------------------------------------------------------------------
let mainWindow = null;
let tray = null;
let isQuitting = false;

// 开发环境标识（DEV_SERVER_URL 由 vite dev server 提供）
const isDev = process.env.NODE_ENV === 'development';
const DEV_SERVER_URL = process.env.VITE_DEV_SERVER_URL || 'http://localhost:5173';

// 生产环境前端入口（由 vite build 输出到 ui/dist）
const PROD_INDEX = path.join(__dirname, '..', 'dist', 'index.html');

// ---------------------------------------------------------------------------
// 1. 单实例锁
// ---------------------------------------------------------------------------
// 确保全局仅运行一个 GOSM 实例；若已有实例运行，则激活已存在窗口后退出当前进程。
function acquireSingleInstanceLock() {
  const gotLock = app.requestSingleInstanceLock();
  if (!gotLock) {
    app.quit();
    return false;
  }
  app.on('second-instance', () => {
    // 用户尝试启动第二个实例时，恢复并聚焦主窗口
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      if (!mainWindow.isVisible()) mainWindow.show();
      mainWindow.focus();
    }
  });
  return true;
}

// ---------------------------------------------------------------------------
// 2. 主窗口创建
// ---------------------------------------------------------------------------
// 创建 BrowserWindow 并加载前端入口（开发环境为 vite dev server，生产环境为打包后 index.html）
function createMainWindow() {
  mainWindow = new BrowserWindow({
    width: 1440,
    height: 900,
    minWidth: 1024,
    minHeight: 680,
    show: false, // 等 ready-to-show 后再显示，避免白屏闪烁
    backgroundColor: '#1e1e2e',
    title: 'GOSM - Go Security Scanner',
    icon: path.join(__dirname, 'assets', 'icon.png'),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true, // 强制 context 隔离
      nodeIntegration: false, // 禁用 Node 集成
      sandbox: true, // 启用沙箱
      webSecurity: true, // 启用同源策略
      spellcheck: false,
    },
  });

  // 窗口准备就绪后再显示，提升首屏体验
  mainWindow.once('ready-to-show', () => {
    mainWindow.show();
  });

  // 加载入口
  if (isDev) {
    mainWindow.loadURL(DEV_SERVER_URL);
    mainWindow.webContents.openDevTools({ mode: 'detach' });
  } else {
    mainWindow.loadFile(PROD_INDEX);
  }

  // 拦截外部链接，统一在系统默认浏览器中打开
  mainWindow.webContents.setWindowOpenHandler(({ url: target }) => {
    shell.openExternal(target);
    return { action: 'deny' };
  });

  // 关闭窗口：最小化到托盘而非退出（除非用户主动退出）
  mainWindow.on('close', (event) => {
    if (!isQuitting) {
      event.preventDefault();
      mainWindow.hide();
      showTrayNotification('GOSM 正在后台运行', '点击托盘图标恢复窗口');
    }
  });

  mainWindow.on('closed', () => {
    mainWindow = null;
  });

  return mainWindow;
}

// ---------------------------------------------------------------------------
// 3. 应用菜单
// ---------------------------------------------------------------------------
// 构建应用菜单栏：文件 / 扫描 / 视图 / 窗口 / 帮助
function buildAppMenu() {
  const template = [
    // { role: 'appMenu' }
    ...(process.platform === 'darwin'
      ? [{
          label: app.name,
          submenu: [
            { role: 'about' },
            { type: 'separator' },
            { role: 'services' },
            { type: 'separator' },
            { role: 'hide' },
            { role: 'hideOthers' },
            { role: 'unhide' },
            { type: 'separator' },
            { role: 'quit' },
          ],
        }]
      : []),
    {
      label: '文件',
      submenu: [
        {
          label: '导入 POC',
          accelerator: 'CmdOrCtrl+I',
          click: () => handleImportPOC(),
        },
        {
          label: '导出报告',
          accelerator: 'CmdOrCtrl+E',
          click: () => handleExportReport(),
        },
        { type: 'separator' },
        { role: 'quit' },
      ],
    },
    {
      label: '扫描',
      submenu: [
        {
          label: '新建扫描任务',
          accelerator: 'CmdOrCtrl+N',
          click: () => mainWindow?.webContents.send('menu:new-scan'),
        },
        {
          label: '暂停所有扫描',
          click: () => mainWindow?.webContents.send('menu:pause-all'),
        },
        {
          label: '恢复所有扫描',
          click: () => mainWindow?.webContents.send('menu:resume-all'),
        },
      ],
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
        { role: 'togglefullscreen' },
      ],
    },
    {
      label: '窗口',
      submenu: [
        { role: 'minimize' },
        { role: 'zoom' },
        { role: 'close' },
      ],
    },
    {
      role: 'help',
      submenu: [
        {
          label: '官方文档',
          click: () => shell.openExternal('https://github.com/gosm/gosm'),
        },
        {
          label: '问题反馈',
          click: () => shell.openExternal('https://github.com/gosm/gosm/issues'),
        },
        { type: 'separator' },
        { label: '关于 GOSM', click: () => showAboutDialog() },
      ],
    },
  ];
  const menu = Menu.buildFromTemplate(template);
  Menu.setApplicationMenu(menu);
}

// ---------------------------------------------------------------------------
// 4. 系统托盘
// ---------------------------------------------------------------------------
// 创建托盘图标与右键菜单：显示主窗口 / 开始扫描 / 暂停 / 退出
function createTray() {
  const iconPath = path.join(__dirname, 'assets', 'tray.png');
  const trayIcon = nativeImage.createFromPath(iconPath);
  tray = new Tray(trayIcon.isEmpty() ? nativeImage.createEmpty() : trayIcon);

  const contextMenu = Menu.buildFromTemplate([
    { label: '显示主窗口', click: () => showMainWindow() },
    { type: 'separator' },
    { label: '新建扫描', click: () => mainWindow?.webContents.send('tray:new-scan') },
    { label: '暂停所有', click: () => mainWindow?.webContents.send('tray:pause-all') },
    { type: 'separator' },
    { label: '退出', click: () => quitApp() },
  ]);

  tray.setToolTip('GOSM - Go Security Scanner');
  tray.setContextMenu(contextMenu);

  // 单击托盘图标切换窗口显示
  tray.on('click', () => {
    if (mainWindow.isVisible()) {
      mainWindow.hide();
    } else {
      showMainWindow();
    }
  });
}

// ---------------------------------------------------------------------------
// 5. 文件拖拽处理
// ---------------------------------------------------------------------------
// 监听渲染进程通过 IPC 上报的文件拖拽事件：
//   - POC 文件（.yaml/.yml/.json）→ 导入到 POC 库
//   - 字典文件（.txt）→ 导入到字典管理
//   - 配置文件（.json）→ 导入扫描模板
function registerFileDropHandlers() {
  ipcMain.handle('drop:file', async (event, { filePath, hint }) => {
    // TODO: 校验文件类型与大小
    // TODO: 调用 ipc-handlers 转发到 Go 后端 /api/poc/import 或 /api/dict/import
    return { ok: true, filePath, hint };
  });

  ipcMain.handle('drop:directory', async (event, { dirPath }) => {
    // TODO: 遍历目录并批量导入支持的文件类型
    return { ok: true, dirPath };
  });
}

// ---------------------------------------------------------------------------
// 6. 系统通知
// ---------------------------------------------------------------------------
// 扫描完成 / 高危漏洞发现 / 合规基线失败等场景通过系统通知提醒用户。
function showTrayNotification(title, body) {
  if (!Notification.isSupported()) return;
  new Notification({ title, body, silent: false }).show();
}

function registerNotificationHandlers() {
  ipcMain.on('notify:scan-complete', (event, payload) => {
    showTrayNotification('扫描完成', `任务 ${payload?.taskId} 已完成`);
  });
  ipcMain.on('notify:vuln-alert', (event, payload) => {
    showTrayNotification('发现高危漏洞', `${payload?.title} @ ${payload?.asset}`);
  });
  ipcMain.on('notify:compliance-fail', (event, payload) => {
    showTrayNotification('合规检查失败', `${payload?.standard} 基线未通过`);
  });
}

// ---------------------------------------------------------------------------
// 7. 应用菜单动作实现
// ---------------------------------------------------------------------------
function handleImportPOC() {
  // TODO: 打开文件选择对话框，过滤 .yaml/.yml/.json
  // TODO: 调用 ipc-handlers 转发到后端 POC 导入接口
  dialog.showOpenDialog(mainWindow, {
    title: '导入 POC',
    properties: ['openFile', 'multiSelections'],
    filters: [
      { name: 'POC 文件', extensions: ['yaml', 'yml', 'json'] },
    ],
  }).then((result) => {
    if (result.canceled) return;
    mainWindow?.webContents.send('poc:imported', result.filePaths);
  });
}

function handleExportReport() {
  // TODO: 选择导出目录与格式（PDF/HTML/Excel）
  dialog.showSaveDialog(mainWindow, {
    title: '导出报告',
    defaultPath: 'gosm-report.pdf',
    filters: [
      { name: 'PDF 报告', extensions: ['pdf'] },
      { name: 'HTML 报告', extensions: ['html'] },
      { name: 'Excel 报告', extensions: ['xlsx'] },
    ],
  }).then((result) => {
    if (result.canceled) return;
    mainWindow?.webContents.send('report:export', { path: result.filePath });
  });
}

function showAboutDialog() {
  // TODO: 展示版本号、构建时间、依赖列表
  dialog.showMessageBox(mainWindow, {
    type: 'info',
    title: '关于 GOSM',
    message: 'GOSM - Go Security Scanner',
    detail: `版本: ${app.getVersion()}\nElectron: ${process.versions.electron}\nNode: ${process.versions.node}`,
  });
}

// ---------------------------------------------------------------------------
// 8. 窗口管理辅助
// ---------------------------------------------------------------------------
function showMainWindow() {
  if (!mainWindow) {
    createMainWindow();
  }
  if (!mainWindow.isVisible()) mainWindow.show();
  if (mainWindow.isMinimized()) mainWindow.restore();
  mainWindow.focus();
}

function quitApp() {
  isQuitting = true;
  tray?.destroy();
  app.quit();
}

// ---------------------------------------------------------------------------
// 9. 安全策略（CSP / 权限拦截）
// ---------------------------------------------------------------------------
// 在默认 session 上设置 CSP 响应头，禁止加载远程脚本，
// 阻止 Webview 内嵌页面执行 Node API。
function setupContentSecurityPolicy() {
  session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
    callback({
      responseHeaders: {
        ...details.responseHeaders,
        'Content-Security-Policy': [
          isDev
            ? "default-src 'self' 'unsafe-inline' 'unsafe-eval' http://localhost:5173 ws://localhost:5173"
            : "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'",
        ],
      },
    });
  });

  // 禁用权限 API 中渲染进程不应触达的子集
  session.defaultSession.setPermissionRequestHandler((webContents, permission, cb) => {
    const allowed = new Set(['notifications', 'clipboard-read', 'clipboard-sanitized-write']);
    cb(allowed.has(permission));
  });
}

// ---------------------------------------------------------------------------
// 10. 自动更新（生产环境）
// ---------------------------------------------------------------------------
// 集成 electron-updater：检查更新 → 下载 → 安装。
function setupAutoUpdater() {
  if (isDev) return;
  // TODO: const { autoUpdater } = require('electron-updater');
  // TODO: autoUpdater.checkForUpdatesAndNotify();
  // TODO: 监听 update-available / update-downloaded 事件并通知渲染进程
}

// ---------------------------------------------------------------------------
// 11. 崩溃上报与日志
// ---------------------------------------------------------------------------
function setupCrashReporter() {
  // TODO: 接入 electron-crash-reporter 或自定义日志通道
  process.on('uncaughtException', (err) => {
    console.error('[GOSM][main] uncaughtException:', err);
  });
}

// ---------------------------------------------------------------------------
// 12. 电源管理（扫描任务持久化）
// ---------------------------------------------------------------------------
// 系统睡眠 / 挂起 / 唤醒时通知后端暂停或恢复长扫描任务。
function setupPowerMonitor() {
  powerMonitor.on('suspend', () => {
    mainWindow?.webContents.send('system:suspend');
  });
  powerMonitor.on('resume', () => {
    mainWindow?.webContents.send('system:resume');
  });
}

// ---------------------------------------------------------------------------
// 13. 应用生命周期入口
// ---------------------------------------------------------------------------
// app.whenReady → 创建窗口 / 菜单 / 托盘 / 注册处理器 / 设置 CSP / 启动更新器
app.whenReady().then(() => {
  if (!acquireSingleInstanceLock()) return;

  createMainWindow();
  buildAppMenu();
  createTray();
  registerFileDropHandlers();
  registerNotificationHandlers();
  setupContentSecurityPolicy();
  setupAutoUpdater();
  setupCrashReporter();
  setupPowerMonitor();
});

// 所有窗口关闭：macOS 上保持应用激活，其他平台直接退出
app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    quitApp();
  }
});

// macOS 点击 Dock 图标重新创建窗口
app.on('activate', () => {
  if (BrowserWindow.getAllWindows().length === 0) {
    createMainWindow();
  } else {
    showMainWindow();
  }
});

// 应用退出前清理资源
app.on('before-quit', () => {
  isQuitting = true;
});

// ---------------------------------------------------------------------------
// 14. IPC 桥接（与 ipc-handlers.js 解耦）
// ---------------------------------------------------------------------------
// 主进程仅处理与窗口/系统相关的 IPC，业务相关请求统一转发到 ipc-handlers.js。
require('./ipc-handlers');

// TODO: 后续按区块实现：
//   - 多窗口管理（报告预览窗口、POC 编辑器窗口）
//   - 全局快捷键（截图、停止扫描）
//   - 文件协议注册（gosm:// 深链）
//   - 离线缓存与本地数据库访问封装
//   - 安装包签名与公证（macOS notarization）
//   - 启动参数解析（--no-tray / --debug-backend）
