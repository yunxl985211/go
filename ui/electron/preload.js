/**
 * GOSM Electron 预加载脚本。
 *
 * 职责：
 *   - 基于上下文隔离（contextIsolation）安全暴露 IPC 通信接口
 *   - 定义前端可调用的 API 白名单，按命名空间组织
 *   - 桥接渲染进程与主进程，避免直接暴露 Node/Electron 能力
 *
 * 暴露的 API 挂载到 window.gosm，包含 scan/asset/report/compliance/system 等命名空间。
 */
const { contextBridge, ipcRenderer } = require('electron')

/**
 * invoke 封装 ipcRenderer.invoke，统一错误处理。
 *
 * @param {string} channel IPC 通道名
 * @param  {...any} args 透传参数
 * @returns {Promise<any>} 后端返回结果
 */
async function invoke(channel, ...args) {
  try {
    return await ipcRenderer.invoke(channel, ...args)
  } catch (err) {
    return { ok: false, error: err.message || String(err) }
  }
}

// 暴露给渲染层的安全 API 集合
const gosmAPI = {
  /**
   * scan 扫描任务命名空间。
   */
  scan: {
    createTask: (target, template) => invoke('scan:createTask', { target, template }),
    startTask: (taskID) => invoke('scan:startTask', { taskID }),
    pauseTask: (taskID) => invoke('scan:pauseTask', { taskID }),
    getProgress: (taskID) => invoke('scan:getProgress', { taskID }),
    listTasks: (filter) => invoke('scan:listTasks', filter)
  },

  /**
   * asset 资产管理命名空间。
   */
  asset: {
    list: (filter) => invoke('asset:list', filter),
    detail: (id) => invoke('asset:detail', { id }),
    manageGroups: (action, group) => invoke('asset:manageGroups', { action, group })
  },

  /**
   * vuln 漏洞结果命名空间。
   */
  vuln: {
    list: (filter) => invoke('vuln:list', filter),
    detail: (id) => invoke('vuln:detail', { id }),
    updateVerifyStatus: (id, status) => invoke('vuln:updateVerifyStatus', { id, status })
  },

  /**
   * report 报告管理命名空间。
   */
  report: {
    generate: (taskID, format) => invoke('report:generate', { taskID, format }),
    preview: (taskID) => invoke('report:preview', { taskID }),
    listTemplates: () => invoke('report:listTemplates')
  },

  /**
   * compliance 合规审计命名空间。
   */
  compliance: {
    runBaselineCheck: (host, baselineType) => invoke('compliance:runBaselineCheck', { host, baselineType }),
    getStats: () => invoke('compliance:getStats'),
    getRemediation: (itemID) => invoke('compliance:getRemediation', { itemID })
  },

  /**
   * poc POC 管理命名空间。
   */
  poc: {
    list: (filter) => invoke('poc:list', filter),
    import: (data, format) => invoke('poc:import', { data, format }),
    export: (filter) => invoke('poc:export', filter),
    delete: (id) => invoke('poc:delete', { id })
  },

  /**
   * dashboard 仪表盘命名空间。
   */
  dashboard: {
    overview: () => invoke('dashboard:overview'),
    vulnDistribution: () => invoke('dashboard:vulnDistribution'),
    riskTrend: (days) => invoke('dashboard:riskTrend', { days })
  },

  /**
   * system 系统管理命名空间。
   */
  system: {
    getGlobalConfig: () => invoke('system:getGlobalConfig'),
    updateGlobalConfig: (config) => invoke('system:updateGlobalConfig', { config }),
    listPlugins: () => invoke('system:listPlugins'),
    managePlugin: (name, action) => invoke('system:managePlugin', { name, action })
  },

  /**
   * event 事件监听命名空间，用于接收主进程推送的实时事件。
   */
  event: {
    on: (eventName, callback) => {
      const handler = (_event, payload) => callback(payload)
      ipcRenderer.on(eventName, handler)
      return () => ipcRenderer.removeListener(eventName, handler)
    }
  },

  /**
   * platform 返回当前运行平台信息。
   */
  platform: process.platform
}

// 通过 contextBridge 安全暴露 API
contextBridge.exposeInMainWorld('gosm', gosmAPI)

module.exports = { gosmAPI }
