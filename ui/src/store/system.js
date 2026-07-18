/**
 * GOSM 系统状态模块。
 *
 * 管理后端连接状态、插件列表、系统信息等全局状态。
 */
import { defineStore } from 'pinia'

export const useSystemStore = defineStore('system', {
  state: () => ({
    // 后端是否在线
    backendOnline: false,
    // 插件列表
    plugins: [],
    // 系统版本信息
    version: {
      app: '0.1.0',
      backend: '',
      buildTime: ''
    },
    // 系统资源占用
    resource: {
      cpu: 0,
      memory: 0,
      goroutines: 0
    },
    // WebSocket 连接状态
    wsConnected: false,
    // 全局通知队列
    notifications: [],
    // 加载状态
    loading: false
  }),

  getters: {
    // 已启用的插件数
    enabledPlugins: (state) => state.plugins.filter((p) => p.enabled).length,
    // 未读通知数
    unreadCount: (state) => state.notifications.filter((n) => !n.read).length
  },

  actions: {
    /**
     * checkBackend 检测后端服务是否在线。
     */
    async checkBackend() {
      try {
        if (window.gosm && window.gosm.system) {
          const res = await window.gosm.system.getGlobalConfig()
          this.backendOnline = !!(res && res.ok !== false)
        } else {
          this.backendOnline = false
        }
      } catch (e) {
        this.backendOnline = false
      }
    },

    /**
     * fetchPlugins 拉取插件列表。
     */
    async fetchPlugins() {
      this.loading = true
      try {
        if (window.gosm && window.gosm.system) {
          const res = await window.gosm.system.listPlugins()
          if (res && res.ok !== false) {
            this.plugins = res.data || []
          }
        }
      } catch (err) {
        // 静默处理
      } finally {
        this.loading = false
      }
    },

    /**
     * managePlugin 管理插件（启用/禁用/重载）。
     */
    async managePlugin(name, action) {
      try {
        if (window.gosm && window.gosm.system) {
          await window.gosm.system.managePlugin(name, action)
          await this.fetchPlugins()
        }
      } catch (err) {
        this.pushNotification({ type: 'error', message: `插件操作失败: ${err.message}` })
      }
    },

    /**
     * setWSStatus 设置 WebSocket 连接状态。
     */
    setWSStatus(connected) {
      this.wsConnected = connected
    },

    /**
     * updateResource 更新系统资源占用。
     */
    updateResource(data) {
      this.resource = { ...this.resource, ...data }
    },

    /**
     * pushNotification 推送一条通知。
     */
    pushNotification(notification) {
      this.notifications.unshift({
        id: Date.now(),
        read: false,
        timestamp: Date.now(),
        ...notification
      })
      // 最多保留 100 条
      if (this.notifications.length > 100) {
        this.notifications = this.notifications.slice(0, 100)
      }
    },

    /**
     * markAllRead 标记所有通知为已读。
     */
    markAllRead() {
      this.notifications.forEach((n) => (n.read = true))
    }
  }
})
