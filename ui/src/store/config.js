/**
 * GOSM 用户配置状态模块。
 *
 * 管理用户级配置，包括扫描参数、显示偏好、主题等。
 */
import { defineStore } from 'pinia'

export const useConfigStore = defineStore('config', {
  state: () => ({
    // 全局配置
    globalConfig: {},
    // 用户界面偏好
    ui: {
      theme: 'dark',
      pageSize: 20,
      autoRefresh: true,
      refreshInterval: 5000,
      language: 'zh-CN'
    },
    // 扫描默认参数
    scanDefaults: {
      template: 'quick_scan',
      concurrency: 50,
      timeout: 30,
      ports: 'top1000'
    },
    // 加载状态
    loading: false,
    // 错误信息
    error: null
  }),

  getters: {
    // 主题模式
    isDark: (state) => state.ui.theme === 'dark'
  },

  actions: {
    /**
     * fetchGlobalConfig 拉取全局配置。
     */
    async fetchGlobalConfig() {
      this.loading = true
      try {
        if (window.gosm && window.gosm.system) {
          const res = await window.gosm.system.getGlobalConfig()
          if (res && res.ok !== false) {
            this.globalConfig = res.data || {}
          }
        }
      } catch (err) {
        this.error = err.message
      } finally {
        this.loading = false
      }
    },

    /**
     * updateGlobalConfig 更新全局配置。
     */
    async updateGlobalConfig(config) {
      try {
        if (window.gosm && window.gosm.system) {
          await window.gosm.system.updateGlobalConfig(config)
          this.globalConfig = { ...this.globalConfig, ...config }
        }
      } catch (err) {
        this.error = err.message
      }
    },

    /**
     * setUITheme 设置界面主题。
     */
    setUITheme(theme) {
      this.ui.theme = theme
      this.persistUI()
    },

    /**
     * setPageSize 设置分页大小。
     */
    setPageSize(size) {
      this.ui.pageSize = size
      this.persistUI()
    },

    /**
     * persistUI 持久化 UI 偏好到 localStorage。
     */
    persistUI() {
      try {
        localStorage.setItem('gosm-ui-config', JSON.stringify(this.ui))
      } catch (e) {
        // localStorage 不可用时静默忽略
      }
    },

    /**
     * restoreUI 从 localStorage 恢复 UI 偏好。
     */
    restoreUI() {
      try {
        const raw = localStorage.getItem('gosm-ui-config')
        if (raw) {
          this.ui = { ...this.ui, ...JSON.parse(raw) }
        }
      } catch (e) {
        // 解析失败时使用默认值
      }
    }
  }
})
