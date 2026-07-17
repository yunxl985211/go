// 系统配置状态：配置、统计、连接状态
import { defineStore } from 'pinia'
import { ref } from 'vue'
import * as systemApi from '@/api/system'

export const useSystemStore = defineStore('system', () => {
  // 完整配置对象（http/scan/discovery/waf/proxy/web_vuln/brute 等模块）
  const config = ref({})
  // 全局统计
  const stats = ref({
    total_tasks: 0,
    running_tasks: 0,
    finished_tasks: 0,
    total_results: 0,
    by_state: {},
    by_risk: {}
  })
  // WebSocket 连接状态
  const wsConnected = ref(false)
  // 后端在线状态
  const backendOnline = ref(false)
  const loading = ref(false)

  // 拉取完整配置
  async function fetchConfig() {
    loading.value = true
    try {
      config.value = await systemApi.getConfig()
    } finally {
      loading.value = false
    }
  }

  // 拉取全局统计
  async function fetchStats() {
    stats.value = await systemApi.getStats()
  }

  // 健康检查
  async function checkHealth() {
    try {
      const res = await systemApi.health()
      backendOnline.value = !!(res && res.status === 'ok')
    } catch {
      backendOnline.value = false
    }
  }

  return {
    config, stats, wsConnected, backendOnline, loading,
    fetchConfig, fetchStats, checkHealth
  }
})
