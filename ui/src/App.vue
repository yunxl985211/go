<script setup>
// Gosm 根组件：侧边栏 + topbar + 路由出口，并在挂载时建立 WebSocket 连接
import { computed, onMounted, onBeforeUnmount } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useSystemStore } from '@/store/system'
import { useScanStore } from '@/store/scan'
import { useAssetStore } from '@/store/asset'
import ws from '@/api/ws'

const route = useRoute()
const router = useRouter()
const systemStore = useSystemStore()
const scanStore = useScanStore()
const assetStore = useAssetStore()

// 导航菜单配置
const menus = [
  { path: '/dashboard', title: '仪表盘', icon: 'Odometer' },
  { path: '/scan', title: '扫描任务', icon: 'Aim' },
  { path: '/vuln', title: '漏洞结果', icon: 'Warning' },
  { path: '/assets', title: '资产管理', icon: 'Coin' },
  { path: '/compliance', title: '合规审计', icon: 'DocumentChecked' },
  { path: '/reports', title: '报告管理', icon: 'Files' },
  { path: '/settings', title: '系统设置', icon: 'Setting' }
]

const currentTitle = computed(() => route.meta?.title || 'Gosm')
const activePath = computed(() => route.path)

function go(path) {
  router.push(path)
}

// ===== WebSocket 连接与事件分发 =====
let unsubStatus = null
let unsubProgress = null
let unsubTaskState = null
let unsubResult = null
let unsubLog = null
let healthTimer = null

function setupWS() {
  // 连接状态
  unsubStatus = ws.onStatus(connected => {
    systemStore.wsConnected = connected
  })

  // 进度事件
  unsubProgress = ws.on('progress', payload => {
    scanStore.updateProgress(payload)
  })

  // 任务状态事件
  unsubTaskState = ws.on('task_state', payload => {
    scanStore.updateTaskState(payload)
  })

  // 结果事件：累加结果计数，资产结果同步到资产 store
  unsubResult = ws.on('result', payload => {
    if (!payload) return
    scanStore.incrementResultCount(payload.task_id)
    // 若为资产类结果，同步至资产 store
    if (payload.type === 'asset') {
      assetStore.appendAsset(payload)
    }
  })

  // 日志事件由 LogConsole 组件自行订阅，此处无需处理

  ws.connect()
}

onMounted(async () => {
  setupWS()
  // 启动时拉取基础数据
  await systemStore.checkHealth()
  await Promise.all([
    systemStore.fetchStats(),
    scanStore.fetchTasks()
  ])
  // 定时健康检查（每 30 秒）
  healthTimer = setInterval(() => systemStore.checkHealth(), 30000)
})

onBeforeUnmount(() => {
  if (unsubStatus) unsubStatus()
  if (unsubProgress) unsubProgress()
  if (unsubTaskState) unsubTaskState()
  if (unsubResult) unsubResult()
  if (unsubLog) unsubLog()
  if (healthTimer) clearInterval(healthTimer)
  ws.close()
})
</script>

<template>
  <div class="app-layout">
    <!-- 侧边栏 -->
    <aside class="app-sidebar">
      <div class="app-logo">
        <div class="logo-mark">G</div>
        <div>
          <div class="logo-text">Gosm</div>
        </div>
        <span class="logo-sub">v0.1</span>
      </div>
      <nav class="app-nav">
        <div
          v-for="m in menus"
          :key="m.path"
          class="nav-item"
          :class="{ active: activePath === m.path }"
          @click="go(m.path)"
        >
          <el-icon class="nav-icon"><component :is="m.icon" /></el-icon>
          <span>{{ m.title }}</span>
        </div>
      </nav>
      <div class="app-sidebar-footer">
        后端：{{ systemStore.backendOnline ? '在线' : '离线' }}
      </div>
    </aside>

    <!-- 主区域 -->
    <main class="app-main">
      <header class="app-topbar">
        <div class="topbar-title">{{ currentTitle }}</div>
        <div class="topbar-right">
          <span class="conn-indicator">
            <span class="conn-dot" :class="{ online: systemStore.wsConnected, offline: !systemStore.wsConnected && systemStore.backendOnline }"></span>
            WebSocket {{ systemStore.wsConnected ? '已连接' : '未连接' }}
          </span>
          <span class="conn-indicator">
            <span class="conn-dot" :class="{ online: systemStore.backendOnline, offline: !systemStore.backendOnline }"></span>
            后端 {{ systemStore.backendOnline ? '在线' : '离线' }}
          </span>
        </div>
      </header>
      <div class="app-content">
        <router-view />
      </div>
    </main>
  </div>
</template>
