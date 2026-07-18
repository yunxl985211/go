<!--
  GOSM 应用根组件。
  基础布局：侧边导航 + 顶部状态栏 + 主内容区（router-view）。
-->
<script setup>
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import { useSystemStore } from './store/system'

const route = useRoute()
const systemStore = useSystemStore()

// 当前页面标题，取自路由 meta.title
const currentTitle = computed(() => route.meta.title || 'GOSM')

// 侧边导航菜单项
const navItems = [
  { path: '/dashboard', label: '仪表盘', icon: 'dashboard' },
  { path: '/assets', label: '资产管理', icon: 'asset' },
  { path: '/scan', label: '扫描任务', icon: 'scan' },
  { path: '/vulns', label: '漏洞结果', icon: 'vuln' },
  { path: '/reports', label: '报告中心', icon: 'report' },
  { path: '/compliance', label: '合规审计', icon: 'compliance' },
  { path: '/poc', label: 'POC 管理', icon: 'poc' },
  { path: '/plugins', label: '插件管理', icon: 'plugin' },
  { path: '/settings', label: '系统设置', icon: 'settings' }
]
</script>

<template>
  <div class="app-layout">
    <!-- 侧边导航 -->
    <aside class="app-sidebar">
      <div class="app-logo">
        <span class="logo-text">GOSM</span>
      </div>
      <nav class="app-nav">
        <router-link
          v-for="item in navItems"
          :key="item.path"
          :to="item.path"
          class="nav-item"
          active-class="nav-item--active"
        >
          <span class="nav-icon">{{ item.icon }}</span>
          <span class="nav-label">{{ item.label }}</span>
        </router-link>
      </nav>
    </aside>

    <!-- 主区域 -->
    <div class="app-main">
      <!-- 顶部状态栏 -->
      <header class="app-header">
        <h1 class="app-title">{{ currentTitle }}</h1>
        <div class="app-status">
          <span class="status-badge" :class="systemStore.backendOnline ? 'online' : 'offline'">
            {{ systemStore.backendOnline ? '后端在线' : '后端离线' }}
          </span>
        </div>
      </header>

      <!-- 主内容区 -->
      <main class="app-content">
        <router-view />
      </main>
    </div>
  </div>
</template>

<style scoped>
.app-layout {
  display: flex;
  height: 100vh;
  width: 100vw;
  overflow: hidden;
}

.app-sidebar {
  width: 220px;
  background: #1e1e2e;
  color: #cdd6f4;
  display: flex;
  flex-direction: column;
  flex-shrink: 0;
}

.app-logo {
  height: 60px;
  display: flex;
  align-items: center;
  justify-content: center;
  border-bottom: 1px solid #313244;
}

.logo-text {
  font-size: 22px;
  font-weight: 700;
  color: #89b4fa;
  letter-spacing: 2px;
}

.app-nav {
  flex: 1;
  padding: 12px 0;
  overflow-y: auto;
}

.nav-item {
  display: flex;
  align-items: center;
  padding: 10px 20px;
  color: #a6adc8;
  text-decoration: none;
  transition: background 0.2s;
}

.nav-item:hover {
  background: #313244;
}

.nav-item--active {
  background: #45475a;
  color: #cdd6f4;
}

.nav-icon {
  width: 24px;
  margin-right: 12px;
  font-size: 14px;
}

.app-main {
  flex: 1;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

.app-header {
  height: 56px;
  background: #181825;
  border-bottom: 1px solid #313244;
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 24px;
  flex-shrink: 0;
}

.app-title {
  font-size: 18px;
  color: #cdd6f4;
  margin: 0;
}

.app-status {
  display: flex;
  align-items: center;
}

.status-badge {
  padding: 4px 12px;
  border-radius: 12px;
  font-size: 12px;
}

.status-badge.online {
  background: #1e3a2b;
  color: #a6e3a1;
}

.status-badge.offline {
  background: #3a1e1e;
  color: #f38ba8;
}

.app-content {
  flex: 1;
  overflow-y: auto;
  background: #11111b;
  padding: 24px;
}
</style>
