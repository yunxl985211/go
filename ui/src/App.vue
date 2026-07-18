<script setup>
/**
 * GOSM 根组件
 * 提供应用基础布局：顶部导航 + 侧边栏 + 主内容区 + 全局通知。
 */
import { onMounted } from 'vue';
import { RouterView } from 'vue-router';
import api from './api';

onMounted(async () => {
  // 应用启动：探测后端连通性
  try {
    await api.get('/api/health');
  } catch (err) {
    console.warn('[GOSM] backend health check failed:', err);
  }
});
</script>

<template>
  <div class="gosm-app">
    <header class="gosm-app__header">
      <div class="gosm-app__brand">GOSM</div>
      <nav class="gosm-app__nav">
        <RouterLink to="/dashboard">仪表盘</RouterLink>
        <RouterLink to="/assets">资产管理</RouterLink>
        <RouterLink to="/scan">扫描任务</RouterLink>
        <RouterLink to="/vulns">漏洞结果</RouterLink>
        <RouterLink to="/reports">报告中心</RouterLink>
        <RouterLink to="/compliance">合规审计</RouterLink>
        <RouterLink to="/settings">系统设置</RouterLink>
      </nav>
    </header>
    <main class="gosm-app__main">
      <RouterView />
    </main>
  </div>
</template>

<style scoped>
.gosm-app {
  display: flex;
  flex-direction: column;
  height: 100vh;
  background: #1e1e2e;
  color: #cdd6f4;
}
.gosm-app__header {
  display: flex;
  align-items: center;
  gap: 24px;
  padding: 0 20px;
  height: 48px;
  background: #181825;
  border-bottom: 1px solid #313244;
}
.gosm-app__brand {
  font-weight: 700;
  letter-spacing: 2px;
  color: #89b4fa;
}
.gosm-app__nav {
  display: flex;
  gap: 16px;
}
.gosm-app__nav a {
  color: #a6adc8;
  text-decoration: none;
  font-size: 14px;
}
.gosm-app__nav a.router-link-active {
  color: #89b4fa;
}
.gosm-app__main {
  flex: 1;
  overflow: auto;
  padding: 16px;
}
</style>
