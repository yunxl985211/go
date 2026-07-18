<script setup>
/**
 * 仪表盘页面
 * 展示扫描概览、资产统计、漏洞分布、近期任务等关键指标。
 */
import { ref, onMounted, onBeforeUnmount } from 'vue';
import api from '../api';

const stats = ref({
  assets: 0,
  tasks: 0,
  vulns: 0,
  criticalVulns: 0,
});
const recentTasks = ref([]);
let wsId = null;

async function loadStats() {
  try {
    const data = await api.get('/api/dashboard/stats');
    stats.value = data || stats.value;
  } catch (err) {
    console.warn('[Dashboard] load stats failed:', err);
  }
}

async function loadRecentTasks() {
  try {
    const data = await api.get('/api/dashboard/recent-tasks');
    recentTasks.value = data?.items || [];
  } catch (err) {
    console.warn('[Dashboard] load recent tasks failed:', err);
  }
}

onMounted(async () => {
  await Promise.all([loadStats(), loadRecentTasks()]);
  // 订阅实时推送：扫描进度 / 新漏洞
  wsId = await api.wsOpen(undefined, (msg) => {
    if (msg.event === 'message' && msg.data?.type === 'stats') {
      stats.value = { ...stats.value, ...msg.data.payload };
    }
  });
});

onBeforeUnmount(() => {
  if (wsId) api.wsClose(wsId);
});
</script>

<template>
  <section class="dashboard">
    <h1>仪表盘</h1>
    <div class="dashboard__cards">
      <div class="dashboard__card">
        <span class="dashboard__card-label">资产总数</span>
        <span class="dashboard__card-value">{{ stats.assets }}</span>
      </div>
      <div class="dashboard__card">
        <span class="dashboard__card-label">扫描任务</span>
        <span class="dashboard__card-value">{{ stats.tasks }}</span>
      </div>
      <div class="dashboard__card">
        <span class="dashboard__card-label">漏洞总数</span>
        <span class="dashboard__card-value">{{ stats.vulns }}</span>
      </div>
      <div class="dashboard__card dashboard__card--alert">
        <span class="dashboard__card-label">高危漏洞</span>
        <span class="dashboard__card-value">{{ stats.criticalVulns }}</span>
      </div>
    </div>
    <div class="dashboard__recent">
      <h2>近期任务</h2>
      <ul>
        <li v-for="task in recentTasks" :key="task.id">{{ task.name }} - {{ task.status }}</li>
      </ul>
    </div>
  </section>
</template>

<style scoped>
.dashboard__cards {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 12px;
  margin: 16px 0;
}
.dashboard__card {
  background: #313244;
  border-radius: 8px;
  padding: 16px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.dashboard__card--alert {
  background: #45333a;
}
.dashboard__card-value {
  font-size: 28px;
  font-weight: 700;
  color: #89b4fa;
}
</style>
