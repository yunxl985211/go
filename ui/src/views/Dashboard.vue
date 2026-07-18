<!--
  GOSM 仪表盘页。
  展示扫描概览、漏洞分布、风险趋势等聚合统计信息。
-->
<script setup>
import { ref, onMounted, onUnmounted } from 'vue'
import ChartPanel from '../components/ChartPanel.vue'
import { request, unwrap } from '../api/index'

const overview = ref({ totalTasks: 0, totalAssets: 0, totalVulns: 0, highRiskVulns: 0, runningTasks: 0 })
const vulnDist = ref({ high: 0, medium: 0, low: 0, info: 0 })
const trendDays = ref(7)
const loading = ref(false)
let timer = null

async function fetchOverview() {
  loading.value = true
  const res = await request('dashboard', 'overview')
  const data = unwrap(res)
  if (data) overview.value = data
  loading.value = false
}

async function fetchVulnDist() {
  const res = await request('dashboard', 'vulnDistribution')
  const data = unwrap(res)
  if (data) vulnDist.value = data
}

async function fetchTrend() {
  const res = await request('dashboard', 'riskTrend', { days: trendDays.value })
  unwrap(res)
}

onMounted(() => {
  fetchOverview()
  fetchVulnDist()
  fetchTrend()
  timer = setInterval(fetchOverview, 10000)
})

onUnmounted(() => {
  if (timer) clearInterval(timer)
})

const statCards = [
  { key: 'totalTasks', label: '扫描任务', color: '#89b4fa' },
  { key: 'totalAssets', label: '资产总数', color: '#a6e3a1' },
  { key: 'totalVulns', label: '漏洞总数', color: '#f9e2af' },
  { key: 'highRiskVulns', label: '高危漏洞', color: '#f38ba8' }
]
</script>

<template>
  <div class="dashboard-page">
    <div class="stat-cards">
      <div v-for="card in statCards" :key="card.key" class="stat-card">
        <div class="stat-value" :style="{ color: card.color }">{{ overview[card.key] || 0 }}</div>
        <div class="stat-label">{{ card.label }}</div>
      </div>
    </div>

    <div class="chart-row">
      <div class="chart-box">
        <h3 class="box-title">漏洞分布</h3>
        <ChartPanel chart-type="pie" :data="vulnDist" />
      </div>
      <div class="chart-box">
        <h3 class="box-title">风险趋势（近 {{ trendDays }} 天）</h3>
        <ChartPanel chart-type="line" />
      </div>
    </div>
  </div>
</template>

<style scoped>
.dashboard-page {
  display: flex;
  flex-direction: column;
  gap: 20px;
}
.stat-cards {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 16px;
}
.stat-card {
  background: #1e1e2e;
  border-radius: 8px;
  padding: 20px;
  text-align: center;
}
.stat-value {
  font-size: 32px;
  font-weight: 700;
}
.stat-label {
  margin-top: 8px;
  color: #a6adc8;
  font-size: 14px;
}
.chart-row {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 16px;
}
.chart-box {
  background: #1e1e2e;
  border-radius: 8px;
  padding: 16px;
}
.box-title {
  color: #cdd6f4;
  font-size: 15px;
  margin: 0 0 12px;
}
</style>
