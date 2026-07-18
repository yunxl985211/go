<!--
  GOSM 合规审计页。
  展示基线检测、合规统计、整改建议。
-->
<script setup>
import { ref, onMounted } from 'vue'
import { complianceApi } from '../api/compliance'
import ChartPanel from '../components/ChartPanel.vue'

const stats = ref({ totalItems: 0, passedItems: 0, failedItems: 0, skippedItems: 0, passRate: 0 })
const checkForm = ref({ host: '', baselineType: 'cis' })
const checkResult = ref(null)
const remediation = ref('')
const loading = ref(false)

const baselineTypes = [
  { value: 'cis', label: 'CIS 基线' },
  { value: 'iso27001', label: 'ISO 27001' },
  { value: 'level-protection', label: '等级保护' }
]

async function fetchStats() {
  const data = await complianceApi.getStats()
  if (data) stats.value = data
}

async function runCheck() {
  if (!checkForm.value.host) return
  loading.value = true
  const res = await complianceApi.runBaselineCheck(checkForm.value.host, checkForm.value.baselineType)
  checkResult.value = res
  loading.value = false
  await fetchStats()
}

async function fetchRemediation(itemID) {
  remediation.value = (await complianceApi.getRemediation(itemID)) || ''
}

onMounted(fetchStats)
</script>

<template>
  <div class="compliance-page">
    <div class="compliance-stats">
      <div class="stat-card">
        <div class="stat-value">{{ stats.totalItems }}</div>
        <div class="stat-label">检测项总数</div>
      </div>
      <div class="stat-card">
        <div class="stat-value" style="color: #a6e3a1">{{ stats.passedItems }}</div>
        <div class="stat-label">通过项</div>
      </div>
      <div class="stat-card">
        <div class="stat-value" style="color: #f38ba8">{{ stats.failedItems }}</div>
        <div class="stat-label">不合规项</div>
      </div>
      <div class="stat-card">
        <div class="stat-value" style="color: #89b4fa">{{ (stats.passRate * 100).toFixed(1) }}%</div>
        <div class="stat-label">通过率</div>
      </div>
    </div>

    <div class="check-form">
      <h3 class="section-title">基线检测</h3>
      <div class="form-row">
        <input v-model="checkForm.host" placeholder="目标主机地址" class="form-input" />
        <select v-model="checkForm.baselineType" class="form-input">
          <option v-for="t in baselineTypes" :key="t.value" :value="t.value">{{ t.label }}</option>
        </select>
        <button class="btn-primary" :disabled="loading || !checkForm.host" @click="runCheck">开始检测</button>
      </div>
      <div v-if="checkResult" class="check-result">
        <pre>{{ JSON.stringify(checkResult, null, 2) }}</pre>
      </div>
    </div>

    <div class="chart-section">
      <h3 class="section-title">合规分布</h3>
      <ChartPanel chart-type="pie" :data="{ 通过: stats.passedItems, 不合规: stats.failedItems, 跳过: stats.skippedItems }" />
    </div>
  </div>
</template>

<style scoped>
.compliance-page {
  display: flex;
  flex-direction: column;
  gap: 20px;
}
.compliance-stats {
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
  font-size: 28px;
  font-weight: 700;
  color: #cdd6f4;
}
.stat-label {
  margin-top: 8px;
  color: #a6adc8;
  font-size: 13px;
}
.check-form,
.chart-section {
  background: #1e1e2e;
  border-radius: 8px;
  padding: 16px;
}
.section-title {
  color: #cdd6f4;
  font-size: 15px;
  margin: 0 0 16px;
}
.form-row {
  display: flex;
  gap: 8px;
}
.form-input {
  padding: 8px 12px;
  background: #181825;
  border: 1px solid #313244;
  border-radius: 4px;
  color: #cdd6f4;
}
.check-result {
  margin-top: 16px;
  background: #181825;
  padding: 12px;
  border-radius: 4px;
  color: #a6e3a1;
  overflow-x: auto;
}
</style>
