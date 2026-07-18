<!--
  GOSM 漏洞结果页。
  展示漏洞列表、筛选、详情、验证状态管理。
-->
<script setup>
import { ref, onMounted } from 'vue'
import VulnTable from '../components/VulnTable.vue'
import { request, unwrap } from '../api/index'

const vulns = ref([])
const loading = ref(false)
const filter = ref({ severity: '', status: '', keyword: '' })
const selectedVuln = ref(null)
const showDetail = ref(false)

const severityOptions = [
  { value: '', label: '全部级别' },
  { value: 'high', label: '高危' },
  { value: 'medium', label: '中危' },
  { value: 'low', label: '低危' },
  { value: 'info', label: '信息' }
]

const statusOptions = [
  { value: '', label: '全部状态' },
  { value: 'confirmed', label: '已确认' },
  { value: 'false_positive', label: '误报' },
  { value: 'pending', label: '待验证' }
]

async function fetchVulns() {
  loading.value = true
  const res = await request('vuln', 'list', filter.value)
  const data = unwrap(res)
  vulns.value = data || []
  loading.value = false
}

async function viewDetail(id) {
  const res = await request('vuln', 'detail', { id })
  selectedVuln.value = unwrap(res)
  showDetail.value = true
}

async function updateStatus(id, status) {
  await request('vuln', 'updateVerifyStatus', { id, status })
  await fetchVulns()
}

onMounted(fetchVulns)
</script>

<template>
  <div class="vulns-page">
    <div class="vulns-filter">
      <select v-model="filter.severity" class="filter-select">
        <option v-for="o in severityOptions" :key="o.value" :value="o.value">{{ o.label }}</option>
      </select>
      <select v-model="filter.status" class="filter-select">
        <option v-for="o in statusOptions" :key="o.value" :value="o.value">{{ o.label }}</option>
      </select>
      <input v-model="filter.keyword" placeholder="关键词" class="filter-input" @keyup.enter="fetchVulns" />
      <button class="btn-primary" @click="fetchVulns">查询</button>
    </div>

    <VulnTable :rows="vulns" :loading="loading" @view="viewDetail" @update-status="updateStatus" />

    <div v-if="showDetail && selectedVuln" class="vuln-detail-modal">
      <div class="modal-content">
        <h3>{{ selectedVuln.title }}</h3>
        <p><strong>级别：</strong>{{ selectedVuln.severity }}</p>
        <p><strong>目标：</strong>{{ selectedVuln.target }}</p>
        <p><strong>描述：</strong>{{ selectedVuln.description }}</p>
        <p><strong>修复建议：</strong>{{ selectedVuln.solution }}</p>
        <button class="btn-default" @click="showDetail = false">关闭</button>
      </div>
    </div>
  </div>
</template>

<style scoped>
.vulns-page {
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.vulns-filter {
  display: flex;
  gap: 8px;
}
.filter-select,
.filter-input {
  padding: 8px 12px;
  background: #1e1e2e;
  border: 1px solid #313244;
  border-radius: 4px;
  color: #cdd6f4;
}
.vuln-detail-modal {
  position: fixed;
  top: 0;
  left: 0;
  right: 0;
  bottom: 0;
  background: rgba(0, 0, 0, 0.6);
  display: flex;
  align-items: center;
  justify-content: center;
  z-index: 100;
}
.modal-content {
  background: #1e1e2e;
  border-radius: 8px;
  padding: 24px;
  max-width: 600px;
  color: #cdd6f4;
}
</style>
