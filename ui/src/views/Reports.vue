<!--
  GOSM 报告中心页。
  展示报告生成、预览、多格式导出、模板管理。
-->
<script setup>
import { ref, onMounted } from 'vue'
import { reportApi } from '../api/report'

const templates = ref([])
const selectedTaskID = ref('')
const selectedFormat = ref('pdf')
const previewHTML = ref('')
const loading = ref(false)

const formats = [
  { value: 'pdf', label: 'PDF' },
  { value: 'html', label: 'HTML' },
  { value: 'docx', label: 'Word' },
  { value: 'xlsx', label: 'Excel' }
]

async function fetchTemplates() {
  templates.value = await reportApi.listTemplates()
}

async function handleGenerate() {
  if (!selectedTaskID.value) return
  loading.value = true
  await reportApi.generateAndDownload(selectedTaskID.value, selectedFormat.value, `gosm-report.${selectedFormat.value}`)
  loading.value = false
}

async function handlePreview() {
  if (!selectedTaskID.value) return
  loading.value = true
  const res = await reportApi.preview(selectedTaskID.value)
  const data = res && res.data
  if (data) {
    previewHTML.value = typeof data === 'string' ? data : window.atob(data.content || '')
  }
  loading.value = false
}

onMounted(fetchTemplates)
</script>

<template>
  <div class="reports-page">
    <div class="report-form">
      <h3 class="section-title">生成报告</h3>
      <div class="form-row">
        <label>任务 ID</label>
        <input v-model="selectedTaskID" placeholder="扫描任务 ID" class="form-input" />
      </div>
      <div class="form-row">
        <label>输出格式</label>
        <select v-model="selectedFormat" class="form-input">
          <option v-for="f in formats" :key="f.value" :value="f.value">{{ f.label }}</option>
        </select>
      </div>
      <div class="form-actions">
        <button class="btn-primary" :disabled="loading || !selectedTaskID" @click="handleGenerate">生成并下载</button>
        <button class="btn-default" :disabled="loading || !selectedTaskID" @click="handlePreview">在线预览</button>
      </div>
    </div>

    <div class="templates-section">
      <h3 class="section-title">报告模板（{{ templates.length }}）</h3>
      <div class="templates-grid">
        <div v-for="tpl in templates" :key="tpl.id" class="template-card">
          <div class="template-name">{{ tpl.name }}</div>
          <div class="template-meta">{{ tpl.format }} · {{ tpl.builtin ? '内置' : '自定义' }}</div>
          <div class="template-desc">{{ tpl.description }}</div>
        </div>
      </div>
    </div>

    <div v-if="previewHTML" class="preview-section">
      <h3 class="section-title">报告预览</h3>
      <iframe :srcdoc="previewHTML" class="preview-frame"></iframe>
    </div>
  </div>
</template>

<style scoped>
.reports-page {
  display: flex;
  flex-direction: column;
  gap: 20px;
}
.report-form,
.templates-section,
.preview-section {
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
  align-items: center;
  margin-bottom: 12px;
}
.form-row label {
  width: 80px;
  color: #a6adc8;
}
.form-input {
  flex: 1;
  padding: 8px 12px;
  background: #181825;
  border: 1px solid #313244;
  border-radius: 4px;
  color: #cdd6f4;
}
.templates-grid {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 12px;
}
.template-card {
  background: #181825;
  border-radius: 6px;
  padding: 12px;
}
.template-name {
  color: #89b4fa;
  font-weight: 600;
}
.template-meta {
  color: #a6adc8;
  font-size: 12px;
  margin: 4px 0;
}
.template-desc {
  color: #6c7086;
  font-size: 12px;
}
.preview-frame {
  width: 100%;
  height: 500px;
  border: 1px solid #313244;
  border-radius: 4px;
  background: #fff;
}
</style>
