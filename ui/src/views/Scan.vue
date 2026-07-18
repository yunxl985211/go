<!--
  GOSM 扫描任务页。
  展示扫描任务列表、新建任务表单、任务进度。
-->
<script setup>
import { onMounted, onUnmounted } from 'vue'
import { useScanStore } from '../store/scan'
import ProgressBar from '../components/ProgressBar.vue'
import StepBar from '../components/StepBar.vue'

const scanStore = useScanStore()
let progressTimer = null

onMounted(() => {
  scanStore.fetchTasks()
  progressTimer = setInterval(() => {
    for (const task of scanStore.taskList) {
      if (task.status === 'running') {
        scanStore.updateProgress(task.id, Math.random())
      }
    }
  }, 3000)
})

onUnmounted(() => {
  if (progressTimer) clearInterval(progressTimer)
})

function handleCreate() {
  scanStore.createTask()
}

const templates = [
  { value: 'quick_scan', label: '快速扫描' },
  { value: 'full_scan', label: '全面扫描' },
  { value: 'web_deep', label: 'Web 深度' }
]
</script>

<template>
  <div class="scan-page">
    <div class="scan-form">
      <h3 class="form-title">新建扫描任务</h3>
      <div class="form-row">
        <label>扫描目标</label>
        <input v-model="scanStore.createForm.target" placeholder="IP / 域名 / URL / CIDR" class="form-input" />
      </div>
      <div class="form-row">
        <label>扫描模板</label>
        <select v-model="scanStore.createForm.template" class="form-input">
          <option v-for="t in templates" :key="t.value" :value="t.value">{{ t.label }}</option>
        </select>
      </div>
      <div class="form-actions">
        <button class="btn-primary" @click="handleCreate">创建并启动</button>
      </div>
    </div>

    <div class="scan-list">
      <h3 class="form-title">任务列表（运行中 {{ scanStore.runningCount }}）</h3>
      <StepBar :steps="['创建', '探测', '扫描', '验证', '完成']" :current="2" />
      <table class="data-table">
        <thead>
          <tr>
            <th>任务 ID</th>
            <th>目标</th>
            <th>模板</th>
            <th>状态</th>
            <th>进度</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="task in scanStore.taskList" :key="task.id">
            <td>{{ task.id }}</td>
            <td>{{ task.target }}</td>
            <td>{{ task.template }}</td>
            <td>{{ task.status }}</td>
            <td>
              <ProgressBar :value="scanStore.progressMap[task.id] || 0" />
            </td>
            <td>
              <button v-if="task.status === 'running'" class="btn-small" @click="scanStore.pauseTask(task.id)">暂停</button>
              <button v-else class="btn-small" @click="scanStore.startTask(task.id)">启动</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>

<style scoped>
.scan-page {
  display: flex;
  flex-direction: column;
  gap: 20px;
}
.scan-form,
.scan-list {
  background: #1e1e2e;
  border-radius: 8px;
  padding: 16px;
}
.form-title {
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
.form-actions {
  margin-top: 12px;
}
</style>
