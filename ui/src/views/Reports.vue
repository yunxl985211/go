<script setup>
/**
 * 报告中心页面
 * 提供报告模板选择、生成、历史报告列表与下载导出。
 */
import { ref, onMounted } from 'vue';
import api from '../api';

const reports = ref([]);
const templates = ref([]);

async function loadReports() {
  try {
    const data = await api.get('/api/reports');
    reports.value = data?.items || [];
  } catch (err) {
    console.warn('[Reports] load failed:', err);
  }
}

async function loadTemplates() {
  try {
    const data = await api.get('/api/reports/templates');
    templates.value = data?.items || [];
  } catch (err) {
    console.warn('[Reports] load templates failed:', err);
  }
}

async function generate(templateId) {
  try {
    await api.post('/api/reports/generate', { templateId });
    await loadReports();
  } catch (err) {
    console.warn('[Reports] generate failed:', err);
  }
}

onMounted(() => {
  loadReports();
  loadTemplates();
});
</script>

<template>
  <section class="reports">
    <h1>报告中心</h1>
    <div class="reports__templates">
      <h2>报告模板</h2>
      <ul>
        <li v-for="tpl in templates" :key="tpl.id">
          {{ tpl.name }}
          <button @click="generate(tpl.id)">生成</button>
        </li>
      </ul>
    </div>
    <div class="reports__history">
      <h2>历史报告</h2>
      <ul>
        <li v-for="r in reports" :key="r.id">{{ r.name }} - {{ r.createdAt }}</li>
      </ul>
    </div>
  </section>
</template>

<style scoped>
.reports__templates,
.reports__history {
  background: #313244;
  border-radius: 8px;
  padding: 16px;
  margin-top: 16px;
}
</style>
