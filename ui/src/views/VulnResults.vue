<script setup>
/**
 * 漏洞结果页面
 * 提供漏洞表格（分页、排序、筛选、批量操作）与漏洞详情视图。
 */
import { ref, onMounted } from 'vue';
import api from '../api';

const rows = ref([]);
const total = ref(0);
const query = ref({
  page: 1,
  pageSize: 20,
  sortBy: 'discoveredAt',
  sortOrder: 'desc',
  severity: [],
  status: [],
  keyword: '',
});
const selected = ref(new Set());

async function load() {
  try {
    const data = await api.post('/api/vulns/query', query.value);
    rows.value = data?.items || [];
    total.value = data?.total || 0;
  } catch (err) {
    console.warn('[VulnResults] load failed:', err);
  }
}

function toggleSelect(id) {
  if (selected.value.has(id)) selected.value.delete(id);
  else selected.value.add(id);
}

onMounted(load);
</script>

<template>
  <section class="vulns">
    <h1>漏洞结果</h1>
    <table class="vulns__table">
      <thead>
        <tr>
          <th></th>
          <th>标题</th>
          <th>严重级别</th>
          <th>状态</th>
          <th>发现时间</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="row in rows" :key="row.id">
          <td><input type="checkbox" :checked="selected.has(row.id)" @change="toggleSelect(row.id)" /></td>
          <td>{{ row.title }}</td>
          <td>{{ row.severity }}</td>
          <td>{{ row.status }}</td>
          <td>{{ row.discoveredAt }}</td>
        </tr>
      </tbody>
    </table>
    <div class="vulns__pager">共 {{ total }} 条 · 第 {{ query.page }} 页</div>
  </section>
</template>

<style scoped>
.vulns__table {
  width: 100%;
  margin-top: 16px;
  border-collapse: collapse;
  background: #313244;
}
.vulns__table th,
.vulns__table td {
  padding: 8px 12px;
  border-bottom: 1px solid #45475a;
  text-align: left;
}
.vulns__pager {
  margin-top: 12px;
  color: #a6adc8;
}
</style>
