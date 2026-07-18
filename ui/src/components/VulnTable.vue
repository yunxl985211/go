<!--
  GOSM 漏洞表格组件。
  支持分页、排序、筛选、批量操作。
-->
<script setup>
import { ref, computed } from 'vue'

const props = defineProps({
  // 表格数据
  rows: {
    type: Array,
    default: () => []
  },
  // 加载状态
  loading: {
    type: Boolean,
    default: false
  },
  // 每页数量
  pageSize: {
    type: Number,
    default: 20
  }
})

const emit = defineEmits(['view', 'update-status'])

const currentPage = ref(1)
const sortField = ref('foundAt')
const sortDesc = ref(true)
const selectedIds = ref(new Set())

// 排序后的数据
const sortedRows = computed(() => {
  const arr = [...props.rows]
  arr.sort((a, b) => {
    const av = a[sortField.value]
    const bv = b[sortField.value]
    if (av < bv) return sortDesc.value ? 1 : -1
    if (av > bv) return sortDesc.value ? -1 : 1
    return 0
  })
  return arr
})

// 总页数
const totalPages = computed(() => Math.max(1, Math.ceil(sortedRows.value.length / props.pageSize)))

// 当前页数据
const pagedRows = computed(() => {
  const start = (currentPage.value - 1) * props.pageSize
  return sortedRows.value.slice(start, start + props.pageSize)
})

const columns = [
  { field: 'title', label: '漏洞标题' },
  { field: 'severity', label: '级别' },
  { field: 'target', label: '目标' },
  { field: 'status', label: '状态' },
  { field: 'foundAt', label: '发现时间' }
]

const severityClass = (sev) => `sev-${sev}`

function handleSort(field) {
  if (sortField.value === field) {
    sortDesc.value = !sortDesc.value
  } else {
    sortField.value = field
    sortDesc.value = true
  }
}

function handlePage(delta) {
  const next = currentPage.value + delta
  if (next >= 1 && next <= totalPages.value) {
    currentPage.value = next
  }
}

function toggleSelect(id) {
  if (selectedIds.value.has(id)) {
    selectedIds.value.delete(id)
  } else {
    selectedIds.value.add(id)
  }
}

function formatTime(ts) {
  if (!ts) return '-'
  return new Date(ts).toLocaleString('zh-CN')
}
</script>

<template>
  <div class="vuln-table">
    <div v-if="loading" class="loading">加载中...</div>
    <table v-else class="table">
      <thead>
        <tr>
          <th class="col-check">
            <input type="checkbox" />
          </th>
          <th v-for="col in columns" :key="col.field" @click="handleSort(col.field)">
            {{ col.label }}
            <span v-if="sortField === col.field" class="sort-icon">{{ sortDesc ? '▼' : '▲' }}</span>
          </th>
          <th>操作</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="row in pagedRows" :key="row.id">
          <td><input type="checkbox" :checked="selectedIds.has(row.id)" @change="toggleSelect(row.id)" /></td>
          <td>{{ row.title }}</td>
          <td><span class="severity-badge" :class="severityClass(row.severity)">{{ row.severity }}</span></td>
          <td>{{ row.target }}</td>
          <td>{{ row.status }}</td>
          <td>{{ formatTime(row.foundAt) }}</td>
          <td>
            <button class="btn-link" @click="emit('view', row.id)">详情</button>
            <button class="btn-link" @click="emit('update-status', row.id, 'confirmed')">确认</button>
          </td>
        </tr>
        <tr v-if="!pagedRows.length">
          <td colspan="7" class="empty">暂无漏洞数据</td>
        </tr>
      </tbody>
    </table>

    <div class="pagination">
      <span class="page-info">第 {{ currentPage }} / {{ totalPages }} 页，共 {{ rows.length }} 条</span>
      <button class="btn-page" :disabled="currentPage <= 1" @click="handlePage(-1)">上一页</button>
      <button class="btn-page" :disabled="currentPage >= totalPages" @click="handlePage(1)">下一页</button>
    </div>
  </div>
</template>

<style scoped>
.vuln-table {
  background: #1e1e2e;
  border-radius: 8px;
  overflow: hidden;
}
.table {
  width: 100%;
  border-collapse: collapse;
}
.table th,
.table td {
  padding: 10px 12px;
  text-align: left;
  border-bottom: 1px solid #313244;
  color: #cdd6f4;
  font-size: 13px;
}
.table th {
  cursor: pointer;
  color: #a6adc8;
  background: #181825;
}
.col-check {
  width: 40px;
}
.severity-badge {
  padding: 2px 8px;
  border-radius: 10px;
  font-size: 11px;
}
.sev-high {
  background: #3a1e1e;
  color: #f38ba8;
}
.sev-medium {
  background: #3a2e1e;
  color: #fab387;
}
.sev-low {
  background: #1e2e3a;
  color: #89b4fa;
}
.sev-info {
  background: #1e2e22;
  color: #a6e3a1;
}
.btn-link {
  background: none;
  border: none;
  color: #89b4fa;
  cursor: pointer;
  margin-right: 8px;
}
.pagination {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 12px;
  color: #a6adc8;
}
.btn-page {
  padding: 4px 12px;
  background: #313244;
  border: none;
  border-radius: 4px;
  color: #cdd6f4;
  cursor: pointer;
}
.btn-page:disabled {
  opacity: 0.4;
  cursor: not-allowed;
}
.empty {
  text-align: center;
  color: #6c7086;
  padding: 30px;
}
</style>
