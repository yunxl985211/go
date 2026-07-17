<script setup>
// 合规审计页：展示 type=compliance 的扫描结果，按合规项分组
import { ref, reactive, computed, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import { listTasks, getResults } from '@/api/scan'
import { formatDateTime, truncate } from '@/utils/format'
import RiskTag from '@/components/RiskTag.vue'

const tasks = ref([])
const selectedTaskId = ref('')
const items = ref([])
const loading = ref(false)
const detail = ref(null)
const detailVisible = ref(false)

const filter = reactive({ risk: '', keyword: '' })

const filtered = computed(() => {
  return items.value.filter(r => {
    if (filter.risk && r.risk !== filter.risk) return false
    if (filter.keyword) {
      const k = filter.keyword.toLowerCase()
      if (!(`${r.name || ''} ${r.target || ''}`.toLowerCase().includes(k))) return false
    }
    return true
  })
})

// 合规统计
const passed = computed(() => items.value.filter(r => r.risk === 'info' || r.risk === 'low').length)
const failed = computed(() => items.value.filter(r => ['critical', 'high', 'medium'].includes(r.risk)).length)
const passRate = computed(() => {
  const total = items.value.length
  if (!total) return 0
  return Math.round((passed.value / total) * 100)
})

async function fetchTasks() {
  try {
    const res = await listTasks()
    tasks.value = (res.tasks || []).filter(t => t.kind === 'compliance' || (t.result_count || 0) > 0)
  } catch (e) {
    ElMessage.error(e.message || '任务列表加载失败')
  }
}

async function fetchItems() {
  loading.value = true
  try {
    // 汇总所有任务的 compliance 类型结果
    const list = []
    const targetTasks = selectedTaskId.value
      ? tasks.value.filter(t => t.id === selectedTaskId.value)
      : tasks.value
    for (const t of targetTasks) {
      try {
        const res = await getResults(t.id)
        for (const r of (res.results || [])) {
          if (r.type === 'compliance') {
            list.push({ ...r, task_name: t.name })
          }
        }
      } catch {
        /* 忽略 */
      }
    }
    items.value = list
  } finally {
    loading.value = false
  }
}

function showDetail(row) {
  detail.value = row
  detailVisible.value = true
}

onMounted(async () => {
  await fetchTasks()
  await fetchItems()
})
</script>

<template>
  <div>
    <div class="stat-grid">
      <div class="stat-card accent-success">
        <div class="stat-label">通过项</div>
        <div class="stat-value">{{ passed }}</div>
        <el-icon class="stat-icon"><CircleCheck /></el-icon>
      </div>
      <div class="stat-card accent-danger">
        <div class="stat-label">不合规项</div>
        <div class="stat-value">{{ failed }}</div>
        <el-icon class="stat-icon"><Warning /></el-icon>
      </div>
      <div class="stat-card accent-primary">
        <div class="stat-label">合规率</div>
        <div class="stat-value">{{ passRate }}%</div>
        <el-icon class="stat-icon"><Histogram /></el-icon>
      </div>
      <div class="stat-card">
        <div class="stat-label">总检查项</div>
        <div class="stat-value">{{ items.length }}</div>
        <el-icon class="stat-icon"><Document /></el-icon>
      </div>
    </div>

    <div class="panel">
      <div class="flex-between mb-12">
        <div class="flex gap-12" style="align-items:center">
          <span class="panel-title" style="margin:0"><el-icon><DocumentChecked /></el-icon>合规审计</span>
          <el-select v-model="selectedTaskId" placeholder="全部任务" clearable style="width:240px" @change="fetchItems">
            <el-option label="全部任务" value="" />
            <el-option v-for="t in tasks" :key="t.id" :label="t.name" :value="t.id" />
          </el-select>
        </div>
        <el-button text size="small" @click="fetchItems">
          <el-icon><Refresh /></el-icon>刷新
        </el-button>
      </div>

      <div class="flex gap-12 mb-12" style="align-items:center">
        <el-select v-model="filter.risk" placeholder="风险等级" clearable style="width:140px">
          <el-option label="严重" value="critical" />
          <el-option label="高危" value="high" />
          <el-option label="中危" value="medium" />
          <el-option label="低危" value="low" />
          <el-option label="信息" value="info" />
        </el-select>
        <el-input v-model="filter.keyword" placeholder="搜索合规项" clearable style="width:240px" />
        <span class="text-secondary" style="font-size:12px">共 {{ filtered.length }} 项</span>
      </div>

      <el-table :data="filtered" size="small" v-loading="loading" empty-text="暂无合规审计数据" max-height="560">
        <el-table-column label="风险" width="80">
          <template #default="{ row }"><RiskTag :risk="row.risk" /></template>
        </el-table-column>
        <el-table-column label="合规项" min-width="220">
          <template #default="{ row }">
            <span class="text-mono">{{ truncate(row.name, 60) }}</span>
          </template>
        </el-table-column>
        <el-table-column label="检查目标" min-width="160">
          <template #default="{ row }">
            <span class="text-mono">{{ row.target }}</span>
          </template>
        </el-table-column>
        <el-table-column label="模块" width="120" prop="module" />
        <el-table-column label="发现时间" width="160">
          <template #default="{ row }">{{ formatDateTime(row.found_at) }}</template>
        </el-table-column>
        <el-table-column label="操作" width="80" fixed="right">
          <template #default="{ row }">
            <el-button text type="primary" size="small" @click="showDetail(row)">详情</el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <el-drawer v-model="detailVisible" title="合规项详情" size="500px" direction="rtl">
      <template v-if="detail">
        <div class="flex gap-8 mb-12" style="align-items:center">
          <RiskTag :risk="detail.risk" />
          <span class="text-secondary">合规检查</span>
        </div>
        <h3 style="margin:8px 0 16px;word-break:break-all">{{ detail.name }}</h3>
        <el-descriptions :column="1" border size="small">
          <el-descriptions-item label="检查目标">{{ detail.target || '-' }}</el-descriptions-item>
          <el-descriptions-item label="模块">{{ detail.module || '-' }}</el-descriptions-item>
          <el-descriptions-item label="发现时间">{{ formatDateTime(detail.found_at) }}</el-descriptions-item>
        </el-descriptions>
        <div v-if="detail.evidence" class="mt-16">
          <div class="text-secondary mb-12 fw-600">证据</div>
          <pre class="detail-pre">{{ detail.evidence }}</pre>
        </div>
        <div v-if="detail.solution" class="mt-16">
          <div class="text-secondary mb-12 fw-600">整改建议</div>
          <div style="color:var(--gosm-text);line-height:1.7">{{ detail.solution }}</div>
        </div>
      </template>
    </el-drawer>
  </div>
</template>

<style scoped>
.detail-pre {
  background: #0a0d12;
  border: 1px solid var(--gosm-border);
  border-radius: 6px;
  padding: 10px 12px;
  color: #d4d8de;
  font-size: 12.5px;
  font-family: 'JetBrains Mono', Consolas, Monaco, monospace;
  white-space: pre-wrap;
  word-break: break-all;
  margin: 0;
  max-height: 240px;
  overflow: auto;
}
</style>
