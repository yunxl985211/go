<script setup>
// 资产管理页：从扫描结果中聚合 type=asset/port/service 的资产数据
import { ref, reactive, computed, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import { listTasks, getResults } from '@/api/scan'
import { useAssetStore } from '@/store/asset'
import { formatDateTime } from '@/utils/format'
import RiskTag from '@/components/RiskTag.vue'

const assetStore = useAssetStore()

const tasks = ref([])
const selectedTaskId = ref('')
const loading = ref(false)

const filter = reactive({ keyword: '', service: '' })

// 所有任务汇总的资产（不限定单任务时）
const allAssets = ref([])

// 资产类型选项
const serviceOptions = computed(() => {
  const set = new Set(allAssets.value.map(a => a.service).filter(Boolean))
  return [{ label: '全部', value: '' }, ...[...set].map(s => ({ label: s, value: s }))]
})

const displayed = computed(() => {
  return allAssets.value.filter(a => {
    if (filter.keyword) {
      const k = filter.keyword.toLowerCase()
      const hay = `${a.target || ''} ${a.name || ''} ${a.service || ''} ${a.port || ''}`.toLowerCase()
      if (!hay.includes(k)) return false
    }
    if (filter.service && a.service !== filter.service) return false
    return true
  })
})

// 资产统计
const targetCount = computed(() => new Set(allAssets.value.map(a => a.target).filter(Boolean)).size)
const serviceCount = computed(() => new Set(allAssets.value.map(a => a.service).filter(Boolean)).size)
const portCount = computed(() => new Set(allAssets.value.map(a => a.port).filter(p => p)).size)

async function fetchTasks() {
  try {
    const res = await listTasks()
    tasks.value = (res.tasks || []).filter(t => (t.result_count || 0) > 0)
  } catch (e) {
    ElMessage.error(e.message || '任务列表加载失败')
  }
}

// 拉取所有已完成任务的资产结果汇总
async function fetchAllAssets() {
  loading.value = true
  try {
    const list = []
    for (const t of tasks.value) {
      try {
        const res = await getResults(t.id)
        for (const r of (res.results || [])) {
          if (['asset', 'port', 'service'].includes(r.type)) {
            list.push({ ...r, task_name: t.name })
          }
        }
      } catch {
        /* 忽略单个任务失败 */
      }
    }
    allAssets.value = list
    assetStore.setAssets(list)
  } finally {
    loading.value = false
  }
}

// 拉取单个任务资产
async function fetchTaskAssets() {
  if (!selectedTaskId.value) {
    return fetchAllAssets()
  }
  loading.value = true
  try {
    const res = await getResults(selectedTaskId.value)
    allAssets.value = (res.results || []).filter(r => ['asset', 'port', 'service'].includes(r.type))
    assetStore.setAssets(allAssets.value)
  } catch (e) {
    ElMessage.error(e.message || '资产加载失败')
  } finally {
    loading.value = false
  }
}

onMounted(async () => {
  await fetchTasks()
  await fetchAllAssets()
})
</script>

<template>
  <div>
    <!-- 资产统计卡片 -->
    <div class="stat-grid">
      <div class="stat-card accent-primary">
        <div class="stat-label">资产总数</div>
        <div class="stat-value">{{ allAssets.length }}</div>
        <el-icon class="stat-icon"><Coin /></el-icon>
      </div>
      <div class="stat-card accent-success">
        <div class="stat-label">独立主机</div>
        <div class="stat-value">{{ targetCount }}</div>
        <el-icon class="stat-icon"><Monitor /></el-icon>
      </div>
      <div class="stat-card accent-warning">
        <div class="stat-label">服务类型</div>
        <div class="stat-value">{{ serviceCount }}</div>
        <el-icon class="stat-icon"><Connection /></el-icon>
      </div>
      <div class="stat-card accent-danger">
        <div class="stat-label">开放端口</div>
        <div class="stat-value">{{ portCount }}</div>
        <el-icon class="stat-icon"><Operation /></el-icon>
      </div>
    </div>

    <div class="panel">
      <div class="flex-between mb-12">
        <div class="flex gap-12" style="align-items:center">
          <span class="panel-title" style="margin:0"><el-icon><Coin /></el-icon>资产管理</span>
          <el-select v-model="selectedTaskId" placeholder="全部任务" clearable style="width:240px" @change="fetchTaskAssets">
            <el-option label="全部任务" value="" />
            <el-option v-for="t in tasks" :key="t.id" :label="t.name" :value="t.id" />
          </el-select>
        </div>
        <el-button text size="small" @click="fetchAllAssets">
          <el-icon><Refresh /></el-icon>刷新
        </el-button>
      </div>

      <div class="flex gap-12 mb-12" style="align-items:center">
        <el-input v-model="filter.keyword" placeholder="搜索目标/名称/服务" clearable style="width:260px" />
        <el-select v-model="filter.service" placeholder="服务" clearable style="width:160px">
          <el-option v-for="o in serviceOptions" :key="o.value" :label="o.label" :value="o.value" />
        </el-select>
        <span class="text-secondary" style="font-size:12px">共 {{ displayed.length }} 条</span>
      </div>

      <el-table :data="displayed" size="small" v-loading="loading" empty-text="暂无资产数据" max-height="560">
        <el-table-column label="目标" min-width="160">
          <template #default="{ row }">
            <span class="text-mono">{{ row.target }}</span>
          </template>
        </el-table-column>
        <el-table-column label="端口" width="90">
          <template #default="{ row }">
            <span class="text-mono">{{ row.port || '-' }}</span>
          </template>
        </el-table-column>
        <el-table-column label="协议" width="90">
          <template #default="{ row }">{{ row.protocol || '-' }}</template>
        </el-table-column>
        <el-table-column label="服务" width="120">
          <template #default="{ row }">{{ row.service || '-' }}</template>
        </el-table-column>
        <el-table-column label="名称" min-width="160">
          <template #default="{ row }">{{ row.name || '-' }}</template>
        </el-table-column>
        <el-table-column label="风险" width="80">
          <template #default="{ row }"><RiskTag v-if="row.risk" :risk="row.risk" /><span v-else>-</span></template>
        </el-table-column>
        <el-table-column label="发现时间" width="160">
          <template #default="{ row }">{{ formatDateTime(row.found_at) }}</template>
        </el-table-column>
      </el-table>
    </div>
  </div>
</template>
