<script setup>
// 漏洞结果页：按风险/类型/资产筛选 + 表格展示 + 详情抽屉
import { ref, reactive, computed, watch, onMounted } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage } from 'element-plus'
import { getResults, listTasks } from '@/api/scan'
import { formatDateTime, typeText, truncate } from '@/utils/format'
import RiskTag from '@/components/RiskTag.vue'

const route = useRoute()

// 任务选择
const tasks = ref([])
const selectedTaskId = ref(route.query.task_id || '')
const results = ref([])
const stats = ref({ critical: 0, high: 0, medium: 0, low: 0, info: 0 })
const loading = ref(false)

// 筛选条件
const filter = reactive({
  risk: '',
  type: '',
  keyword: ''
})

// 详情抽屉
const detailVisible = ref(false)
const detail = ref(null)

const riskOptions = [
  { label: '全部', value: '' },
  { label: '严重', value: 'critical' },
  { label: '高危', value: 'high' },
  { label: '中危', value: 'medium' },
  { label: '低危', value: 'low' },
  { label: '信息', value: 'info' }
]

const typeOptions = [
  { label: '全部', value: '' },
  { label: '漏洞', value: 'vuln' },
  { label: '资产', value: 'asset' },
  { label: '端口', value: 'port' },
  { label: '服务', value: 'service' },
  { label: '敏感信息', value: 'sensitive' },
  { label: '合规', value: 'compliance' }
]

// 过滤后的结果
const filteredResults = computed(() => {
  return results.value.filter(r => {
    if (filter.risk && r.risk !== filter.risk) return false
    if (filter.type && r.type !== filter.type) return false
    if (filter.keyword) {
      const k = filter.keyword.toLowerCase()
      const hay = `${r.name || ''} ${r.target || ''} ${r.cve || ''} ${r.service || ''}`.toLowerCase()
      if (!hay.includes(k)) return false
    }
    return true
  })
})

// 风险分布条数据
const riskList = computed(() => [
  { key: 'critical', label: '严重', value: stats.value.critical || 0 },
  { key: 'high', label: '高危', value: stats.value.high || 0 },
  { key: 'medium', label: '中危', value: stats.value.medium || 0 },
  { key: 'low', label: '低危', value: stats.value.low || 0 },
  { key: 'info', label: '信息', value: stats.value.info || 0 }
])
const riskTotal = computed(() => riskList.value.reduce((s, r) => s + r.value, 0))

// 拉取任务列表
async function fetchTasks() {
  try {
    const res = await listTasks()
    tasks.value = res.tasks || []
    // 默认选中第一个有结果的任务
    if (!selectedTaskId.value && tasks.value.length) {
      selectedTaskId.value = tasks.value[0].id
    }
  } catch (e) {
    ElMessage.error(e.message || '任务列表加载失败')
  }
}

// 拉取结果
async function fetchResults() {
  if (!selectedTaskId.value) {
    results.value = []
    stats.value = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
    return
  }
  loading.value = true
  try {
    const res = await getResults(selectedTaskId.value)
    results.value = res.results || []
    stats.value = res.stats || { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  } catch (e) {
    ElMessage.error(e.message || '结果加载失败')
  } finally {
    loading.value = false
  }
}

function showDetail(row) {
  detail.value = row
  detailVisible.value = true
}

watch(selectedTaskId, fetchResults)

onMounted(async () => {
  await fetchTasks()
  if (selectedTaskId.value) await fetchResults()
})
</script>

<template>
  <div>
    <!-- 顶部：任务选择 + 风险分布 -->
    <div class="panel">
      <div class="flex-between mb-12">
        <div class="flex gap-12" style="align-items:center">
          <span class="panel-title" style="margin:0">
            <el-icon><Warning /></el-icon>漏洞结果
          </span>
          <el-select v-model="selectedTaskId" placeholder="选择任务" style="width:280px" @change="fetchResults">
            <el-option v-for="t in tasks" :key="t.id" :label="t.name" :value="t.id" />
          </el-select>
        </div>
        <el-button text size="small" @click="fetchResults">
          <el-icon><Refresh /></el-icon>刷新
        </el-button>
      </div>

      <!-- 风险分布 -->
      <template v-if="riskTotal > 0">
        <div class="risk-bar">
          <div
            v-for="r in riskList"
            :key="r.key"
            class="seg"
            :class="'bg-' + r.key"
            :style="{ width: (r.value / riskTotal * 100) + '%' }"
          ></div>
        </div>
        <div class="risk-legend">
          <span v-for="r in riskList" :key="r.key">
            <span class="dot" :class="'bg-' + r.key"></span>
            {{ r.label }}：<b :class="'risk-' + r.key">{{ r.value }}</b>
          </span>
          <span>合计：<b>{{ riskTotal }}</b></span>
        </div>
      </template>
    </div>

    <!-- 筛选 + 表格 -->
    <div class="panel">
      <div class="flex gap-12 mb-12" style="flex-wrap:wrap;align-items:center">
        <el-select v-model="filter.risk" placeholder="风险等级" style="width:130px">
          <el-option v-for="o in riskOptions" :key="o.value" :label="o.label" :value="o.value" />
        </el-select>
        <el-select v-model="filter.type" placeholder="结果类型" style="width:130px">
          <el-option v-for="o in typeOptions" :key="o.value" :label="o.label" :value="o.value" />
        </el-select>
        <el-input v-model="filter.keyword" placeholder="搜索名称/目标/CVE" clearable style="width:240px" />
        <span class="text-secondary" style="font-size:12px">
          共 {{ filteredResults.length }} 条
        </span>
      </div>

      <el-table :data="filteredResults" size="small" v-loading="loading" empty-text="暂无结果" max-height="560">
        <el-table-column label="风险" width="80">
          <template #default="{ row }"><RiskTag :risk="row.risk" /></template>
        </el-table-column>
        <el-table-column label="类型" width="90">
          <template #default="{ row }">{{ typeText(row.type) }}</template>
        </el-table-column>
        <el-table-column label="名称" min-width="180">
          <template #default="{ row }">
            <span class="text-mono">{{ truncate(row.name, 50) }}</span>
          </template>
        </el-table-column>
        <el-table-column label="目标" min-width="160">
          <template #default="{ row }">
            <span class="text-mono">{{ row.target }}{{ row.port ? ':' + row.port : '' }}</span>
          </template>
        </el-table-column>
        <el-table-column label="服务" width="100" prop="service" />
        <el-table-column label="CVE" width="120">
          <template #default="{ row }">
            <span v-if="row.cve" class="text-mono risk-high">{{ row.cve }}</span>
            <span v-else>-</span>
          </template>
        </el-table-column>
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

    <!-- 详情抽屉 -->
    <el-drawer v-model="detailVisible" title="结果详情" size="520px" direction="rtl">
      <template v-if="detail">
        <div class="detail-section">
          <div class="flex gap-8 mb-12" style="align-items:center">
            <RiskTag :risk="detail.risk" />
            <span class="text-secondary">{{ typeText(detail.type) }}</span>
          </div>
          <h3 class="detail-name">{{ detail.name }}</h3>
        </div>

        <el-descriptions :column="1" border size="small" class="mb-16">
          <el-descriptions-item label="目标">{{ detail.target || '-' }}</el-descriptions-item>
          <el-descriptions-item label="端口">{{ detail.port || '-' }}</el-descriptions-item>
          <el-descriptions-item label="协议">{{ detail.protocol || '-' }}</el-descriptions-item>
          <el-descriptions-item label="服务">{{ detail.service || '-' }}</el-descriptions-item>
          <el-descriptions-item label="CVE">{{ detail.cve || '-' }}</el-descriptions-item>
          <el-descriptions-item label="模块">{{ detail.module || '-' }}</el-descriptions-item>
          <el-descriptions-item label="发现时间">{{ formatDateTime(detail.found_at) }}</el-descriptions-item>
          <el-descriptions-item label="标签">
            <el-tag v-for="t in (detail.tags || [])" :key="t" size="small" class="mr-4">{{ t }}</el-tag>
            <span v-if="!(detail.tags && detail.tags.length)">-</span>
          </el-descriptions-item>
        </el-descriptions>

        <div v-if="detail.evidence" class="detail-block">
          <div class="detail-label">证据</div>
          <pre class="detail-pre">{{ detail.evidence }}</pre>
        </div>

        <div v-if="detail.payload" class="detail-block">
          <div class="detail-label">Payload</div>
          <pre class="detail-pre">{{ detail.payload }}</pre>
        </div>

        <div v-if="detail.solution" class="detail-block">
          <div class="detail-label">修复建议</div>
          <div class="detail-text">{{ detail.solution }}</div>
        </div>
      </template>
    </el-drawer>
  </div>
</template>

<style scoped>
.detail-name {
  margin: 8px 0 16px;
  font-size: 16px;
  color: var(--gosm-text);
  word-break: break-all;
}
.detail-block {
  margin-bottom: 16px;
}
.detail-label {
  font-size: 13px;
  color: var(--gosm-text-secondary);
  margin-bottom: 8px;
  font-weight: 600;
}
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
.detail-text {
  color: var(--gosm-text);
  line-height: 1.7;
  font-size: 13px;
}
.mr-4 { margin-right: 4px; }
</style>
