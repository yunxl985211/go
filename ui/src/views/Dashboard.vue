<script setup>
// 仪表盘：统计卡片 + 风险等级分布 + 最近任务
import { computed, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { useSystemStore } from '@/store/system'
import { useScanStore } from '@/store/scan'
import { formatDateTime, formatDuration } from '@/utils/format'
import RiskTag from '@/components/RiskTag.vue'
import StateTag from '@/components/StateTag.vue'
import ProgressBar from '@/components/ProgressBar.vue'

const router = useRouter()
const systemStore = useSystemStore()
const scanStore = useScanStore()

// 风险分布数据
const riskList = computed(() => {
  const byRisk = systemStore.stats.by_risk || {}
  return [
    { key: 'critical', label: '严重', value: byRisk.critical || 0 },
    { key: 'high', label: '高危', value: byRisk.high || 0 },
    { key: 'medium', label: '中危', value: byRisk.medium || 0 },
    { key: 'low', label: '低危', value: byRisk.low || 0 },
    { key: 'info', label: '信息', value: byRisk.info || 0 }
  ]
})

const riskTotal = computed(() => riskList.value.reduce((s, r) => s + r.value, 0))

const recentTasks = computed(() => {
  return [...scanStore.tasks]
    .sort((a, b) => new Date(b.created_at || 0) - new Date(a.created_at || 0))
    .slice(0, 6)
})

function refresh() {
  Promise.all([systemStore.fetchStats(), scanStore.fetchTasks()])
}

function viewResults(task) {
  router.push({ path: '/vuln', query: { task_id: task.id } })
}

onMounted(refresh)
</script>

<template>
  <div>
    <!-- 统计卡片 -->
    <div class="stat-grid">
      <div class="stat-card accent-primary">
        <div class="stat-label">任务总数</div>
        <div class="stat-value">{{ systemStore.stats.total_tasks ?? 0 }}</div>
        <el-icon class="stat-icon"><Files /></el-icon>
      </div>
      <div class="stat-card accent-warning">
        <div class="stat-label">运行中</div>
        <div class="stat-value">{{ systemStore.stats.running_tasks ?? 0 }}</div>
        <el-icon class="stat-icon"><Loading /></el-icon>
      </div>
      <div class="stat-card accent-success">
        <div class="stat-label">已完成</div>
        <div class="stat-value">{{ systemStore.stats.finished_tasks ?? 0 }}</div>
        <el-icon class="stat-icon"><CircleCheck /></el-icon>
      </div>
      <div class="stat-card accent-danger">
        <div class="stat-label">结果总数</div>
        <div class="stat-value">{{ systemStore.stats.total_results ?? 0 }}</div>
        <el-icon class="stat-icon"><Warning /></el-icon>
      </div>
    </div>

    <div class="dash-row">
      <!-- 风险分布 -->
      <div class="panel" style="flex:1">
        <div class="panel-title">
          <el-icon><PieChart /></el-icon>风险等级分布
        </div>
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
          </div>
        </template>
        <div v-else class="empty-tip">暂无结果数据</div>
      </div>

      <!-- 快捷操作 -->
      <div class="panel" style="width:240px">
        <div class="panel-title"><el-icon><Operation /></el-icon>快捷操作</div>
        <div class="quick-actions">
          <el-button type="primary" @click="router.push('/scan')">
            <el-icon><Plus /></el-icon>新建扫描
          </el-button>
          <el-button @click="router.push('/vuln')">
            <el-icon><Warning /></el-icon>查看漏洞
          </el-button>
          <el-button @click="router.push('/assets')">
            <el-icon><Coin /></el-icon>资产管理
          </el-button>
          <el-button @click="refresh">
            <el-icon><Refresh /></el-icon>刷新数据
          </el-button>
        </div>
      </div>
    </div>

    <!-- 最近任务 -->
    <div class="panel">
      <div class="panel-title">
        <el-icon><Clock /></el-icon>最近任务
      </div>
      <el-table :data="recentTasks" size="small" :empty-text="'暂无任务'">
        <el-table-column label="任务名称" min-width="160">
          <template #default="{ row }">
            <span class="text-mono">{{ row.name }}</span>
          </template>
        </el-table-column>
        <el-table-column label="类型" width="100" prop="kind" />
        <el-table-column label="状态" width="110">
          <template #default="{ row }">
            <StateTag :state="row.state" />
          </template>
        </el-table-column>
        <el-table-column label="进度" min-width="180">
          <template #default="{ row }">
            <ProgressBar :percent="row.percent" :status="row.state" />
          </template>
        </el-table-column>
        <el-table-column label="结果数" width="80">
          <template #default="{ row }">
            <span class="text-mono">{{ row.result_count || 0 }}</span>
          </template>
        </el-table-column>
        <el-table-column label="创建时间" width="160">
          <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
        </el-table-column>
        <el-table-column label="耗时" width="100">
          <template #default="{ row }">{{ formatDuration(row.duration) }}</template>
        </el-table-column>
        <el-table-column label="操作" width="100" fixed="right">
          <template #default="{ row }">
            <el-button text type="primary" size="small" @click="viewResults(row)">查看</el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>
  </div>
</template>

<style scoped>
.dash-row {
  display: flex;
  gap: 16px;
  margin-bottom: 16px;
}
.quick-actions {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.quick-actions .el-button {
  margin-left: 0 !important;
  justify-content: flex-start;
}
</style>
