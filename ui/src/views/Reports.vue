<script setup>
// 报告管理页：基于扫描任务与结果生成可导出的报告摘要
import { ref, computed, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import { listTasks, getResults } from '@/api/scan'
import { useSystemStore } from '@/store/system'
import { formatDateTime, formatDuration } from '@/utils/format'
import StateTag from '@/components/StateTag.vue'

const systemStore = useSystemStore()
const tasks = ref([])
const loading = ref(false)
const generating = ref(false)
const reportTask = ref(null)
const reportVisible = ref(false)

// 报告内容
const reportData = ref(null)

// 选中导出的任务
const selectedIds = ref([])

const finishedTasks = computed(() => tasks.value.filter(t => ['completed', 'terminated', 'failed'].includes(t.state)))

async function fetchTasks() {
  loading.value = true
  try {
    const res = await listTasks()
    tasks.value = res.tasks || []
  } catch (e) {
    ElMessage.error(e.message || '任务列表加载失败')
  } finally {
    loading.value = false
  }
}

// 生成报告（汇总选中任务的结果）
async function generateReport(task) {
  generating.value = true
  reportTask.value = task
  reportVisible.value = true
  try {
    const res = await getResults(task.id)
    const results = res.results || []
    const stats = res.stats || {}
    const riskStats = {
      critical: stats.critical || 0,
      high: stats.high || 0,
      medium: stats.medium || 0,
      low: stats.low || 0,
      info: stats.info || 0
    }
    const typeStats = {}
    results.forEach(r => {
      typeStats[r.type] = (typeStats[r.type] || 0) + 1
    })
    reportData.value = {
      task,
      results,
      riskStats,
      typeStats,
      total: results.length,
      generatedAt: new Date().toISOString()
    }
  } catch (e) {
    ElMessage.error(e.message || '报告生成失败')
  } finally {
    generating.value = false
  }
}

// 导出 Markdown 报告
function exportMarkdown() {
  if (!reportData.value) return
  const d = reportData.value
  let md = `# Gosm 扫描报告\n\n`
  md += `- 任务名称：${d.task.name}\n`
  md += `- 任务类型：${d.task.kind}\n`
  md += `- 任务状态：${d.task.state}\n`
  md += `- 创建时间：${formatDateTime(d.task.created_at)}\n`
  md += `- 耗时：${formatDuration(d.task.duration)}\n`
  md += `- 报告生成：${formatDateTime(d.generatedAt)}\n\n`
  md += `## 风险统计\n\n`
  md += `| 等级 | 数量 |\n| --- | --- |\n`
  md += `| 严重 | ${d.riskStats.critical} |\n`
  md += `| 高危 | ${d.riskStats.high} |\n`
  md += `| 中危 | ${d.riskStats.medium} |\n`
  md += `| 低危 | ${d.riskStats.low} |\n`
  md += `| 信息 | ${d.riskStats.info} |\n\n`
  md += `## 类型统计\n\n`
  Object.entries(d.typeStats).forEach(([k, v]) => {
    md += `- ${k}：${v}\n`
  })
  md += `\n## 结果明细\n\n`
  d.results.slice(0, 100).forEach((r, i) => {
    md += `### ${i + 1}. ${r.name || '-'} [${r.risk || 'info'}]\n`
    md += `- 目标：${r.target || '-'}${r.port ? ':' + r.port : ''}\n`
    md += `- 类型：${r.type || '-'}\n`
    if (r.cve) md += `- CVE：${r.cve}\n`
    if (r.evidence) md += `- 证据：\n\`\`\`\n${r.evidence}\n\`\`\`\n`
    if (r.solution) md += `- 修复建议：${r.solution}\n`
    md += `\n`
  })
  downloadFile(`${d.task.name}-报告.md`, md, 'text/markdown')
  ElMessage.success('报告已导出')
}

// 导出 JSON 报告
function exportJSON() {
  if (!reportData.value) return
  const content = JSON.stringify(reportData.value, null, 2)
  downloadFile(`${reportData.value.task.name}-报告.json`, content, 'application/json')
  ElMessage.success('JSON 已导出')
}

// 触发浏览器下载
function downloadFile(filename, content, mime) {
  const blob = new Blob([content], { type: mime + ';charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  URL.revokeObjectURL(url)
}

onMounted(fetchTasks)
</script>

<template>
  <div>
    <div class="panel">
      <div class="panel-title">
        <el-icon><Files /></el-icon>报告管理
      </div>
      <p class="text-secondary" style="margin:0 0 12px;font-size:13px">
        基于扫描任务与结果生成报告，支持导出为 Markdown / JSON 格式。
      </p>
      <el-table :data="finishedTasks" size="small" v-loading="loading" empty-text="暂无已完成任务">
        <el-table-column label="任务名称" min-width="160">
          <template #default="{ row }">
            <span class="text-mono">{{ row.name }}</span>
          </template>
        </el-table-column>
        <el-table-column label="类型" width="100" prop="kind" />
        <el-table-column label="状态" width="110">
          <template #default="{ row }"><StateTag :state="row.state" /></template>
        </el-table-column>
        <el-table-column label="结果数" width="90">
          <template #default="{ row }">{{ row.result_count || 0 }}</template>
        </el-table-column>
        <el-table-column label="创建时间" width="160">
          <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
        </el-table-column>
        <el-table-column label="耗时" width="100">
          <template #default="{ row }">{{ formatDuration(row.duration) }}</template>
        </el-table-column>
        <el-table-column label="操作" width="140" fixed="right">
          <template #default="{ row }">
            <el-button text type="primary" size="small" :loading="generating" @click="generateReport(row)">生成报告</el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <!-- 报告抽屉 -->
    <el-drawer v-model="reportVisible" :title="`扫描报告 - ${reportTask?.name || ''}`" size="640px" direction="rtl">
      <template v-if="reportData">
        <div class="panel" style="margin-bottom:12px">
          <div class="panel-title"><el-icon><InfoFilled /></el-icon>任务信息</div>
          <el-descriptions :column="1" border size="small">
            <el-descriptions-item label="任务名称">{{ reportData.task.name }}</el-descriptions-item>
            <el-descriptions-item label="任务类型">{{ reportData.task.kind }}</el-descriptions-item>
            <el-descriptions-item label="任务状态">{{ reportData.task.state }}</el-descriptions-item>
            <el-descriptions-item label="创建时间">{{ formatDateTime(reportData.task.created_at) }}</el-descriptions-item>
            <el-descriptions-item label="耗时">{{ formatDuration(reportData.task.duration) }}</el-descriptions-item>
            <el-descriptions-item label="结果总数">{{ reportData.total }}</el-descriptions-item>
            <el-descriptions-item label="生成时间">{{ formatDateTime(reportData.generatedAt) }}</el-descriptions-item>
          </el-descriptions>
        </div>

        <div class="panel" style="margin-bottom:12px">
          <div class="panel-title"><el-icon><PieChart /></el-icon>风险统计</div>
          <div class="risk-legend">
            <span><span class="dot bg-critical"></span>严重：<b class="risk-critical">{{ reportData.riskStats.critical }}</b></span>
            <span><span class="dot bg-high"></span>高危：<b class="risk-high">{{ reportData.riskStats.high }}</b></span>
            <span><span class="dot bg-medium"></span>中危：<b class="risk-medium">{{ reportData.riskStats.medium }}</b></span>
            <span><span class="dot bg-low"></span>低危：<b class="risk-low">{{ reportData.riskStats.low }}</b></span>
            <span><span class="dot bg-info"></span>信息：<b class="risk-info">{{ reportData.riskStats.info }}</b></span>
          </div>
        </div>

        <div class="flex gap-12 mb-16">
          <el-button type="primary" @click="exportMarkdown">
            <el-icon><Download /></el-icon>导出 Markdown
          </el-button>
          <el-button @click="exportJSON">
            <el-icon><Download /></el-icon>导出 JSON
          </el-button>
        </div>

        <div class="panel">
          <div class="panel-title"><el-icon><List /></el-icon>结果概览（前 20 条）</div>
          <el-table :data="reportData.results.slice(0, 20)" size="small">
            <el-table-column label="名称" min-width="160" prop="name" />
            <el-table-column label="风险" width="80" prop="risk" />
            <el-table-column label="目标" min-width="140" prop="target" />
            <el-table-column label="类型" width="90" prop="type" />
          </el-table>
        </div>
      </template>
      <div v-else class="empty-tip">正在生成报告…</div>
    </el-drawer>
  </div>
</template>
