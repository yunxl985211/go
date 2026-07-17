<script setup>
// 扫描任务页：创建任务表单 + 任务列表 + 实时进度 + 日志控制台
import { ref, reactive, computed, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import { useScanStore } from '@/store/scan'
import { formatDateTime, formatDuration } from '@/utils/format'
import StateTag from '@/components/StateTag.vue'
import ProgressBar from '@/components/ProgressBar.vue'
import LogConsole from '@/components/LogConsole.vue'

const router = useRouter()
const scanStore = useScanStore()

// ===== 创建任务表单 =====
const form = reactive({
  name: '',
  kind: 'discovery',
  targets: '',
  top_ports: 'top1000',
  concurrency: 50,
  timeout_sec: 10,
  service_fingerprint: true,
  os_fingerprint: false,
  ports: '',
  proxy: '',
  waf_bypass: false,
  modules: [],
  priority: 0
})

const kindOptions = [
  { label: '资产发现', value: 'discovery' },
  { label: '端口扫描', value: 'port' },
  { label: 'Web 漏洞', value: 'web_vuln' },
  { label: '敏感信息', value: 'sensitive' },
  { label: '暴力破解', value: 'brute' },
  { label: '合规扫描', value: 'compliance' }
]

const topPortOptions = [
  { label: 'Top 100', value: 'top100' },
  { label: 'Top 1000', value: 'top1000' },
  { label: 'Top 5000', value: 'top5000' },
  { label: '全端口', value: 'full' }
]

const creating = ref(false)

// 选中查看日志/详情的任务
const selectedTaskId = ref('')
const selectedTask = computed(() => scanStore.tasks.find(t => t.id === selectedTaskId.value) || null)

// 构造创建请求体
function buildPayload() {
  const targets = form.targets
    .split(/[\n,]/)
    .map(s => s.trim())
    .filter(Boolean)
  return {
    name: form.name || `扫描任务-${new Date().toLocaleString()}`,
    kind: form.kind,
    targets,
    priority: Number(form.priority) || 0,
    options: {
      top_ports: form.top_ports,
      concurrency: Number(form.concurrency) || 50,
      timeout_sec: Number(form.timeout_sec) || 10,
      service_fingerprint: !!form.service_fingerprint,
      os_fingerprint: !!form.os_fingerprint,
      ports: form.ports || '',
      proxy: form.proxy || '',
      waf_bypass: !!form.waf_bypass,
      modules: form.modules || []
    }
  }
}

// 提交创建
async function submitCreate() {
  if (!form.targets.trim()) {
    ElMessage.warning('请输入扫描目标')
    return
  }
  creating.value = true
  try {
    const res = await scanStore.createTask(buildPayload())
    ElMessage.success(`任务已创建：${res.task_id}`)
    // 重置目标与名称，保留其它选项
    form.name = ''
    form.targets = ''
    await scanStore.fetchTasks()
  } catch (e) {
    ElMessage.error(e.message || '创建失败')
  } finally {
    creating.value = false
  }
}

// 任务控制
async function controlTask(task, action) {
  const actionText = { pause: '暂停', resume: '继续', terminate: '终止' }[action]
  try {
    await ElMessageBox.confirm(`确认${actionText}任务「${task.name}」？`, '操作确认', {
      type: action === 'terminate' ? 'warning' : 'info'
    })
  } catch {
    return
  }
  try {
    await scanStore.controlTask(task.id, action)
    ElMessage.success(`${actionText}成功`)
  } catch (e) {
    ElMessage.error(e.message || `${actionText}失败`)
  }
}

// 根据状态判断可用控制操作
function canPause(state) { return state === 'running' }
function canResume(state) { return state === 'paused' }
function canTerminate(state) { return ['pending', 'running', 'paused'].includes(state) }

function viewResults(task) {
  router.push({ path: '/vuln', query: { task_id: task.id } })
}

function viewLogs(task) {
  selectedTaskId.value = task.id
}

function refresh() {
  scanStore.fetchTasks()
}

onMounted(() => {
  if (!scanStore.tasks.length) scanStore.fetchTasks()
})
</script>

<template>
  <div>
    <!-- 创建任务表单 -->
    <div class="panel">
      <div class="panel-title">
        <el-icon><Plus /></el-icon>创建扫描任务
      </div>
      <el-form :model="form" label-width="110px" label-position="right">
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item label="任务名称">
              <el-input v-model="form.name" placeholder="留空将自动生成" />
            </el-form-item>
          </el-col>
          <el-col :span="6">
            <el-form-item label="扫描类型">
              <el-select v-model="form.kind" style="width:100%">
                <el-option v-for="o in kindOptions" :key="o.value" :label="o.label" :value="o.value" />
              </el-select>
            </el-form-item>
          </el-col>
          <el-col :span="6">
            <el-form-item label="优先级">
              <el-input-number v-model="form.priority" :min="0" :max="10" style="width:100%" />
            </el-form-item>
          </el-col>
        </el-row>

        <el-form-item label="扫描目标">
          <el-input
            v-model="form.targets"
            type="textarea"
            :rows="3"
            placeholder="每行一个目标，支持 IP / CIDR / 域名 / URL，例如：&#10;192.168.1.0/24&#10;10.0.0.1&#10;https://example.com"
          />
        </el-form-item>

        <el-row :gutter="16">
          <el-col :span="6">
            <el-form-item label="Top 端口">
              <el-select v-model="form.top_ports" style="width:100%">
                <el-option v-for="o in topPortOptions" :key="o.value" :label="o.label" :value="o.value" />
              </el-select>
            </el-form-item>
          </el-col>
          <el-col :span="6">
            <el-form-item label="并发数">
              <el-input-number v-model="form.concurrency" :min="1" :max="1000" style="width:100%" />
            </el-form-item>
          </el-col>
          <el-col :span="6">
            <el-form-item label="超时(秒)">
              <el-input-number v-model="form.timeout_sec" :min="1" :max="120" style="width:100%" />
            </el-form-item>
          </el-col>
          <el-col :span="6">
            <el-form-item label="指定端口">
              <el-input v-model="form.ports" placeholder="如 80,443,8080" />
            </el-form-item>
          </el-col>
        </el-row>

        <el-row :gutter="16">
          <el-col :span="6">
            <el-form-item label="服务指纹">
              <el-switch v-model="form.service_fingerprint" />
            </el-form-item>
          </el-col>
          <el-col :span="6">
            <el-form-item label="OS 指纹">
              <el-switch v-model="form.os_fingerprint" />
            </el-form-item>
          </el-col>
          <el-col :span="6">
            <el-form-item label="WAF 绕过">
              <el-switch v-model="form.waf_bypass" />
            </el-form-item>
          </el-col>
          <el-col :span="6">
            <el-form-item label="代理">
              <el-input v-model="form.proxy" placeholder="如 socks5://127.0.0.1:1080" />
            </el-form-item>
          </el-col>
        </el-row>

        <el-form-item>
          <el-button type="primary" :loading="creating" @click="submitCreate">
            <el-icon><VideoPlay /></el-icon>开始扫描
          </el-button>
          <el-button @click="form.targets = ''; form.name = ''">重置</el-button>
        </el-form-item>
      </el-form>
    </div>

    <!-- 任务列表 -->
    <div class="panel">
      <div class="panel-title flex-between">
        <span class="flex gap-8"><el-icon><List /></el-icon>任务列表</span>
        <el-button text size="small" @click="refresh">
          <el-icon><Refresh /></el-icon>刷新
        </el-button>
      </div>
      <el-table :data="scanStore.tasks" size="small" v-loading="scanStore.loading" empty-text="暂无任务">
        <el-table-column label="任务名称" min-width="150">
          <template #default="{ row }">
            <span class="text-mono">{{ row.name }}</span>
          </template>
        </el-table-column>
        <el-table-column label="类型" width="90" prop="kind" />
        <el-table-column label="状态" width="100">
          <template #default="{ row }"><StateTag :state="row.state" /></template>
        </el-table-column>
        <el-table-column label="进度" min-width="170">
          <template #default="{ row }">
            <ProgressBar :percent="row.percent" :status="row.state" />
          </template>
        </el-table-column>
        <el-table-column label="目标数" width="80">
          <template #default="{ row }">{{ (row.targets || []).length }}</template>
        </el-table-column>
        <el-table-column label="结果数" width="80">
          <template #default="{ row }">
            <span class="text-mono">{{ row.result_count || 0 }}</span>
          </template>
        </el-table-column>
        <el-table-column label="创建时间" width="155">
          <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
        </el-table-column>
        <el-table-column label="耗时" width="90">
          <template #default="{ row }">{{ formatDuration(row.duration) }}</template>
        </el-table-column>
        <el-table-column label="操作" width="240" fixed="right">
          <template #default="{ row }">
            <el-button v-if="canPause(row.state)" text type="warning" size="small" @click="controlTask(row, 'pause')">暂停</el-button>
            <el-button v-if="canResume(row.state)" text type="success" size="small" @click="controlTask(row, 'resume')">继续</el-button>
            <el-button v-if="canTerminate(row.state)" text type="danger" size="small" @click="controlTask(row, 'terminate')">终止</el-button>
            <el-button text type="primary" size="small" @click="viewResults(row)">结果</el-button>
            <el-button text size="small" @click="viewLogs(row)">日志</el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <!-- 实时日志 -->
    <div class="panel" v-if="selectedTaskId">
      <div class="panel-title flex-between">
        <span class="flex gap-8">
          <el-icon><Monitor /></el-icon>任务日志
          <StateTag v-if="selectedTask" :state="selectedTask.state" />
        </span>
        <el-button text size="small" @click="selectedTaskId = ''">关闭</el-button>
      </div>
      <LogConsole :task-id="selectedTaskId" height="300px" />
    </div>
  </div>
</template>
