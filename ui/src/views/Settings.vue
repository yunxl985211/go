<script setup>
// 系统设置页：展示后端完整配置（只读），并显示连接/环境信息
import { computed, onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { useSystemStore } from '@/store/system'
import { formatDateTime } from '@/utils/format'

const systemStore = useSystemStore()
const configJson = ref('')

// 模块列表（按后端 config 结构）
const modules = computed(() => {
  const cfg = systemStore.config || {}
  const labels = {
    http: 'HTTP 设置',
    scan: '扫描设置',
    discovery: '资产发现',
    waf: 'WAF 检测',
    proxy: '代理设置',
    web_vuln: 'Web 漏洞',
    brute: '暴力破解',
    database: '数据库',
    container: '容器',
    compliance: '合规扫描',
    api: 'API 设置',
    burp: 'Burp 联动',
    user: '用户设置'
  }
  return Object.keys(cfg).map(key => ({
    key,
    label: labels[key] || key,
    data: cfg[key]
  }))
})

// 是否在 Electron 环境
const isElectron = computed(() => typeof window !== 'undefined' && !!window.gosm)
const platform = computed(() => (isElectron.value ? window.gosm.platform : navigator.platform))
const backendAddr = computed(() => (isElectron.value ? window.gosm.getBackendAddr() : '127.0.0.1:17890'))

async function refresh() {
  try {
    await systemStore.fetchConfig()
    configJson.value = JSON.stringify(systemStore.config, null, 2)
    ElMessage.success('配置已刷新')
  } catch (e) {
    ElMessage.error(e.message || '配置加载失败')
  }
}

// 复制 JSON 配置
async function copyJson() {
  try {
    await navigator.clipboard.writeText(configJson.value)
    ElMessage.success('已复制到剪贴板')
  } catch {
    ElMessage.warning('复制失败，请手动选择')
  }
}

onMounted(async () => {
  try {
    await systemStore.fetchConfig()
    configJson.value = JSON.stringify(systemStore.config, null, 2)
  } catch {
    /* 忽略 */
  }
})
</script>

<template>
  <div>
    <!-- 环境信息 -->
    <div class="panel">
      <div class="panel-title flex-between">
        <span class="flex gap-8"><el-icon><Monitor /></el-icon>环境信息</span>
        <el-button text size="small" @click="systemStore.checkHealth()">
          <el-icon><Refresh /></el-icon>检查连接
        </el-button>
      </div>
      <el-descriptions :column="2" border size="small">
        <el-descriptions-item label="运行环境">{{ isElectron ? 'Electron 桌面端' : '浏览器' }}</el-descriptions-item>
        <el-descriptions-item label="操作系统">{{ platform }}</el-descriptions-item>
        <el-descriptions-item label="后端地址">{{ backendAddr }}</el-descriptions-item>
        <el-descriptions-item label="后端状态">
          <span :class="systemStore.backendOnline ? 'risk-low' : 'risk-critical'">
            {{ systemStore.backendOnline ? '在线' : '离线' }}
          </span>
        </el-descriptions-item>
        <el-descriptions-item label="WebSocket">
          <span :class="systemStore.wsConnected ? 'risk-low' : 'risk-critical'">
            {{ systemStore.wsConnected ? '已连接' : '未连接' }}
          </span>
        </el-descriptions-item>
        <el-descriptions-item label="版本">Gosm UI v0.1.0</el-descriptions-item>
      </el-descriptions>
    </div>

    <!-- 配置模块 -->
    <div class="panel">
      <div class="panel-title flex-between">
        <span class="flex gap-8"><el-icon><Setting /></el-icon>后端配置（只读）</span>
        <div class="flex gap-8">
          <el-button text size="small" @click="copyJson">复制 JSON</el-button>
          <el-button text size="small" @click="refresh">刷新</el-button>
        </div>
      </div>

      <el-collapse v-if="modules.length">
        <el-collapse-item v-for="m in modules" :key="m.key" :title="`${m.label}（${m.key}）`" :name="m.key">
          <el-descriptions :column="2" border size="small">
            <el-descriptions-item
              v-for="(val, k) in (m.data || {})"
              :key="k"
              :label="String(k)"
            >
              <span class="text-mono" v-if="typeof val === 'object'">{{ JSON.stringify(val) }}</span>
              <span v-else-if="typeof val === 'boolean'">
                <el-tag :type="val ? 'success' : 'info'" size="small" effect="dark">
                  {{ val ? '开启' : '关闭' }}
                </el-tag>
              </span>
              <span class="text-mono" v-else>{{ val }}</span>
            </el-descriptions-item>
          </el-descriptions>
        </el-collapse-item>
      </el-collapse>

      <div v-else class="empty-tip">
        暂无配置数据，请确认后端服务已启动
      </div>
    </div>

    <!-- 原始 JSON -->
    <div class="panel">
      <div class="panel-title"><el-icon><Document /></el-icon>原始配置 JSON</div>
      <pre class="config-pre">{{ configJson || '{}' }}</pre>
    </div>
  </div>
</template>

<style scoped>
.config-pre {
  background: #0a0d12;
  border: 1px solid var(--gosm-border);
  border-radius: 6px;
  padding: 12px 14px;
  color: #d4d8de;
  font-size: 12.5px;
  font-family: 'JetBrains Mono', Consolas, Monaco, monospace;
  white-space: pre-wrap;
  word-break: break-all;
  margin: 0;
  max-height: 400px;
  overflow: auto;
}
</style>
