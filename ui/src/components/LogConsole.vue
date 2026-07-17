<script setup>
// 实时日志控制台：按任务订阅 WebSocket 的 log 事件，支持日志级别着色与自动滚动
import { ref, watch, nextTick, onBeforeUnmount } from 'vue'
import ws from '@/api/ws'

const props = defineProps({
  taskId: { type: String, default: '' },
  // 最大保留日志条数
  maxLogs: { type: Number, default: 500 },
  height: { type: String, default: '320px' }
})

const logs = ref([])
const containerRef = ref(null)
const autoScroll = ref(true)
let unsub = null

// 日志级别 → 颜色
const levelColor = {
  debug: '#8b95a5',
  info: '#4a9eff',
  warn: '#faad14',
  error: '#ff4d4f'
}

function pushLog(log) {
  // 若指定了 taskId，仅接收该任务的日志
  if (props.taskId && log.task_id && log.task_id !== props.taskId) return
  logs.value.push(log)
  // 超出上限时裁剪头部
  if (logs.value.length > props.maxLogs) {
    logs.value.splice(0, logs.value.length - props.maxLogs)
  }
  if (autoScroll.value) {
    nextTick(scrollToBottom)
  }
}

function scrollToBottom() {
  if (containerRef.value) {
    containerRef.value.scrollTop = containerRef.value.scrollHeight
  }
}

function onScroll() {
  if (!containerRef.value) return
  const el = containerRef.value
  // 用户主动上滚则关闭自动滚动，滚到底部则恢复
  autoScroll.value = el.scrollHeight - el.scrollTop - el.clientHeight < 30
}

function clearLogs() {
  logs.value = []
}

// 订阅 WebSocket log 事件
function subscribe() {
  if (unsub) unsub()
  unsub = ws.on('log', pushLog)
}

subscribe()

// taskId 变化时清空日志重新接收
watch(() => props.taskId, () => {
  logs.value = []
})

onBeforeUnmount(() => {
  if (unsub) unsub()
})

defineExpose({ clearLogs, pushLog })
</script>

<template>
  <div class="log-console">
    <div class="log-header">
      <span class="log-title">
        <el-icon><Monitor /></el-icon>
        实时日志
        <span v-if="taskId" class="log-task">任务 #{{ taskId.slice(0, 8) }}</span>
      </span>
      <div class="log-actions">
        <span class="log-count">{{ logs.length }} 条</span>
        <el-button text size="small" @click="autoScroll = !autoScroll">
          {{ autoScroll ? '暂停滚动' : '自动滚动' }}
        </el-button>
        <el-button text size="small" @click="clearLogs">清空</el-button>
      </div>
    </div>
    <div ref="containerRef" class="log-body" :style="{ height }" @scroll="onScroll">
      <div v-if="!logs.length" class="log-empty">等待日志输出…</div>
      <div v-for="(log, i) in logs" :key="i" class="log-line">
        <span class="log-time">{{ log.time || '' }}</span>
        <span class="log-level" :style="{ color: levelColor[log.level] || '#8b95a5' }">
          [{{ (log.level || 'info').toUpperCase() }}]
        </span>
        <span class="log-msg">{{ log.message }}</span>
      </div>
    </div>
  </div>
</template>

<style scoped>
.log-console {
  background: #0a0d12;
  border: 1px solid var(--gosm-border);
  border-radius: 8px;
  overflow: hidden;
}
.log-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 8px 12px;
  background: var(--gosm-panel);
  border-bottom: 1px solid var(--gosm-border);
  font-size: 13px;
}
.log-title {
  display: flex;
  align-items: center;
  gap: 6px;
  color: var(--gosm-text);
  font-weight: 600;
}
.log-task {
  color: var(--gosm-text-secondary);
  font-weight: 400;
  font-size: 12px;
}
.log-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}
.log-count {
  color: var(--gosm-text-secondary);
  font-size: 12px;
}
.log-body {
  overflow-y: auto;
  padding: 8px 12px;
  font-family: 'JetBrains Mono', 'Fira Code', Consolas, Monaco, monospace;
  font-size: 12.5px;
  line-height: 1.7;
}
.log-empty {
  color: var(--gosm-text-secondary);
  text-align: center;
  padding: 30px 0;
}
.log-line {
  white-space: pre-wrap;
  word-break: break-all;
}
.log-time {
  color: #5a6473;
  margin-right: 8px;
}
.log-level {
  font-weight: 700;
  margin-right: 8px;
}
.log-msg {
  color: #d4d8de;
}
</style>
