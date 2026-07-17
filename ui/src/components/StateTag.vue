<script setup>
// 任务状态标签：根据 state 显示对应颜色
import { computed } from 'vue'
import { stateText } from '@/utils/format'

const props = defineProps({
  state: { type: String, default: 'pending' }
})

const colorMap = {
  pending: { bg: 'rgba(140,140,140,0.15)', color: '#8c8c8c', border: 'rgba(140,140,140,0.4)' },
  running: { bg: 'rgba(74,158,255,0.15)', color: '#4a9eff', border: 'rgba(74,158,255,0.4)' },
  paused: { bg: 'rgba(250,173,20,0.15)', color: '#faad14', border: 'rgba(250,173,20,0.4)' },
  completed: { bg: 'rgba(82,196,26,0.15)', color: '#52c41a', border: 'rgba(82,196,26,0.4)' },
  terminated: { bg: 'rgba(140,140,140,0.15)', color: '#8b95a5', border: 'rgba(140,140,140,0.4)' },
  failed: { bg: 'rgba(255,77,79,0.15)', color: '#ff4d4f', border: 'rgba(255,77,79,0.4)' }
}

const style = computed(() => colorMap[props.state] || colorMap.pending)
const text = computed(() => stateText(props.state))

// 运行中状态显示闪烁圆点
const showPulse = computed(() => props.state === 'running')
</script>

<template>
  <span class="state-tag" :style="{ background: style.bg, color: style.color, borderColor: style.border }">
    <span v-if="showPulse" class="pulse-dot" :style="{ background: style.color }"></span>
    {{ text }}
  </span>
</template>

<style scoped>
.state-tag {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 22px;
  padding: 0 8px;
  border-radius: 4px;
  font-size: 12px;
  font-weight: 600;
  border: 1px solid transparent;
  white-space: nowrap;
  line-height: 1;
}
.pulse-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  animation: gosm-pulse 1.2s ease-in-out infinite;
}
@keyframes gosm-pulse {
  0%, 100% { opacity: 1; }
  50% { opacity: 0.3; }
}
</style>
