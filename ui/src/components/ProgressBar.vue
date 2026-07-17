<script setup>
// 进度条组件：展示任务完成百分比
import { computed } from 'vue'

const props = defineProps({
  percent: { type: Number, default: 0 },
  // 进度条状态：running / paused / completed / failed
  status: { type: String, default: 'running' },
  showText: { type: Boolean, default: true },
  size: { type: String, default: 'normal' } // normal / small
})

const pct = computed(() => {
  const p = Number(props.percent) || 0
  return Math.max(0, Math.min(100, p))
})

// 根据状态决定进度条颜色
const barColor = computed(() => {
  if (props.status === 'completed') return 'var(--gosm-low)'
  if (props.status === 'paused') return 'var(--gosm-medium)'
  if (props.status === 'failed') return 'var(--gosm-critical)'
  return 'var(--gosm-primary)'
})
</script>

<template>
  <div class="progress-wrap" :class="{ small: size === 'small' }">
    <div class="progress-track">
      <div class="progress-fill" :style="{ width: pct + '%', background: barColor }"></div>
    </div>
    <span v-if="showText" class="progress-text">{{ Math.round(pct) }}%</span>
  </div>
</template>

<style scoped>
.progress-wrap {
  display: flex;
  align-items: center;
  gap: 8px;
  width: 100%;
}
.progress-track {
  flex: 1;
  height: 8px;
  background: var(--gosm-panel-2);
  border-radius: 4px;
  overflow: hidden;
}
.progress-wrap.small .progress-track {
  height: 6px;
}
.progress-fill {
  height: 100%;
  border-radius: 4px;
  transition: width 0.3s ease;
  min-width: 2px;
}
.progress-text {
  font-size: 12px;
  color: var(--gosm-text-secondary);
  min-width: 38px;
  text-align: right;
  font-variant-numeric: tabular-nums;
}
</style>
