<!--
  GOSM 进度条组件。
  展示扫描进度、任务执行进度等。
-->
<script setup>
import { computed } from 'vue'

const props = defineProps({
  // 进度值 0.0 ~ 1.0
  value: {
    type: Number,
    default: 0
  },
  // 是否显示百分比文本
  showText: {
    type: Boolean,
    default: true
  },
  // 进度条高度
  height: {
    type: String,
    default: '8px'
  },
  // 颜色主题
  color: {
    type: String,
    default: '#89b4fa'
  }
})

const percentage = computed(() => Math.min(100, Math.max(0, props.value * 100)).toFixed(1))
const barWidth = computed(() => `${percentage.value}%`)
</script>

<template>
  <div class="progress-wrapper">
    <div class="progress-track" :style="{ height }">
      <div class="progress-fill" :style="{ width: barWidth, background: color }"></div>
    </div>
    <span v-if="showText" class="progress-text">{{ percentage }}%</span>
  </div>
</template>

<style scoped>
.progress-wrapper {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 120px;
}
.progress-track {
  flex: 1;
  background: #313244;
  border-radius: 4px;
  overflow: hidden;
}
.progress-fill {
  height: 100%;
  border-radius: 4px;
  transition: width 0.3s ease;
}
.progress-text {
  font-size: 12px;
  color: #a6adc8;
  white-space: nowrap;
  min-width: 48px;
  text-align: right;
}
</style>
