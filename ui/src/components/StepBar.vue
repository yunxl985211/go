<!--
  GOSM 步骤条组件。
  展示多步骤流程进度，如扫描任务执行阶段。
-->
<script setup>
import { computed } from 'vue'

const props = defineProps({
  // 步骤列表
  steps: {
    type: Array,
    default: () => []
  },
  // 当前步骤索引（从 0 开始）
  current: {
    type: Number,
    default: 0
  },
  // 是否显示序号
  showIndex: {
    type: Boolean,
    default: true
  }
})

const stepState = computed(() =>
  props.steps.map((step, idx) => {
    let state = 'wait'
    if (idx < props.current) state = 'done'
    else if (idx === props.current) state = 'active'
    return { label: step, index: idx, state }
  })
)
</script>

<template>
  <div class="step-bar">
    <div
      v-for="step in stepState"
      :key="step.index"
      class="step-item"
      :class="`step--${step.state}`"
    >
      <div class="step-circle">
        <span v-if="step.state === 'done'">✓</span>
        <span v-else-if="showIndex">{{ step.index + 1 }}</span>
      </div>
      <span class="step-label">{{ step.label }}</span>
      <div v-if="step.index < steps.length - 1" class="step-line"></div>
    </div>
  </div>
</template>

<style scoped>
.step-bar {
  display: flex;
  align-items: center;
  padding: 12px 0;
}
.step-item {
  display: flex;
  align-items: center;
  flex: 1;
  position: relative;
}
.step-item:last-child {
  flex: 0;
}
.step-circle {
  width: 28px;
  height: 28px;
  border-radius: 50%;
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 13px;
  background: #313244;
  color: #6c7086;
  flex-shrink: 0;
}
.step-label {
  margin-left: 8px;
  font-size: 13px;
  color: #6c7086;
  white-space: nowrap;
}
.step-line {
  flex: 1;
  height: 2px;
  background: #313244;
  margin: 0 12px;
}
.step--done .step-circle {
  background: #a6e3a1;
  color: #1e1e2e;
}
.step--done .step-label {
  color: #a6e3a1;
}
.step--done .step-line {
  background: #a6e3a1;
}
.step--active .step-circle {
  background: #89b4fa;
  color: #1e1e2e;
}
.step--active .step-label {
  color: #89b4fa;
  font-weight: 600;
}
</style>
