<!--
  GOSM 图表面板组件。
  封装柱状图、饼图、折线图渲染，骨架阶段仅展示占位区域。
-->
<script setup>
import { computed } from 'vue'

const props = defineProps({
  // 图表类型：bar / pie / line
  chartType: {
    type: String,
    default: 'bar'
  },
  // 图表数据
  data: {
    type: [Object, Array],
    default: () => ({})
  },
  // 图表高度
  height: {
    type: String,
    default: '240px'
  },
  // 图表标题
  title: {
    type: String,
    default: ''
  }
})

// 将数据转为可展示的条目列表
const entries = computed(() => {
  if (Array.isArray(props.data)) {
    return props.data.map((item, i) => ({ label: item.label || `项${i + 1}`, value: item.value || 0 }))
  }
  if (props.data && typeof props.data === 'object') {
    return Object.entries(props.data).map(([label, value]) => ({ label, value: Number(value) || 0 }))
  }
  return []
})

const maxValue = computed(() => Math.max(1, ...entries.value.map((e) => e.value)))

const typeLabel = computed(() => {
  const map = { bar: '柱状图', pie: '饼图', line: '折线图' }
  return map[props.chartType] || props.chartType
})
</script>

<template>
  <div class="chart-panel" :style="{ height }">
    <div class="chart-header">
      <span v-if="title" class="chart-title">{{ title }}</span>
      <span class="chart-type-badge">{{ typeLabel }}</span>
    </div>
    <div class="chart-body">
      <!-- 骨架占位：实际将接入 ECharts/Chart.js -->
      <div v-if="chartType === 'pie'" class="pie-placeholder">
        <div
          v-for="(entry, idx) in entries"
          :key="entry.label"
          class="pie-legend"
        >
          <span class="legend-dot" :style="{ background: `hsl(${idx * 60}, 70%, 60%)` }"></span>
          <span class="legend-label">{{ entry.label }}: {{ entry.value }}</span>
        </div>
      </div>
      <div v-else class="bar-placeholder">
        <div v-for="entry in entries" :key="entry.label" class="bar-item">
          <div
            class="bar-fill"
            :style="{ height: `${(entry.value / maxValue) * 100}%`, background: '#89b4fa' }"
          ></div>
          <span class="bar-label">{{ entry.label }}</span>
        </div>
      </div>
      <div v-if="!entries.length" class="chart-empty">暂无数据</div>
    </div>
  </div>
</template>

<style scoped>
.chart-panel {
  display: flex;
  flex-direction: column;
  background: #181825;
  border-radius: 6px;
  padding: 12px;
}
.chart-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 8px;
}
.chart-title {
  color: #cdd6f4;
  font-size: 13px;
}
.chart-type-badge {
  font-size: 11px;
  color: #6c7086;
  background: #313244;
  padding: 2px 8px;
  border-radius: 8px;
}
.chart-body {
  flex: 1;
  display: flex;
  align-items: flex-end;
  justify-content: center;
  position: relative;
}
.pie-placeholder {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  align-content: center;
  height: 100%;
}
.pie-legend {
  display: flex;
  align-items: center;
  gap: 6px;
  color: #cdd6f4;
  font-size: 12px;
}
.legend-dot {
  width: 10px;
  height: 10px;
  border-radius: 50%;
}
.bar-placeholder {
  display: flex;
  align-items: flex-end;
  gap: 16px;
  height: 80%;
  width: 100%;
}
.bar-item {
  flex: 1;
  display: flex;
  flex-direction: column;
  align-items: center;
  height: 100%;
  justify-content: flex-end;
}
.bar-fill {
  width: 60%;
  min-height: 4px;
  border-radius: 4px 4px 0 0;
}
.bar-label {
  margin-top: 6px;
  font-size: 11px;
  color: #a6adc8;
}
.chart-empty {
  color: #6c7086;
  font-size: 13px;
}
</style>
