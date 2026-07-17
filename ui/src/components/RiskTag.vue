<script setup>
// 风险等级标签：根据 risk 显示对应颜色的标签
import { computed } from 'vue'
import { riskText } from '@/utils/format'

const props = defineProps({
  risk: { type: String, default: 'info' }
})

const colorMap = {
  critical: { bg: 'rgba(255,77,79,0.15)', color: '#ff4d4f', border: 'rgba(255,77,79,0.4)' },
  high: { bg: 'rgba(255,122,69,0.15)', color: '#ff7a45', border: 'rgba(255,122,69,0.4)' },
  medium: { bg: 'rgba(250,173,20,0.15)', color: '#faad14', border: 'rgba(250,173,20,0.4)' },
  low: { bg: 'rgba(82,196,26,0.15)', color: '#52c41a', border: 'rgba(82,196,26,0.4)' },
  info: { bg: 'rgba(140,140,140,0.15)', color: '#8c8c8c', border: 'rgba(140,140,140,0.4)' }
}

const style = computed(() => colorMap[props.risk] || colorMap.info)
const text = computed(() => riskText(props.risk))
</script>

<template>
  <span class="risk-tag" :style="{ background: style.bg, color: style.color, borderColor: style.border }">
    {{ text }}
  </span>
</template>

<style scoped>
.risk-tag {
  display: inline-flex;
  align-items: center;
  height: 22px;
  padding: 0 8px;
  border-radius: 4px;
  font-size: 12px;
  font-weight: 600;
  border: 1px solid transparent;
  white-space: nowrap;
  line-height: 1;
}
</style>
