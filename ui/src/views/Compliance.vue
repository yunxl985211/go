<script setup>
/**
 * 合规审计页面
 * 提供基线选择（CIS Linux / Level2 Windows）、扫描执行、不合规项明细。
 */
import { ref, onMounted } from 'vue';
import api from '../api';

const baselines = ref([]);
const currentBaseline = ref('');
const result = ref(null);

async function loadBaselines() {
  try {
    const data = await api.get('/api/compliance/baselines');
    baselines.value = data?.items || [];
    if (baselines.value.length) currentBaseline.value = baselines.value[0].id;
  } catch (err) {
    console.warn('[Compliance] load baselines failed:', err);
  }
}

async function runAudit() {
  try {
    result.value = await api.post('/api/compliance/audit', { baseline: currentBaseline.value });
  } catch (err) {
    console.warn('[Compliance] audit failed:', err);
  }
}

onMounted(loadBaselines);
</script>

<template>
  <section class="compliance">
    <h1>合规审计</h1>
    <div class="compliance__controls">
      <select v-model="currentBaseline">
        <option v-for="b in baselines" :key="b.id" :value="b.id">{{ b.name }}</option>
      </select>
      <button @click="runAudit">执行基线检查</button>
    </div>
    <div v-if="result" class="compliance__result">
      <p>通过: {{ result.passed }} / 失败: {{ result.failed }} / 总计: {{ result.total }}</p>
      <ul>
        <li v-for="rule in result.rules" :key="rule.id">
          <span :class="rule.passed ? 'pass' : 'fail'">{{ rule.passed ? '✓' : '✗' }}</span>
          {{ rule.name }}
        </li>
      </ul>
    </div>
  </section>
</template>

<style scoped>
.compliance__controls {
  display: flex;
  gap: 12px;
  margin: 16px 0;
}
.compliance__result {
  background: #313244;
  border-radius: 8px;
  padding: 16px;
}
.pass { color: #a6e3a1; }
.fail { color: #f38ba8; }
</style>
