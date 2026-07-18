<script setup>
/**
 * 资产管理页面
 * 提供资产树、资产详情、批量导入与编辑能力。
 */
import { ref, onMounted } from 'vue';
import api from '../api';

const tree = ref(null);
const selectedAsset = ref(null);

async function loadTree() {
  try {
    tree.value = await api.get('/api/assets/tree');
  } catch (err) {
    console.warn('[Assets] load tree failed:', err);
  }
}

async function selectAsset(id) {
  try {
    selectedAsset.value = await api.get(`/api/assets/${id}`);
  } catch (err) {
    console.warn('[Assets] load detail failed:', err);
  }
}

onMounted(loadTree);
</script>

<template>
  <section class="assets">
    <h1>资产管理</h1>
    <div class="assets__layout">
      <aside class="assets__tree">
        <h2>资产树</h2>
        <!-- TODO: 接入资产树组件渲染 tree -->
        <pre>{{ tree }}</pre>
      </aside>
      <article class="assets__detail">
        <h2>资产详情</h2>
        <pre>{{ selectedAsset }}</pre>
      </article>
    </div>
  </section>
</template>

<style scoped>
.assets__layout {
  display: grid;
  grid-template-columns: 320px 1fr;
  gap: 16px;
}
.assets__tree,
.assets__detail {
  background: #313244;
  border-radius: 8px;
  padding: 16px;
  min-height: 400px;
}
</style>
