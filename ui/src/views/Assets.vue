<!--
  GOSM 资产管理页。
  展示资产树、资产列表、分组与标签管理。
-->
<script setup>
import { ref, onMounted } from 'vue'
import AssetTree from '../components/AssetTree.vue'
import { useAssetStore } from '../store/asset'

const assetStore = useAssetStore()
const keyword = ref('')
const selectedAsset = ref(null)

onMounted(() => {
  assetStore.fetchAssets()
  assetStore.fetchGroups()
})

function handleSearch() {
  assetStore.setFilter({ keyword: keyword.value })
}

function handleSelect(asset) {
  selectedAsset.value = asset
}
</script>

<template>
  <div class="assets-page">
    <div class="assets-toolbar">
      <input v-model="keyword" placeholder="搜索资产..." class="search-input" @keyup.enter="handleSearch" />
      <button class="btn-primary" @click="handleSearch">搜索</button>
      <button class="btn-default" @click="assetStore.fetchAssets">刷新</button>
    </div>

    <div class="assets-content">
      <div class="assets-tree-panel">
        <h3 class="panel-title">资产分组</h3>
        <AssetTree :assets="assetStore.assetList" @select="handleSelect" />
      </div>

      <div class="assets-list-panel">
        <h3 class="panel-title">资产列表（{{ assetStore.total }}）</h3>
        <div v-if="assetStore.loading" class="loading-text">加载中...</div>
        <table v-else class="data-table">
          <thead>
            <tr>
              <th>名称</th>
              <th>类型</th>
              <th>地址</th>
              <th>分组</th>
              <th>标签</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="asset in assetStore.assetList" :key="asset.id" @click="handleSelect(asset)">
              <td>{{ asset.name }}</td>
              <td>{{ asset.type }}</td>
              <td>{{ asset.address }}</td>
              <td>{{ asset.group || '-' }}</td>
              <td>{{ (asset.tags || []).join(', ') }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>

<style scoped>
.assets-page {
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.assets-toolbar {
  display: flex;
  gap: 8px;
}
.search-input {
  flex: 1;
  padding: 8px 12px;
  background: #1e1e2e;
  border: 1px solid #313244;
  border-radius: 4px;
  color: #cdd6f4;
}
.assets-content {
  display: grid;
  grid-template-columns: 280px 1fr;
  gap: 16px;
}
.assets-tree-panel,
.assets-list-panel {
  background: #1e1e2e;
  border-radius: 8px;
  padding: 16px;
}
.panel-title {
  color: #cdd6f4;
  font-size: 15px;
  margin: 0 0 12px;
}
</style>
