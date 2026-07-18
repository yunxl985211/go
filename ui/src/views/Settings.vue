<!--
  GOSM 系统设置页。
  包含全局配置、插件管理、用户偏好、关于信息。
  同时作为 POC 管理与插件管理页的路由目标。
-->
<script setup>
import { ref, onMounted } from 'vue'
import { useConfigStore } from '../store/config'
import { useSystemStore } from '../store/system'

const configStore = useConfigStore()
const systemStore = useSystemStore()

const activeTab = ref('general')
const tabs = [
  { value: 'general', label: '通用配置' },
  { value: 'plugins', label: '插件管理' },
  { value: 'scan', label: '扫描参数' },
  { value: 'about', label: '关于' }
]

onMounted(() => {
  configStore.restoreUI()
  configStore.fetchGlobalConfig()
  systemStore.fetchPlugins()
})

async function saveConfig() {
  await configStore.updateGlobalConfig(configStore.globalConfig)
}

async function togglePlugin(plugin) {
  await systemStore.managePlugin(plugin.name, plugin.enabled ? 'disable' : 'enable')
}
</script>

<template>
  <div class="settings-page">
    <div class="tabs">
      <button
        v-for="tab in tabs"
        :key="tab.value"
        class="tab-item"
        :class="{ active: activeTab === tab.value }"
        @click="activeTab = tab.value"
      >
        {{ tab.label }}
      </button>
    </div>

    <div v-if="activeTab === 'general'" class="tab-content">
      <h3 class="section-title">界面偏好</h3>
      <div class="form-row">
        <label>主题</label>
        <select v-model="configStore.ui.theme" class="form-input" @change="configStore.persistUI()">
          <option value="dark">深色</option>
          <option value="light">浅色</option>
        </select>
      </div>
      <div class="form-row">
        <label>分页大小</label>
        <input v-model.number="configStore.ui.pageSize" type="number" class="form-input" @change="configStore.persistUI()" />
      </div>
      <div class="form-row">
        <label>自动刷新</label>
        <input v-model="configStore.ui.autoRefresh" type="checkbox" @change="configStore.persistUI()" />
      </div>
    </div>

    <div v-if="activeTab === 'plugins'" class="tab-content">
      <h3 class="section-title">插件列表（{{ systemStore.plugins.length }}）</h3>
      <div v-for="plugin in systemStore.plugins" :key="plugin.name" class="plugin-row">
        <div class="plugin-info">
          <span class="plugin-name">{{ plugin.name }}</span>
          <span class="plugin-version">v{{ plugin.version }}</span>
          <span class="plugin-type">{{ plugin.type }}</span>
        </div>
        <p class="plugin-desc">{{ plugin.description }}</p>
        <button class="btn-small" @click="togglePlugin(plugin)">
          {{ plugin.enabled ? '禁用' : '启用' }}
        </button>
      </div>
    </div>

    <div v-if="activeTab === 'scan'" class="tab-content">
      <h3 class="section-title">扫描默认参数</h3>
      <div class="form-row">
        <label>默认模板</label>
        <select v-model="configStore.scanDefaults.template" class="form-input">
          <option value="quick_scan">快速扫描</option>
          <option value="full_scan">全面扫描</option>
          <option value="web_deep">Web 深度</option>
        </select>
      </div>
      <div class="form-row">
        <label>并发数</label>
        <input v-model.number="configStore.scanDefaults.concurrency" type="number" class="form-input" />
      </div>
      <div class="form-row">
        <label>超时(秒)</label>
        <input v-model.number="configStore.scanDefaults.timeout" type="number" class="form-input" />
      </div>
      <button class="btn-primary" @click="saveConfig">保存配置</button>
    </div>

    <div v-if="activeTab === 'about'" class="tab-content">
      <h3 class="section-title">关于 GOSM</h3>
      <p class="about-text">GOSM - Go Security Scanner</p>
      <p class="about-text">版本：{{ systemStore.version.app }}</p>
      <p class="about-text">Go 安全扫描器，集成资产发现、漏洞扫描、合规审计与报告生成。</p>
    </div>
  </div>
</template>

<style scoped>
.settings-page {
  background: #1e1e2e;
  border-radius: 8px;
  padding: 16px;
}
.tabs {
  display: flex;
  gap: 4px;
  border-bottom: 1px solid #313244;
  margin-bottom: 20px;
}
.tab-item {
  padding: 8px 16px;
  background: transparent;
  border: none;
  color: #a6adc8;
  cursor: pointer;
  border-bottom: 2px solid transparent;
}
.tab-item.active {
  color: #89b4fa;
  border-bottom-color: #89b4fa;
}
.tab-content {
  min-height: 300px;
}
.section-title {
  color: #cdd6f4;
  font-size: 15px;
  margin: 0 0 16px;
}
.form-row {
  display: flex;
  align-items: center;
  margin-bottom: 12px;
}
.form-row label {
  width: 100px;
  color: #a6adc8;
}
.form-input {
  padding: 8px 12px;
  background: #181825;
  border: 1px solid #313244;
  border-radius: 4px;
  color: #cdd6f4;
}
.plugin-row {
  padding: 12px;
  border-bottom: 1px solid #313244;
}
.plugin-info {
  display: flex;
  gap: 12px;
  align-items: center;
}
.plugin-name {
  color: #cdd6f4;
  font-weight: 600;
}
.plugin-version {
  color: #a6e3a1;
  font-size: 12px;
}
.plugin-type {
  color: #89b4fa;
  font-size: 12px;
}
.plugin-desc {
  color: #6c7086;
  font-size: 13px;
  margin: 4px 0;
}
.about-text {
  color: #cdd6f4;
  line-height: 1.8;
}
</style>
