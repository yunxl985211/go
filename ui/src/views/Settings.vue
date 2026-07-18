<script setup>
/**
 * 系统设置页面
 * 提供后端连接、扫描引擎、字典管理、POC 仓库、主题与通知等全局配置。
 */
import { ref, onMounted } from 'vue';
import api from '../api';

const settings = ref({
  backendHost: '127.0.0.1',
  backendPort: 18966,
  concurrency: 50,
  timeout: 1800,
  theme: 'dark',
  notifyOnComplete: true,
  notifyOnCritical: true,
});

async function load() {
  try {
    const data = await api.get('/api/settings');
    if (data) settings.value = { ...settings.value, ...data };
  } catch (err) {
    console.warn('[Settings] load failed:', err);
  }
}

async function save() {
  try {
    await api.put('/api/settings', settings.value);
  } catch (err) {
    console.warn('[Settings] save failed:', err);
  }
}

onMounted(load);
</script>

<template>
  <section class="settings">
    <h1>系统设置</h1>
    <form class="settings__form" @submit.prevent="save">
      <label>
        后端地址
        <input v-model="settings.backendHost" />
      </label>
      <label>
        后端端口
        <input type="number" v-model.number="settings.backendPort" />
      </label>
      <label>
        默认并发
        <input type="number" v-model.number="settings.concurrency" />
      </label>
      <label>
        默认超时（秒）
        <input type="number" v-model.number="settings.timeout" />
      </label>
      <label>
        主题
        <select v-model="settings.theme">
          <option value="dark">深色</option>
          <option value="light">浅色</option>
        </select>
      </label>
      <label>
        <input type="checkbox" v-model="settings.notifyOnComplete" />
        扫描完成通知
      </label>
      <label>
        <input type="checkbox" v-model="settings.notifyOnCritical" />
        高危漏洞通知
      </label>
      <button type="submit">保存</button>
    </form>
  </section>
</template>

<style scoped>
.settings__form {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px;
  margin-top: 16px;
}
.settings__form label {
  display: flex;
  flex-direction: column;
  gap: 4px;
  background: #313244;
  padding: 12px;
  border-radius: 8px;
}
</style>
