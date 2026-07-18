<script setup>
/**
 * 扫描任务页面
 * 提供任务列表、新建任务、暂停/恢复/停止、实时进度展示。
 */
import { ref, onMounted, onBeforeUnmount } from 'vue';
import api from '../api';

const tasks = ref([]);
const progress = ref({});
let wsId = null;

async function loadTasks() {
  try {
    const data = await api.get('/api/scan/tasks');
    tasks.value = data?.items || [];
  } catch (err) {
    console.warn('[ScanTasks] load failed:', err);
  }
}

async function createTask(payload) {
  try {
    await api.post('/api/scan/tasks', payload);
    await loadTasks();
  } catch (err) {
    console.warn('[ScanTasks] create failed:', err);
  }
}

async function controlTask(id, action) {
  try {
    await api.post(`/api/scan/tasks/${id}/${action}`);
    await loadTasks();
  } catch (err) {
    console.warn('[ScanTasks] control failed:', err);
  }
}

onMounted(async () => {
  await loadTasks();
  wsId = await api.wsOpen(undefined, (msg) => {
    if (msg.event === 'message' && msg.data?.type === 'progress') {
      progress.value[msg.data.payload.taskId] = msg.data.payload;
    }
  });
});

onBeforeUnmount(() => {
  if (wsId) api.wsClose(wsId);
});
</script>

<template>
  <section class="scan-tasks">
    <h1>扫描任务</h1>
    <button @click="createTask({ template: 'quick_scan' })">新建快速扫描</button>
    <table class="scan-tasks__table">
      <thead>
        <tr>
          <th>任务名</th>
          <th>状态</th>
          <th>进度</th>
          <th>操作</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="task in tasks" :key="task.id">
          <td>{{ task.name }}</td>
          <td>{{ task.status }}</td>
          <td>{{ progress[task.id]?.percent ?? 0 }}%</td>
          <td>
            <button @click="controlTask(task.id, 'pause')">暂停</button>
            <button @click="controlTask(task.id, 'resume')">恢复</button>
            <button @click="controlTask(task.id, 'stop')">停止</button>
          </td>
        </tr>
      </tbody>
    </table>
  </section>
</template>

<style scoped>
.scan-tasks__table {
  width: 100%;
  margin-top: 16px;
  border-collapse: collapse;
  background: #313244;
}
.scan-tasks__table th,
.scan-tasks__table td {
  padding: 8px 12px;
  border-bottom: 1px solid #45475a;
  text-align: left;
}
</style>
