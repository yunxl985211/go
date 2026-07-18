/**
 * GOSM Vue 3 渲染进程入口
 * 初始化应用实例，挂载 Pinia 状态管理与 Vue Router，注入全局 API。
 */
import { createApp } from 'vue';
import { createPinia } from 'pinia';
import router from './router';
import store from './store';
import api from './api';
import App from './App.vue';

const app = createApp(App);

// 注入全局 API（封装 HTTP + WebSocket）
app.config.globalProperties.$api = api;

app.use(createPinia());
app.use(store);
app.use(router);

app.mount('#app');
