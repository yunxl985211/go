/**
 * GOSM Pinia 状态管理入口
 * 集中维护全局状态：当前用户、扫描任务、漏洞列表、资产树、通知中心等。
 */
import { defineStore } from 'pinia';

/**
 * 应用级全局状态 store。
 */
export const useAppStore = defineStore('app', {
  state: () => ({
    // 后端连通性
    backendOnline: false,
    // 当前用户信息
    user: null,
    // 通知中心
    notifications: [],
    // 主题：dark / light
    theme: 'dark',
  }),
  actions: {
    setBackendOnline(online) {
      this.backendOnline = online;
    },
    setUser(user) {
      this.user = user;
    },
    pushNotification(item) {
      this.notifications.unshift({ id: Date.now(), ...item });
      if (this.notifications.length > 100) this.notifications.pop();
    },
    setTheme(theme) {
      this.theme = theme;
    },
  },
});

export default useAppStore;
