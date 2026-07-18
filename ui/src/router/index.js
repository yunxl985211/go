/**
 * GOSM Vue Router 配置
 * 定义仪表盘、资产管理、扫描任务、漏洞结果、报告中心、合规审计、系统设置等路由。
 */
import { createRouter, createWebHashHistory } from 'vue-router';

const routes = [
  {
    path: '/',
    redirect: '/dashboard',
  },
  {
    path: '/dashboard',
    name: 'dashboard',
    component: () => import('../views/Dashboard.vue'),
    meta: { title: '仪表盘' },
  },
  {
    path: '/assets',
    name: 'assets',
    component: () => import('../views/Assets.vue'),
    meta: { title: '资产管理' },
  },
  {
    path: '/scan',
    name: 'scan-tasks',
    component: () => import('../views/ScanTasks.vue'),
    meta: { title: '扫描任务' },
  },
  {
    path: '/vulns',
    name: 'vuln-results',
    component: () => import('../views/VulnResults.vue'),
    meta: { title: '漏洞结果' },
  },
  {
    path: '/reports',
    name: 'reports',
    component: () => import('../views/Reports.vue'),
    meta: { title: '报告中心' },
  },
  {
    path: '/compliance',
    name: 'compliance',
    component: () => import('../views/Compliance.vue'),
    meta: { title: '合规审计' },
  },
  {
    path: '/settings',
    name: 'settings',
    component: () => import('../views/Settings.vue'),
    meta: { title: '系统设置' },
  },
];

const router = createRouter({
  history: createWebHashHistory(),
  routes,
});

router.afterEach((to) => {
  if (to.meta?.title) {
    document.title = `${to.meta.title} - GOSM`;
  }
});

export default router;
