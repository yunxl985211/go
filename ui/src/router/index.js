// 路由配置：使用 hash 模式以兼容 Electron file:// 加载
import { createRouter, createWebHashHistory } from 'vue-router'

const routes = [
  { path: '/', redirect: '/dashboard' },
  {
    path: '/dashboard',
    name: 'dashboard',
    component: () => import('@/views/Dashboard.vue'),
    meta: { title: '仪表盘', icon: 'Odometer' }
  },
  {
    path: '/scan',
    name: 'scan',
    component: () => import('@/views/ScanTasks.vue'),
    meta: { title: '扫描任务', icon: 'Aim' }
  },
  {
    path: '/vuln',
    name: 'vuln',
    component: () => import('@/views/VulnResults.vue'),
    meta: { title: '漏洞结果', icon: 'Warning' }
  },
  {
    path: '/assets',
    name: 'assets',
    component: () => import('@/views/Assets.vue'),
    meta: { title: '资产管理', icon: 'Coin' }
  },
  {
    path: '/compliance',
    name: 'compliance',
    component: () => import('@/views/Compliance.vue'),
    meta: { title: '合规审计', icon: 'DocumentChecked' }
  },
  {
    path: '/reports',
    name: 'reports',
    component: () => import('@/views/Reports.vue'),
    meta: { title: '报告管理', icon: 'Files' }
  },
  {
    path: '/settings',
    name: 'settings',
    component: () => import('@/views/Settings.vue'),
    meta: { title: '系统设置', icon: 'Setting' }
  }
]

const router = createRouter({
  history: createWebHashHistory(),
  routes
})

// 路由前置守卫：同步页面标题
router.beforeEach((to, from, next) => {
  if (to.meta && to.meta.title) {
    document.title = `${to.meta.title} - Gosm`
  }
  next()
})

export default router
