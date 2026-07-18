/**
 * GOSM 路由配置。
 *
 * 定义所有业务页面路由，使用 Vue Router 4。
 * 包含仪表盘、资产管理、扫描任务、漏洞结果、报告中心、合规审计、
 * POC 管理、插件管理、系统设置等 15+ 路由。
 */
import { createRouter, createWebHashHistory } from 'vue-router'

const routes = [
  {
    path: '/',
    redirect: '/dashboard'
  },
  {
    path: '/dashboard',
    name: 'Dashboard',
    component: () => import('../views/Dashboard.vue'),
    meta: { title: '仪表盘' }
  },
  {
    path: '/assets',
    name: 'Assets',
    component: () => import('../views/Assets.vue'),
    meta: { title: '资产管理' }
  },
  {
    path: '/assets/:id',
    name: 'AssetDetail',
    component: () => import('../views/Assets.vue'),
    meta: { title: '资产详情' }
  },
  {
    path: '/scan',
    name: 'Scan',
    component: () => import('../views/Scan.vue'),
    meta: { title: '扫描任务' }
  },
  {
    path: '/scan/new',
    name: 'ScanNew',
    component: () => import('../views/Scan.vue'),
    meta: { title: '新建扫描' }
  },
  {
    path: '/vulns',
    name: 'Vulns',
    component: () => import('../views/Vulns.vue'),
    meta: { title: '漏洞结果' }
  },
  {
    path: '/vulns/:id',
    name: 'VulnDetail',
    component: () => import('../views/Vulns.vue'),
    meta: { title: '漏洞详情' }
  },
  {
    path: '/reports',
    name: 'Reports',
    component: () => import('../views/Reports.vue'),
    meta: { title: '报告中心' }
  },
  {
    path: '/compliance',
    name: 'Compliance',
    component: () => import('../views/Compliance.vue'),
    meta: { title: '合规审计' }
  },
  {
    path: '/poc',
    name: 'POC',
    component: () => import('../views/Settings.vue'),
    meta: { title: 'POC 管理' }
  },
  {
    path: '/plugins',
    name: 'Plugins',
    component: () => import('../views/Settings.vue'),
    meta: { title: '插件管理' }
  },
  {
    path: '/settings',
    name: 'Settings',
    component: () => import('../views/Settings.vue'),
    meta: { title: '系统设置' }
  },
  {
    path: '/settings/profile',
    name: 'Profile',
    component: () => import('../views/Settings.vue'),
    meta: { title: '用户配置' }
  },
  {
    path: '/settings/about',
    name: 'About',
    component: () => import('../views/Settings.vue'),
    meta: { title: '关于' }
  },
  {
    path: '/:pathMatch(.*)*',
    name: 'NotFound',
    component: () => import('../views/Dashboard.vue'),
    meta: { title: '页面未找到' }
  }
]

const router = createRouter({
  history: createWebHashHistory(),
  routes
})

// 全局前置守卫：更新文档标题
router.beforeEach((to, _from, next) => {
  if (to.meta.title) {
    document.title = `${to.meta.title} - GOSM`
  }
  next()
})

export default router
