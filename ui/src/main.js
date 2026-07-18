/**
 * GOSM Vue 应用入口。
 *
 * 职责：
 *   - 创建 Vue 应用实例并挂载根组件 App.vue
 *   - 注册 Vue Router 路由插件
 *   - 注册 Pinia 状态管理插件
 *   - 注册全局插件与指令
 *   - 挂载到 #app DOM 节点
 */
import { createApp } from 'vue'
import { createPinia } from 'pinia'
import App from './App.vue'
import router from './router'
import './assets/styles/main.css'

/**
 * bootstrap 启动 Vue 应用。
 */
function bootstrap() {
  const app = createApp(App)
  const pinia = createPinia()

  app.use(pinia)
  app.use(router)

  // 全局错误处理
  app.config.errorHandler = (err, _instance, info) => {
    console.error('[GOSM Vue] 未捕获错误:', err, info)
  }

  app.mount('#app')
}

bootstrap()
