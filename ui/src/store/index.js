// Pinia 状态管理入口
import { createPinia } from 'pinia'

const pinia = createPinia()

export default pinia

// 统一导出各模块 store，便于按需引入
export * from './scan'
export * from './asset'
export * from './system'
