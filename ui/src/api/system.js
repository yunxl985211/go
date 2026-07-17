// 系统/配置接口
import http from './http'

// 健康检查 → { status, service, time }
export const health = () => http.get('/api/health')

// 完整配置对象（各模块配置）
export const getConfig = () => http.get('/api/config')

// 全局统计 → { total_tasks, running_tasks, finished_tasks, total_results, by_state, by_risk }
export const getStats = () => http.get('/api/stats')
