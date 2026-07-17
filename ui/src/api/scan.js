// 扫描相关接口
import http from './http'

// 健康检查（与 system.health 重复，保留便于扫描模块独立使用）
export const health = () => http.get('/api/health')

/**
 * 创建扫描任务
 * payload: { name, kind, targets, options, priority }
 */
export function createScan(payload) {
  return http.post('/api/scan', payload)
}

// 任务列表
export function listTasks() {
  return http.get('/api/scan/tasks')
}

// 任务详情
export function getTask(id) {
  return http.get(`/api/scan/tasks/${id}`)
}

// 任务结果列表 + 风险统计
export function getResults(id) {
  return http.get(`/api/scan/tasks/${id}/results`)
}

// 任务风险统计
export function getTaskStats(id) {
  return http.get(`/api/scan/tasks/${id}/stats`)
}

/**
 * 任务控制：pause / resume / terminate
 */
export function controlTask(id, action) {
  return http.post(`/api/scan/tasks/${id}/control`, { action })
}
