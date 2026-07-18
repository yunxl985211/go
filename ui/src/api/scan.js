/**
 * GOSM 扫描相关 API。
 *
 * 封装扫描任务创建、启动、暂停、进度查询与列表查询接口。
 */
import { request, unwrap } from './index'

export const scanApi = {
  /**
   * createTask 创建扫描任务。
   * @param {string} target 扫描目标
   * @param {string} template 扫描模板
   * @returns {Promise<object>} 任务信息（含 taskID）
   */
  createTask(target, template) {
    return request('scan', 'createTask', { target, template })
  },

  /**
   * startTask 启动扫描任务。
   * @param {string} taskID 任务 ID
   * @returns {Promise<object>}
   */
  startTask(taskID) {
    return request('scan', 'startTask', { taskID })
  },

  /**
   * pauseTask 暂停扫描任务。
   * @param {string} taskID 任务 ID
   * @returns {Promise<object>}
   */
  pauseTask(taskID) {
    return request('scan', 'pauseTask', { taskID })
  },

  /**
   * getProgress 查询扫描进度。
   * @param {string} taskID 任务 ID
   * @returns {Promise<number>} 0.0 ~ 1.0
   */
  async getProgress(taskID) {
    const res = await request('scan', 'getProgress', { taskID })
    return unwrap(res)
  },

  /**
   * listTasks 查询任务列表。
   * @param {object} filter 过滤条件
   * @returns {Promise<object>}
   */
  listTasks(filter = {}) {
    return request('scan', 'listTasks', filter)
  }
}
