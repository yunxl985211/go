/**
 * GOSM 报告相关 API。
 *
 * 封装报告生成、预览、模板列表查询接口。
 */
import { request, unwrap } from './index'

export const reportApi = {
  /**
   * generate 生成报告。
   * @param {string} taskID 扫描任务 ID
   * @param {string} format 输出格式（pdf/html/docx/xlsx）
   * @returns {Promise<object>}
   */
  generate(taskID, format) {
    return request('report', 'generate', { taskID, format })
  },

  /**
   * preview 预览报告（返回 HTML 数据）。
   * @param {string} taskID 扫描任务 ID
   * @returns {Promise<object>}
   */
  preview(taskID) {
    return request('report', 'preview', { taskID })
  },

  /**
   * listTemplates 查询报告模板列表。
   * @returns {Promise<Array>} 模板数组
   */
  async listTemplates() {
    const res = await request('report', 'listTemplates', {})
    return unwrap(res) || []
  },

  /**
   * generateAndDownload 生成报告并触发浏览器下载。
   * @param {string} taskID 扫描任务 ID
   * @param {string} format 输出格式
   * @param {string} filename 下载文件名
   * @returns {Promise<boolean>} 是否成功
   */
  async generateAndDownload(taskID, format, filename) {
    const res = await this.generate(taskID, format)
    const data = unwrap(res)
    if (!data) return false
    // 若返回 base64 编码的数据，触发下载
    if (data.content) {
      const link = document.createElement('a')
      link.href = `data:application/octet-stream;base64,${data.content}`
      link.download = filename || `gosm-report-${taskID}.${format}`
      link.click()
      return true
    }
    return false
  }
}
