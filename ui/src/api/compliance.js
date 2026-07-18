/**
 * GOSM 合规相关 API。
 *
 * 封装合规基线检测、结果统计、整改建议查询接口。
 */
import { request, unwrap } from './index'

export const complianceApi = {
  /**
   * runBaselineCheck 执行基线检测。
   * @param {string} host 目标主机
   * @param {string} baselineType 基线类型（cis/iso27001/level-protection）
   * @returns {Promise<object>} 检测结果
   */
  runBaselineCheck(host, baselineType) {
    return request('compliance', 'runBaselineCheck', { host, baselineType })
  },

  /**
   * getStats 查询合规统计。
   * @returns {Promise<object|null>} 统计数据
   */
  async getStats() {
    const res = await request('compliance', 'getStats', {})
    return unwrap(res)
  },

  /**
   * getRemediation 查询整改建议。
   * @param {string} itemID 检测项 ID
   * @returns {Promise<string|null>} 整改建议文本
   */
  async getRemediation(itemID) {
    const res = await request('compliance', 'getRemediation', { itemID })
    return unwrap(res)
  }
}
