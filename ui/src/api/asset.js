/**
 * GOSM 资产相关 API。
 *
 * 封装资产列表查询、详情获取、分组管理接口。
 */
import { request, unwrap } from './index'

export const assetApi = {
  /**
   * list 查询资产列表。
   * @param {object} filter 过滤条件
   * @returns {Promise<object>}
   */
  list(filter = {}) {
    return request('asset', 'list', filter)
  },

  /**
   * detail 查询资产详情。
   * @param {string} id 资产 ID
   * @returns {Promise<object>}
   */
  detail(id) {
    return request('asset', 'detail', { id })
  },

  /**
   * manageGroups 管理资产分组。
   * @param {string} action 操作类型（create/update/delete/list）
   * @param {object} group 分组信息
   * @returns {Promise<object>}
   */
  manageGroups(action, group = {}) {
    return request('asset', 'manageGroups', { action, group })
  },

  /**
   * listAssets 查询资产列表并解包数据。
   * @param {object} filter 过滤条件
   * @returns {Promise<Array>} 资产数组
   */
  async listAssets(filter = {}) {
    const res = await this.list(filter)
    return unwrap(res) || []
  },

  /**
   * getDetail 查询资产详情并解包数据。
   * @param {string} id 资产 ID
   * @returns {Promise<object|null>} 资产详情
   */
  async getDetail(id) {
    const res = await this.detail(id)
    return unwrap(res)
  }
}
