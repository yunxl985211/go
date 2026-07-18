/**
 * GOSM 资产数据状态模块。
 *
 * 管理资产列表、资产详情、分组与标签状态。
 */
import { defineStore } from 'pinia'
import { assetApi } from '../api/asset'

export const useAssetStore = defineStore('asset', {
  state: () => ({
    // 资产列表
    assetList: [],
    // 当前资产详情
    currentAsset: null,
    // 资产分组列表
    groups: [],
    // 加载状态
    loading: false,
    // 错误信息
    error: null,
    // 列表过滤条件
    filter: {
      keyword: '',
      group: '',
      tag: ''
    }
  }),

  getters: {
    // 资产总数
    total: (state) => state.assetList.length,
    // 按分组归类
    groupedAssets: (state) => {
      const map = {}
      for (const asset of state.assetList) {
        const g = asset.group || '未分组'
        if (!map[g]) map[g] = []
        map[g].push(asset)
      }
      return map
    }
  },

  actions: {
    /**
     * fetchAssets 拉取资产列表。
     */
    async fetchAssets() {
      this.loading = true
      this.error = null
      try {
        const res = await assetApi.list(this.filter)
        if (res && res.ok !== false) {
          this.assetList = res.data || []
        }
      } catch (err) {
        this.error = err.message
      } finally {
        this.loading = false
      }
    },

    /**
     * fetchDetail 拉取资产详情。
     */
    async fetchDetail(id) {
      this.loading = true
      try {
        const res = await assetApi.detail(id)
        if (res && res.ok !== false) {
          this.currentAsset = res.data
        }
      } catch (err) {
        this.error = err.message
      } finally {
        this.loading = false
      }
    },

    /**
     * createGroup 创建资产分组。
     */
    async createGroup(group) {
      try {
        await assetApi.manageGroups('create', group)
        await this.fetchGroups()
      } catch (err) {
        this.error = err.message
      }
    },

    /**
     * fetchGroups 拉取分组列表。
     */
    async fetchGroups() {
      try {
        const res = await assetApi.manageGroups('list', {})
        if (res && res.ok !== false) {
          this.groups = res.data || []
        }
      } catch (err) {
        this.error = err.message
      }
    },

    /**
     * setFilter 设置过滤条件并刷新列表。
     */
    setFilter(filter) {
      this.filter = { ...this.filter, ...filter }
      this.fetchAssets()
    }
  }
})
