// 资产数据状态：资产来源于扫描结果中 type=asset 的记录
import { defineStore } from 'pinia'
import { ref, computed } from 'vue'

export const useAssetStore = defineStore('asset', () => {
  // 资产列表
  const assets = ref([])
  // 筛选条件
  const filter = ref({ keyword: '', service: '' })

  // 按筛选条件过滤后的资产
  const filtered = computed(() => {
    return assets.value.filter(a => {
      if (filter.value.keyword) {
        const k = filter.value.keyword.toLowerCase()
        const hay = `${a.target || ''} ${a.name || ''} ${a.service || ''} ${a.port || ''}`.toLowerCase()
        if (!hay.includes(k)) return false
      }
      if (filter.value.service && a.service !== filter.value.service) return false
      return true
    })
  })

  // 资产去重统计（按 target 聚合）
  const uniqueTargets = computed(() => {
    const set = new Set(assets.value.map(a => a.target).filter(Boolean))
    return set.size
  })

  // 服务类型分布
  const serviceStats = computed(() => {
    const map = {}
    assets.value.forEach(a => {
      const s = a.service || 'unknown'
      map[s] = (map[s] || 0) + 1
    })
    return map
  })

  function setAssets(list) {
    assets.value = list || []
  }

  function appendAsset(asset) {
    const idx = assets.value.findIndex(a => a.id === asset.id)
    if (idx >= 0) assets.value[idx] = asset
    else assets.value.push(asset)
  }

  function resetFilter() {
    filter.value = { keyword: '', service: '' }
  }

  return {
    assets, filter, filtered, uniqueTargets, serviceStats,
    setAssets, appendAsset, resetFilter
  }
})
