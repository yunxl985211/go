// 扫描任务状态管理
import { defineStore } from 'pinia'
import { ref, computed } from 'vue'
import * as scanApi from '@/api/scan'

export const useScanStore = defineStore('scan', () => {
  // 任务列表
  const tasks = ref([])
  // 当前查看的任务详情
  const currentTask = ref(null)
  // 当前任务的结果列表
  const currentResults = ref([])
  // 当前任务的风险统计
  const currentStats = ref({ critical: 0, high: 0, medium: 0, low: 0, info: 0 })
  const loading = ref(false)

  // 运行中任务（pending + running）
  const runningTasks = computed(() =>
    tasks.value.filter(t => t.state === 'running' || t.state === 'pending')
  )
  // 已完成任务（completed / terminated / failed）
  const finishedTasks = computed(() =>
    tasks.value.filter(t => ['completed', 'terminated', 'failed'].includes(t.state))
  )

  // 拉取任务列表
  async function fetchTasks() {
    loading.value = true
    try {
      const res = await scanApi.listTasks()
      tasks.value = res.tasks || []
    } finally {
      loading.value = false
    }
  }

  // 创建扫描任务
  async function createTask(payload) {
    return await scanApi.createScan(payload)
  }

  // 拉取任务详情
  async function fetchTaskDetail(id) {
    const res = await scanApi.getTask(id)
    currentTask.value = res
    return res
  }

  // 拉取任务结果与风险统计
  async function fetchResults(id) {
    const res = await scanApi.getResults(id)
    currentResults.value = res.results || []
    currentStats.value = res.stats || { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
    return res
  }

  // 任务控制：pause / resume / terminate
  async function controlTask(id, action) {
    return await scanApi.controlTask(id, action)
  }

  // ===== WebSocket 推送更新方法 =====

  // 新增或更新任务（任务列表数据）
  function upsertTask(task) {
    const idx = tasks.value.findIndex(t => t.id === task.id)
    if (idx >= 0) {
      tasks.value[idx] = { ...tasks.value[idx], ...task }
    } else {
      tasks.value.unshift(task)
    }
  }

  // 更新任务进度（progress 事件）
  function updateProgress(progress) {
    const idx = tasks.value.findIndex(t => t.id === progress.task_id)
    if (idx >= 0) {
      Object.assign(tasks.value[idx], {
        done: progress.done,
        total: progress.total,
        percent: progress.percent,
        state: progress.state || tasks.value[idx].state
      })
    }
  }

  // 更新任务状态（task_state 事件）
  function updateTaskState(payload) {
    const idx = tasks.value.findIndex(t => t.id === payload.task_id)
    if (idx >= 0) {
      tasks.value[idx].state = payload.state
      if (payload.error) tasks.value[idx].error = payload.error
    }
  }

  // 结果到达时累加 result_count
  function incrementResultCount(taskId) {
    const idx = tasks.value.findIndex(t => t.id === taskId)
    if (idx >= 0) {
      const cur = tasks.value[idx].result_count || 0
      tasks.value[idx].result_count = cur + 1
    }
  }

  return {
    tasks, currentTask, currentResults, currentStats, loading,
    runningTasks, finishedTasks,
    fetchTasks, createTask, fetchTaskDetail, fetchResults, controlTask,
    upsertTask, updateProgress, updateTaskState, incrementResultCount
  }
})
