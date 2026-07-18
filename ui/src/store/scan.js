/**
 * GOSM 扫描任务状态模块。
 *
 * 管理扫描任务列表、当前任务进度、任务创建表单状态等。
 */
import { defineStore } from 'pinia'
import { scanApi } from '../api/scan'

export const useScanStore = defineStore('scan', {
  state: () => ({
    // 扫描任务列表
    taskList: [],
    // 当前查看的任务详情
    currentTask: null,
    // 任务进度映射 taskId -> progress
    progressMap: {},
    // 加载状态
    loading: false,
    // 错误信息
    error: null,
    // 新建任务表单
    createForm: {
      target: '',
      template: 'quick_scan'
    }
  }),

  getters: {
    // 运行中的任务数
    runningCount: (state) => state.taskList.filter((t) => t.status === 'running').length,
    // 已完成任务数
    completedCount: (state) => state.taskList.filter((t) => t.status === 'completed').length
  },

  actions: {
    /**
     * fetchTasks 拉取扫描任务列表。
     */
    async fetchTasks(filter = {}) {
      this.loading = true
      this.error = null
      try {
        const res = await scanApi.listTasks(filter)
        if (res && res.ok !== false) {
          this.taskList = res.data || []
        }
      } catch (err) {
        this.error = err.message
      } finally {
        this.loading = false
      }
    },

    /**
     * createTask 创建扫描任务。
     */
    async createTask() {
      const { target, template } = this.createForm
      if (!target) {
        this.error = '扫描目标不能为空'
        return null
      }
      try {
        const res = await scanApi.createTask(target, template)
        if (res && res.ok !== false) {
          await this.fetchTasks()
          return res.data
        }
        this.error = res.error || '创建任务失败'
      } catch (err) {
        this.error = err.message
      }
      return null
    },

    /**
     * startTask 启动扫描任务。
     */
    async startTask(taskID) {
      try {
        await scanApi.startTask(taskID)
      } catch (err) {
        this.error = err.message
      }
    },

    /**
     * pauseTask 暂停扫描任务。
     */
    async pauseTask(taskID) {
      try {
        await scanApi.pauseTask(taskID)
      } catch (err) {
        this.error = err.message
      }
    },

    /**
     * updateProgress 更新任务进度（由 WebSocket 推送触发）。
     */
    updateProgress(taskID, progress) {
      this.progressMap[taskID] = progress
    },

    /**
     * resetCreateForm 重置新建任务表单。
     */
    resetCreateForm() {
      this.createForm.target = ''
      this.createForm.template = 'quick_scan'
    }
  }
})
