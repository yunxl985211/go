<!--
  GOSM 弹窗表单组件。
  通用模态对话框，支持表单字段配置、确认/取消回调。
-->
<script setup>
import { ref, watch } from 'vue'

const props = defineProps({
  // 是否显示
  visible: {
    type: Boolean,
    default: false
  },
  // 弹窗标题
  title: {
    type: String,
    default: ''
  },
  // 表单字段定义
  fields: {
    type: Array,
    default: () => []
  },
  // 确认按钮文案
  confirmText: {
    type: String,
    default: '确定'
  },
  // 取消按钮文案
  cancelText: {
    type: String,
    default: '取消'
  }
})

const emit = defineEmits(['update:visible', 'confirm', 'cancel'])

const formData = ref({})

// 监听字段定义变化，初始化表单数据
watch(
  () => props.fields,
  (fields) => {
    const data = {}
    for (const field of fields) {
      data[field.key] = field.default ?? ''
    }
    formData.value = data
  },
  { immediate: true, deep: true }
)

function handleClose() {
  emit('update:visible', false)
  emit('cancel')
}

function handleConfirm() {
  emit('confirm', { ...formData.value })
  emit('update:visible', false)
}
</script>

<template>
  <Teleport to="body">
    <div v-if="visible" class="modal-overlay" @click.self="handleClose">
      <div class="modal-dialog">
        <div class="modal-header">
          <h3 class="modal-title">{{ title }}</h3>
          <button class="modal-close" @click="handleClose">×</button>
        </div>
        <div class="modal-body">
          <div v-for="field in fields" :key="field.key" class="form-field">
            <label class="field-label">{{ field.label }}</label>
            <input
              v-if="field.type !== 'select' && field.type !== 'textarea'"
              v-model="formData[field.key]"
              :type="field.type || 'text'"
              :placeholder="field.placeholder || ''"
              class="field-input"
            />
            <textarea
              v-else-if="field.type === 'textarea'"
              v-model="formData[field.key]"
              :placeholder="field.placeholder || ''"
              class="field-input field-textarea"
            ></textarea>
            <select v-else v-model="formData[field.key]" class="field-input">
              <option v-for="opt in field.options || []" :key="opt.value" :value="opt.value">{{ opt.label }}</option>
            </select>
          </div>
        </div>
        <div class="modal-footer">
          <button class="btn-default" @click="handleClose">{{ cancelText }}</button>
          <button class="btn-primary" @click="handleConfirm">{{ confirmText }}</button>
        </div>
      </div>
    </div>
  </Teleport>
</template>

<style scoped>
.modal-overlay {
  position: fixed;
  top: 0;
  left: 0;
  right: 0;
  bottom: 0;
  background: rgba(0, 0, 0, 0.6);
  display: flex;
  align-items: center;
  justify-content: center;
  z-index: 1000;
}
.modal-dialog {
  background: #1e1e2e;
  border-radius: 8px;
  min-width: 420px;
  max-width: 600px;
  max-height: 80vh;
  display: flex;
  flex-direction: column;
}
.modal-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 16px 20px;
  border-bottom: 1px solid #313244;
}
.modal-title {
  color: #cdd6f4;
  font-size: 16px;
  margin: 0;
}
.modal-close {
  background: none;
  border: none;
  color: #6c7086;
  font-size: 24px;
  cursor: pointer;
  line-height: 1;
}
.modal-body {
  padding: 20px;
  overflow-y: auto;
}
.modal-footer {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
  padding: 16px 20px;
  border-top: 1px solid #313244;
}
.form-field {
  margin-bottom: 16px;
}
.field-label {
  display: block;
  color: #a6adc8;
  margin-bottom: 6px;
  font-size: 13px;
}
.field-input {
  width: 100%;
  padding: 8px 12px;
  background: #181825;
  border: 1px solid #313244;
  border-radius: 4px;
  color: #cdd6f4;
  box-sizing: border-box;
}
.field-textarea {
  min-height: 80px;
  resize: vertical;
}
</style>
