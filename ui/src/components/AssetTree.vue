<!--
  GOSM 资产树组件。
  树形展示资产分组与资产节点，支持展开/折叠、搜索、点击选中。
-->
<script setup>
import { ref, computed, watch } from 'vue'

const props = defineProps({
  // 扁平资产列表
  assets: {
    type: Array,
    default: () => []
  }
})

const emit = defineEmits(['select'])

const expandedKeys = ref(new Set())
const keyword = ref('')

// 根据扁平列表构建分组树
const tree = computed(() => {
  const groupMap = {}
  const roots = []
  for (const asset of props.assets) {
    const group = asset.group || '未分组'
    if (!groupMap[group]) {
      groupMap[group] = { id: `g:${group}`, name: group, type: 'group', children: [] }
      roots.push(groupMap[group])
    }
    groupMap[group].children.push({ id: asset.id, name: asset.name, type: asset.type, data: asset })
  }
  return roots
})

// 搜索过滤后的树
const filteredTree = computed(() => {
  if (!keyword.value) return tree.value
  const kw = keyword.value.toLowerCase()
  const result = []
  for (const group of tree.value) {
    const matched = group.children.filter((c) => c.name.toLowerCase().includes(kw))
    if (matched.length) {
      result.push({ ...group, children: matched })
    }
  }
  return result
})

function toggleExpand(id) {
  if (expandedKeys.value.has(id)) {
    expandedKeys.value.delete(id)
  } else {
    expandedKeys.value.add(id)
  }
}

function handleSelect(node) {
  emit('select', node.data || node)
}

watch(
  () => props.assets,
  () => {
    // 新数据载入时默认展开全部分组
    expandedKeys.value = new Set(tree.value.map((g) => g.id))
  },
  { immediate: true }
)
</script>

<template>
  <div class="asset-tree">
    <input v-model="keyword" placeholder="搜索资产..." class="tree-search" />
    <div class="tree-body">
      <div v-for="group in filteredTree" :key="group.id" class="tree-node">
        <div class="node-row group-row" @click="toggleExpand(group.id)">
          <span class="expand-icon">{{ expandedKeys.has(group.id) ? '▼' : '▶' }}</span>
          <span class="node-name">{{ group.name }}</span>
          <span class="node-count">({{ group.children.length }})</span>
        </div>
        <div v-show="expandedKeys.has(group.id)" class="node-children">
          <div
            v-for="child in group.children"
            :key="child.id"
            class="node-row child-row"
            @click="handleSelect(child)"
          >
            <span class="node-type">{{ child.type }}</span>
            <span class="node-name">{{ child.name }}</span>
          </div>
        </div>
      </div>
      <div v-if="!filteredTree.length" class="empty-text">暂无资产数据</div>
    </div>
  </div>
</template>

<style scoped>
.asset-tree {
  display: flex;
  flex-direction: column;
  height: 100%;
}
.tree-search {
  padding: 6px 10px;
  background: #181825;
  border: 1px solid #313244;
  border-radius: 4px;
  color: #cdd6f4;
  margin-bottom: 8px;
}
.tree-body {
  flex: 1;
  overflow-y: auto;
}
.node-row {
  display: flex;
  align-items: center;
  padding: 6px 8px;
  cursor: pointer;
  border-radius: 4px;
}
.node-row:hover {
  background: #313244;
}
.group-row {
  color: #89b4fa;
  font-weight: 600;
}
.child-row {
  padding-left: 28px;
  color: #cdd6f4;
}
.expand-icon {
  width: 16px;
  font-size: 10px;
}
.node-name {
  flex: 1;
}
.node-count {
  color: #6c7086;
  font-size: 12px;
}
.node-type {
  color: #a6e3a1;
  font-size: 11px;
  margin-right: 8px;
}
.empty-text {
  color: #6c7086;
  text-align: center;
  padding: 20px;
}
</style>
