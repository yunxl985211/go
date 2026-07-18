// asset_tree.go 资产树组件逻辑：树形资产结构数据组装、节点展开、搜索筛选。
//
// 本文件属于 widgets 包，提供 UI 层复用的资产树数据结构操作能力，
// 包括根据扁平资产列表构建树形结构、按节点 ID 展开子树以及关键词搜索。
package widgets

import (
	"fmt"
	"strings"
)

// AssetNode 表示资产树中的单个节点。
type AssetNode struct {
	// ID 节点唯一标识。
	ID string `json:"id"`
	// ParentID 父节点 ID，根节点为空。
	ParentID string `json:"parentId,omitempty"`
	// Name 节点显示名称。
	Name string `json:"name"`
	// Type 节点类型，例如 group/domain/host/port/service。
	Type string `json:"type"`
	// Children 子节点列表。
	Children []*AssetNode `json:"children,omitempty"`
	// Expanded 当前是否处于展开状态。
	Expanded bool `json:"expanded"`
}

// AssetTree 维护资产树的根节点集合与索引，支持构建、展开与搜索。
type AssetTree struct {
	// roots 顶层节点列表。
	roots []*AssetNode
	// index 节点 ID 到节点的映射，便于快速查找。
	index map[string]*AssetNode
}

// NewAssetTree 创建一个新的 AssetTree 实例。
func NewAssetTree() *AssetTree {
	return &AssetTree{
		roots: make([]*AssetNode, 0),
		index: make(map[string]*AssetNode),
	}
}

// Build 根据扁平的资产节点列表构建树形结构。
//
// 入参 assets 中的 ParentID 用于确定层级关系，ParentID 为空视为根节点。
func (t *AssetTree) Build(assets []AssetNode) error {
	t.roots = make([]*AssetNode, 0, len(assets))
	t.index = make(map[string]*AssetNode, len(assets))
	for i := range assets {
		node := assets[i]
		if node.ID == "" {
			return fmt.Errorf("资产节点 ID 不能为空")
		}
		t.index[node.ID] = &node
	}
	for _, node := range t.index {
		if node.ParentID == "" {
			t.roots = append(t.roots, node)
			continue
		}
		parent, ok := t.index[node.ParentID]
		if !ok {
			t.roots = append(t.roots, node)
			continue
		}
		parent.Children = append(parent.Children, node)
	}
	return nil
}

// Expand 展开指定 ID 的节点。
//
// 若节点不存在返回错误。
func (t *AssetTree) Expand(nodeID string) error {
	node, ok := t.index[nodeID]
	if !ok {
		return fmt.Errorf("节点不存在: %s", nodeID)
	}
	node.Expanded = true
	return nil
}

// Search 根据关键词搜索资产节点，返回匹配的节点列表。
//
// 匹配规则为节点名称包含关键词（大小写不敏感）。
func (t *AssetTree) Search(keyword string) ([]AssetNode, error) {
	if keyword == "" {
		return nil, nil
	}
	kw := strings.ToLower(keyword)
	result := make([]AssetNode, 0)
	for _, node := range t.index {
		if strings.Contains(strings.ToLower(node.Name), kw) {
			result = append(result, *node)
		}
	}
	return result, nil
}
