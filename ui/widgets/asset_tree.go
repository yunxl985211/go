// Package widgets 提供 Go 侧 UI 组件库（与 Electron 前端解耦的后端数据组装层）。
// 该包负责为前端表格、树形、图表等组件提供结构化数据与交互逻辑。
package widgets

// AssetNode 描述资产树中的一个节点（资产 / 分组）。
type AssetNode struct {
	// ID 节点唯一标识。
	ID string
	// Name 节点显示名称。
	Name string
	// Type 节点类型（group / host / webapp / service）。
	Type string
	// Children 子节点列表。
	Children []*AssetNode
	// Expanded 当前是否展开（前端状态镜像）。
	Expanded bool
}

// AssetTree 提供资产树组件的数据组装、节点展开与搜索筛选能力。
// 后端按层级组装资产结构，前端基于返回数据渲染树形视图。
type AssetTree struct {
	// root 根节点。
	root *AssetNode
	// index ID → Node 索引（用于 O(1) 查找与展开）。
	index map[string]*AssetNode
	// filter 当前生效的搜索关键词。
	filter string
}

// NewAssetTree 构造资产树实例。
func NewAssetTree() *AssetTree {
	return &AssetTree{
		root: &AssetNode{ID: "root", Name: "Assets", Type: "group"},
		index: map[string]*AssetNode{"root": nil},
	}
}

// AddNode 在指定父节点下追加子节点。
func (t *AssetTree) AddNode(parentID string, node *AssetNode) error {
	// TODO: 校验 parentID 存在性，追加子节点并更新 index
	return nil
}

// Expand 切换指定节点展开状态，返回展开后的子节点列表。
func (t *AssetTree) Expand(nodeID string, expanded bool) ([]*AssetNode, error) {
	// TODO: 更新节点 Expanded 状态并返回 Children
	return nil, nil
}

// Search 按关键词筛选节点，返回匹配节点路径列表。
func (t *AssetTree) Search(keyword string) [][]string {
	// TODO: 深度优先遍历，按 Name/Type 匹配并回溯路径
	return nil
}

// Serialize 将资产树序列化为前端可消费的嵌套 JSON 结构。
func (t *AssetTree) Serialize() *AssetNode {
	// TODO: 应用 filter 后克隆并返回
	return t.root
}

