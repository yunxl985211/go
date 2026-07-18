// Package widgets 提供漏洞表格组件的后端数据与交互逻辑。
package widgets

// VulnRow 描述漏洞表格中的一行数据。
type VulnRow struct {
	// ID 漏洞唯一标识。
	ID string
	// AssetID 关联资产 ID。
	AssetID string
	// Title 漏洞标题。
	Title string
	// Severity 严重级别（info/low/medium/high/critical）。
	Severity string
	// Status 处理状态（open/confirmed/fixed/ignored）。
	Status string
	// DiscoveredAt 发现时间（RFC3339）。
	DiscoveredAt string
}

// VulnQuery 描述漏洞表格的查询条件（分页、排序、筛选）。
type VulnQuery struct {
	// Page 当前页码（从 1 开始）。
	Page int
	// PageSize 每页条数。
	PageSize int
	// SortBy 排序字段。
	SortBy string
	// SortOrder 排序方向（asc/desc）。
	SortOrder string
	// Severity 严重级别过滤（可多选）。
	Severity []string
	// Status 状态过滤（可多选）。
	Status []string
	// Keyword 关键词（标题模糊匹配）。
	Keyword string
}

// VulnTable 提供漏洞表格的分页、排序、筛选与批量操作能力。
type VulnTable struct {
	// rows 全量数据缓存。
	rows []VulnRow
	// selected 当前选中的行 ID 集合（批量操作上下文）。
	selected map[string]struct{}
}

// NewVulnTable 构造漏洞表格实例。
func NewVulnTable() *VulnTable {
	return &VulnTable{selected: make(map[string]struct{})}
}

// Load 从数据源加载全量漏洞数据。
func (t *VulnTable) Load(rows []VulnRow) {
	// TODO: 替换缓存并清空 selected
	t.rows = rows
}

// Query 按 query 条件查询分页结果，返回当前页数据与总数。
func (t *VulnTable) Query(q VulnQuery) ([]VulnRow, int) {
	// TODO: 应用 Severity/Status/Keyword 过滤
	// TODO: 按 SortBy/SortOrder 排序
	// TODO: 按 Page/PageSize 切片返回
	return nil, len(t.rows)
}

// Select 切换指定行的选中状态（用于批量操作）。
func (t *VulnTable) Select(rowID string, selected bool) {
	// TODO: 维护 selected 集合
}

// BatchUpdate 对当前选中行执行批量状态更新。
func (t *VulnTable) BatchUpdate(status string) (int, error) {
	// TODO: 遍历 selected，更新对应行的 Status 字段
	return 0, nil
}

// BatchExport 导出当前选中行（CSV/JSON/Excel）。
func (t *VulnTable) BatchExport(format string) ([]byte, error) {
	// TODO: 按 format 序列化选中行
	return nil, nil
}

