// vuln_table.go 漏洞表格组件逻辑：分页、排序、筛选、批量操作。
//
// 本文件属于 widgets 包，提供 UI 层复用的漏洞表格数据操作能力，
// 包括数据装载、按字段排序、按条件筛选以及分页切片。
package widgets

import (
	"sort"
)

// VulnFilter 表示漏洞表格的筛选条件。
//
// 注意：本类型独立于 main 包的 VulnFilter，专用于 widgets 包内部。
type VulnFilter struct {
	// Severity 严重级别，例如 high/medium/low/info。
	Severity string `json:"severity,omitempty"`
	// Status 验证状态。
	Status string `json:"status,omitempty"`
	// Keyword 关键词。
	Keyword string `json:"keyword,omitempty"`
}

// VulnRow 表示漏洞表格中的单行数据。
type VulnRow struct {
	// ID 漏洞记录 ID。
	ID string `json:"id"`
	// Title 漏洞标题。
	Title string `json:"title"`
	// Severity 严重级别。
	Severity string `json:"severity"`
	// Target 受影响目标。
	Target string `json:"target"`
	// Status 验证状态。
	Status string `json:"status"`
	// FoundAt 发现时间（Unix 毫秒）。
	FoundAt int64 `json:"foundAt"`
}

// Pagination 表示分页信息。
type Pagination struct {
	// Page 当前页码，从 1 开始。
	Page int `json:"page"`
	// PageSize 每页数量。
	PageSize int `json:"pageSize"`
	// Total 总记录数。
	Total int `json:"total"`
}

// VulnTable 维护漏洞表格的全量数据，并提供排序、筛选与分页能力。
type VulnTable struct {
	// rows 当前装载的全量数据。
	rows []VulnRow
	// sortField 当前排序字段。
	sortField string
	// sortDesc 是否降序。
	sortDesc bool
}

// NewVulnTable 创建一个新的 VulnTable 实例。
func NewVulnTable() *VulnTable {
	return &VulnTable{
		rows: make([]VulnRow, 0),
	}
}

// SetData 装载全量漏洞数据，覆盖原有数据。
func (t *VulnTable) SetData(rows []VulnRow) {
	if rows == nil {
		t.rows = make([]VulnRow, 0)
		return
	}
	t.rows = rows
}

// Sort 按指定字段排序，desc 为 true 时降序。
//
// 支持的字段：title/severity/target/status/foundAt。
func (t *VulnTable) Sort(field string, desc bool) {
	t.sortField = field
	t.sortDesc = desc
	sort.Slice(t.rows, func(i, j int) bool {
		a, b := t.rows[i], t.rows[j]
		var less bool
		switch field {
		case "title":
			less = a.Title < b.Title
		case "severity":
			less = a.Severity < b.Severity
		case "target":
			less = a.Target < b.Target
		case "status":
			less = a.Status < b.Status
		case "foundAt":
			less = a.FoundAt < b.FoundAt
		default:
			less = a.ID < b.ID
		}
		if desc {
			return !less
		}
		return less
	})
}

// Filter 按条件筛选并返回匹配的行（不影响全量数据）。
func (t *VulnTable) Filter(filter VulnFilter) []VulnRow {
	result := make([]VulnRow, 0, len(t.rows))
	for _, row := range t.rows {
		if filter.Severity != "" && row.Severity != filter.Severity {
			continue
		}
		if filter.Status != "" && row.Status != filter.Status {
			continue
		}
		result = append(result, row)
	}
	return result
}

// Paginate 返回指定页的数据切片。
//
// 参数 page 从 1 开始，pageSize 为每页数量。
// 若越界返回空切片。
func (t *VulnTable) Paginate(page, pageSize int) []VulnRow {
	if page <= 0 || pageSize <= 0 {
		return []VulnRow{}
	}
	start := (page - 1) * pageSize
	if start >= len(t.rows) {
		return []VulnRow{}
	}
	end := start + pageSize
	if end > len(t.rows) {
		end = len(t.rows)
	}
	return t.rows[start:end]
}
