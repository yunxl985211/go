// poc.go POC 管理 UI 逻辑：POC 增删改查、导入导出、分类管理后端逻辑。
//
// 本文件为前端 POC 管理页面提供数据访问能力，包括 POC 列表查询、批量导入、
// 按条件导出以及单条删除等操作，是 UI 层与底层 POC 仓库之间的桥梁。
package main

import "fmt"

// POCFilter 表示 POC 列表查询的过滤条件。
type POCFilter struct {
	// Keyword 关键词，匹配 POC 名称、描述、编号。
	Keyword string `json:"keyword,omitempty"`
	// Category 分类，例如 web、service、client。
	Category string `json:"category,omitempty"`
	// Severity 严重级别，例如 high/medium/low。
	Severity string `json:"severity,omitempty"`
	// Enabled 是否仅查询启用状态的 POC，nil 表示不限制。
	Enabled *bool `json:"enabled,omitempty"`
}

// POCInfo 描述单个 POC 的元信息。
type POCInfo struct {
	// ID POC 唯一标识。
	ID string `json:"id"`
	// Name POC 名称。
	Name string `json:"name"`
	// Category 所属分类。
	Category string `json:"category"`
	// Severity 严重级别。
	Severity string `json:"severity"`
	// Enabled 是否启用。
	Enabled bool `json:"enabled"`
	// Author 作者信息。
	Author string `json:"author,omitempty"`
	// Description 详细描述。
	Description string `json:"description,omitempty"`
}

// POCManager 负责面向 UI 的 POC 增删改查与导入导出。
//
// 骨架阶段仅维护内存状态，后续将对接底层 POC 仓库。
type POCManager struct {
	items map[string]POCInfo
}

// NewPOCManager 创建一个新的 POCManager 实例。
func NewPOCManager() *POCManager {
	return &POCManager{
		items: make(map[string]POCInfo),
	}
}

// List 按过滤条件返回 POC 列表。
//
// 骨架阶段返回空切片与 nil。
func (m *POCManager) List(filter POCFilter) ([]POCInfo, error) {
	_ = filter
	return []POCInfo{}, nil
}

// Import 导入指定格式的 POC 数据。
//
// 参数：
//   - data: 待导入的原始字节数据
//   - format: 数据格式，例如 yaml/json
//
// 返回成功导入的条数。
func (m *POCManager) Import(data []byte, format string) (int, error) {
	_ = data
	_ = format
	return 0, nil
}

// Export 按过滤条件导出 POC 数据。
//
// 返回序列化后的字节数据。
func (m *POCManager) Export(filter POCFilter) ([]byte, error) {
	_ = filter
	return nil, nil
}

// Delete 删除指定 ID 的 POC。
//
// 若 ID 不存在返回错误。
func (m *POCManager) Delete(id string) error {
	if id == "" {
		return fmt.Errorf("POC 不存在: id 为空")
	}
	return nil
}
