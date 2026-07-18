// admin_view.go 系统管理界面逻辑：用户权限、全局配置、插件管理、系统设置。
//
// 本文件为前端系统设置页面提供数据访问层，封装全局配置读写、插件列表查询、
// 插件启停管理等操作，是系统管理功能的数据源。
package main

import (
	"fmt"
)

// PluginInfo 表示插件元信息。
type PluginInfo struct {
	// Name 插件名称。
	Name string `json:"name"`
	// Version 插件版本。
	Version string `json:"version"`
	// Author 插件作者。
	Author string `json:"author,omitempty"`
	// Description 插件描述。
	Description string `json:"description,omitempty"`
	// Enabled 是否启用。
	Enabled bool `json:"enabled"`
	// Type 插件类型，例如 scanner/reporter/exporter。
	Type string `json:"type"`
}

// AdminViewHandler 处理系统管理界面相关请求。
//
// 骨架阶段返回零值数据，后续将对接底层配置中心与插件管理器。
type AdminViewHandler struct{}

// NewAdminViewHandler 创建一个新的 AdminViewHandler 实例。
func NewAdminViewHandler() *AdminViewHandler {
	return &AdminViewHandler{}
}

// GetGlobalConfig 返回当前全局配置。
//
// 返回值为配置项的键值对集合，结构由具体配置决定，故使用 interface{}。
func (h *AdminViewHandler) GetGlobalConfig() (interface{}, error) {
	return map[string]interface{}{}, nil
}

// UpdateGlobalConfig 更新全局配置。
//
// 参数 config 为待合并的配置项键值对。
func (h *AdminViewHandler) UpdateGlobalConfig(config map[string]interface{}) error {
	if config == nil {
		return fmt.Errorf("配置数据不能为 nil")
	}
	return nil
}

// ListPlugins 返回所有已安装的插件列表。
func (h *AdminViewHandler) ListPlugins() ([]PluginInfo, error) {
	return []PluginInfo{}, nil
}

// ManagePlugin 对指定插件执行启停等管理操作。
//
// 参数：
//   - name: 插件名称
//   - action: 操作类型，例如 enable/disable/reload
func (h *AdminViewHandler) ManagePlugin(name, action string) error {
	if name == "" {
		return fmt.Errorf("插件名称不能为空")
	}
	if action == "" {
		return fmt.Errorf("操作类型不能为空")
	}
	return nil
}
