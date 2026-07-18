// Package plugins 是 GOSM 插件系统。
//
// 主要职责：
//   - 插件动态加载、注册、卸载与生命周期管理（PluginLoader）
//   - 兼容 Nessus NASL 脚本格式的漏洞插件执行（NaslExecutor）
//   - 解析并执行 JSON 格式漏洞检测规则（JSONRuleExecutor）
//   - 解析并执行 YAML 格式 POC，支持复杂条件与多请求链式检测（YAMLRuleExecutor）
//
// 依赖约束：本包不依赖 controller，避免循环依赖。
package plugins

// Plugin 是插件抽象接口，定义插件生命周期与元信息方法。
type Plugin interface {
	// Info 返回插件元信息。
	Info() PluginInfo
	// Start 启动插件。
	Start() error
	// Stop 停止插件。
	Stop() error
}

// PluginInfo 是插件元信息。
type PluginInfo struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Description string `json:"description"`
	Author      string `json:"author"`
}

// PluginLoader 是插件加载器，负责插件的动态加载、注册、卸载与生命周期管理。
type PluginLoader struct {
	plugins map[string]Plugin
}

// NewPluginLoader 创建插件加载器实例。
func NewPluginLoader() *PluginLoader {
	return &PluginLoader{
		plugins: make(map[string]Plugin),
	}
}

// Load 从指定路径加载插件。
func (l *PluginLoader) Load(path string) (Plugin, error) {
	// 骨架实现：后续动态加载 .so 插件或脚本
	return nil, nil
}

// Register 注册已加载的插件。
func (l *PluginLoader) Register(p Plugin) {
	if p == nil {
		return
	}
	if l.plugins == nil {
		l.plugins = make(map[string]Plugin)
	}
	l.plugins[p.Info().Name] = p
}

// Unload 按名称卸载插件。
func (l *PluginLoader) Unload(name string) error {
	// 骨架实现：后续停止插件并从注册表移除
	return nil
}

// List 列出已注册插件元信息。
func (l *PluginLoader) List() []PluginInfo {
	result := make([]PluginInfo, 0, len(l.plugins))
	for _, p := range l.plugins {
		result = append(result, p.Info())
	}
	return result
}
