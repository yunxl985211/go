// Package plugins 定义 GOSM 插件加载与执行体系。
// 本文件实现插件的动态加载、注册、卸载、生命周期统一管理，
// 支持热加载与插件依赖管理，并定义统一的 Plugin 接口与 RuleExecutor 接口。
package plugins

import "sync"

// PluginType 表示插件类型枚举。
type PluginType int

const (
	// PluginTypeNASL NASL 脚本插件
	PluginTypeNASL PluginType = iota
	// PluginTypeJSONRule JSON 规则插件
	PluginTypeJSONRule
	// PluginTypeYAMLRule YAML 规则插件
	PluginTypeYAMLRule
)

// Plugin 是所有插件必须实现的基础接口。
type Plugin interface {
	// Name 返回插件唯一名称
	Name() string
	// Version 返回插件版本
	Version() string
	// Type 返回插件类型
	Type() PluginType
	// Init 初始化插件资源
	Init() error
	// Close 释放插件资源
	Close() error
}

// RuleExecutor 是规则执行器统一接口。
// NASLExecutor、JSONRuleExecutor、YAMLRuleExecutor 均实现此接口。
type RuleExecutor interface {
	// Execute 对指定目标执行检测规则，返回执行结果
	Execute(target string, rule any) (Result, error)
}

// Result 表示单次规则执行的检测结果。
type Result struct {
	// Target 检测目标 URL
	Target string
	// Vulnerability 是否存在漏洞
	Vulnerability bool
	// Severity 漏洞严重等级（info、low、medium、high、critical）
	Severity string
	// Detail 检测详情（Payload、响应片段等）
	Detail string
	// PluginName 检测插件名称
	PluginName string
}

// Loader 是插件加载器，负责插件全生命周期管理。
type Loader struct {
	// mu 读写锁，保障注册表并发安全
	mu sync.RWMutex
	// registry 插件注册表（key 为插件名，value 为插件实例）
	registry map[string]Plugin
	// executors 规则执行器集合（按插件类型索引）
	executors map[PluginType]RuleExecutor
}

// NewLoader 创建并返回一个空的 Loader 实例。
func NewLoader() *Loader {
	// TODO: 初始化 registry 与 executors map
	return &Loader{}
}

// Register 注册插件到加载器，返回注册是否成功。
func (l *Loader) Register(p Plugin) error {
	// TODO: 加写锁，校验插件名唯一性
	// TODO: 写入 registry，若插件同时实现 RuleExecutor，同步注册到 executors
	// TODO: 调用 Plugin.Init() 初始化插件资源
	return nil
}

// Unregister 卸载指定名称的插件，释放其资源。
func (l *Loader) Unregister(name string) error {
	// TODO: 加写锁，从 registry 查找插件
	// TODO: 调用 Plugin.Close() 释放资源
	// TODO: 从 registry 与 executors 中删除
	return nil
}

// HotReload 热加载指定路径下的插件文件。
func (l *Loader) HotReload(path string) error {
	// TODO: 监听插件目录变更（fsnotify 或轮询）
	// TODO: 解析新增/修改的插件文件，构建 Plugin 实例
	// TODO: 调用 Register 注册新版本，卸载旧版本
	return nil
}

// GetExecutor 根据插件类型获取对应的规则执行器。
func (l *Loader) GetExecutor(t PluginType) (RuleExecutor, error) {
	// TODO: 加读锁，从 executors 中查找对应类型的执行器
	return nil, nil
}

// List 返回已注册的插件列表。
func (l *Loader) List() []Plugin {
	// TODO: 加读锁，返回 registry 中所有插件实例
	return nil
}

// ResolveDependencies 解析插件依赖关系，返回加载顺序。
func (l *Loader) ResolveDependencies() ([]Plugin, error) {
	// TODO: 构建插件依赖图，拓扑排序
	// TODO: 检测循环依赖，返回错误
	return nil, nil
}

// Close 关闭加载器，释放所有插件资源。
func (l *Loader) Close() error {
	// TODO: 遍历 registry，调用每个 Plugin.Close()
	return nil
}
