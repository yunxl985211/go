// plugin_loader.go 提供插件加载器 PluginLoader,封装从全局 Registry 中
// 按服务/分类/名称筛选插件的逻辑,供扫描调度器在扫描启动前
// 加载适用的插件集合。所有筛选操作均委托给 scanner.GlobalRegistry(),
// 自身不维护插件状态。
package scanner

import (
	"shadowless/backend/logger"
)

// PluginLoader 负责按服务/分类/名称从全局 Registry 中筛选插件,
// 供扫描调度器在扫描启动前加载适用的插件集合。
//
// PluginLoader 自身是无状态的(除 logger 引用外),所有筛选调用
// 直接委托给全局 Registry,因此可在多个扫描任务间共享。
type PluginLoader struct {
	log *logger.Hub
}

// NewPluginLoader 创建一个新的 PluginLoader。
// log 为 nil 时使用 logger.Default()。
func NewPluginLoader(log *logger.Hub) *PluginLoader {
	if log == nil {
		log = logger.Default()
	}
	return &PluginLoader{log: log}
}

// LoadByService 返回全局 Registry 中支持指定服务的所有插件。
// service 大小写敏感,与 Plugin.SupportedServices() 返回值匹配。
// 返回切片为副本,调用方可安全修改。
func (l *PluginLoader) LoadByService(service string) []Plugin {
	return globalRegistry.ByService(service)
}

// LoadByCategory 返回全局 Registry 中指定分类下的所有插件。
// category 大小写敏感,与 Plugin.Category() 返回值匹配。
// 返回切片为副本,调用方可安全修改。
func (l *PluginLoader) LoadByCategory(category string) []Plugin {
	return globalRegistry.ByCategory(category)
}

// LoadAll 返回全局 Registry 中所有已注册插件。
// 返回切片为副本,调用方可安全修改。
func (l *PluginLoader) LoadAll() []Plugin {
	return globalRegistry.List()
}

// LoadSelected 按名称列表返回插件,顺序与 names 一致。
// 未注册的名称会被跳过,并在日志中告警(WARN 级别)。
// 返回切片为新建切片,与 Registry 内部状态无关。
func (l *PluginLoader) LoadSelected(names []string) []Plugin {
	out := make([]Plugin, 0, len(names))
	for _, n := range names {
		if n == "" {
			continue
		}
		p := globalRegistry.Get(n)
		if p == nil {
			if l.log != nil {
				l.log.Warn("scanner.plugin_loader", "plugin not found: "+n)
			}
			continue
		}
		out = append(out, p)
	}
	return out
}
