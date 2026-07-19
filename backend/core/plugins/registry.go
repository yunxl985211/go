// Package plugins 是无影扫描器各具体漏洞检测插件的入口与公共聚合包。
//
// 为避免循环依赖,Plugin 接口与全局注册表均定义在 scanner 包中
// (见 backend/core/scanner/plugin.go)。本包仅提供薄封装的 Register
// 函数,转发到 scanner.RegisterPlugin,供各具体插件子包在自己的
// init() 中调用,例如:
//
//	func init() {
//	    plugins.Register(&ErrorBasedSQLiPlugin{})
//	}
//
// 本包不维护独立的插件注册表。
package plugins

import (
	"shadowless/backend/core/scanner"
)

// Register 将插件 p 注册到 scanner 全局 Registry。
// 薄封装,等价于 scanner.RegisterPlugin(p)。
//
// 各具体插件包应在 init() 中调用本函数完成自注册,
// 以便扫描启动时 PluginLoader 能按服务/类别加载到它们。
// p 为 nil 或 Name 为空时忽略。
func Register(p scanner.Plugin) {
	scanner.RegisterPlugin(p)
}

// Get 按名称从 scanner 全局 Registry 获取插件。
// 薄封装,等价于 scanner.GetPlugin(name)。
func Get(name string) scanner.Plugin {
	return scanner.GetPlugin(name)
}

// List 返回 scanner 全局 Registry 中所有插件。
// 薄封装,等价于 scanner.ListPlugins()。
func List() []scanner.Plugin {
	return scanner.ListPlugins()
}

// ByCategory 返回 scanner 全局 Registry 中指定分类的插件。
// 薄封装,等价于 scanner.PluginsByCategory(cat)。
func ByCategory(cat string) []scanner.Plugin {
	return scanner.PluginsByCategory(cat)
}

// ByService 返回 scanner 全局 Registry 中支持指定服务的插件。
// 薄封装,等价于 scanner.PluginsByService(svc)。
func ByService(svc string) []scanner.Plugin {
	return scanner.PluginsByService(svc)
}
