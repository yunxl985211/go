// plugin.go 定义漏洞检测插件接口 Plugin 与全局注册表 Registry。
//
// 为避免循环依赖(plugins 包实现接口需引用 ScanContext,
// scanner 包提供注册表又需引用 Plugin 接口),Plugin 接口与本注册表
// 均定义在 scanner 包中。各具体插件包在 init() 中调用
// scanner.RegisterPlugin 完成注册,无需自行维护注册表。
package scanner

import (
	"sort"
	"sync"

	"shadowless/backend/types"
)

// Plugin 描述漏洞检测插件接口。每个插件负责针对一类漏洞
// (SQLi/XSS/命令注入/...)对一个目标进行检测,返回发现的漏洞列表。
// 插件实现需在 init() 中调用 RegisterPlugin 完成注册,
// 以便 PluginLoader 在扫描启动时按服务/类别加载。
type Plugin interface {
	// Name 返回插件唯一名称,如 "sqli-error-based"。
	Name() string
	// Description 返回插件的可读描述,便于在前端展示。
	Description() string
	// Category 返回插件所属漏洞分类,如 "SQLi"、"XSS"、"CmdInjection"、
	// "SSRF"、"XXE"、"PathTraversal"、"OpenRedirect"、"JWT"、
	// "Unauth"、"InfoLeak"、"CORS"、"CSRF" 等。
	Category() string
	// Severity 返回插件默认严重程度,实际漏洞可由插件在 Check 中覆盖。
	Severity() types.Severity
	// SupportedServices 返回插件支持的服务列表,如 ["http","https"]。
	// 调用方据此筛选适用于当前目标的插件。
	SupportedServices() []string
	// Check 对 ctx 描述的目标执行检测,返回发现的漏洞列表。
	// 若插件不适用当前目标,应返回 nil, nil。
	Check(ctx *ScanContext) ([]types.Vulnerability, error)
}

// Registry 是插件全局注册表,维护已注册插件并支持
// 按名称、分类、服务查询。Registry 内部使用 sync.RWMutex 保护,
// 可被并发安全调用。
type Registry struct {
	mu      sync.RWMutex
	plugins map[string]Plugin
	ordered []Plugin // 保持注册顺序,便于稳定枚举。
}

// NewRegistry 创建一个空的 Registry。
func NewRegistry() *Registry {
	return &Registry{plugins: make(map[string]Plugin)}
}

// Register 注册插件 p 到注册表。重复注册同名插件会覆盖旧的实例。
// p 为 nil 或 Name 为空时忽略。
func (r *Registry) Register(p Plugin) {
	if p == nil {
		return
	}
	name := p.Name()
	if name == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.plugins[name]; !exists {
		r.ordered = append(r.ordered, p)
	} else {
		// 替换 ordered 中对应位置的实例,保持注册顺序。
		for i, ex := range r.ordered {
			if ex.Name() == name {
				r.ordered[i] = p
				break
			}
		}
	}
	r.plugins[name] = p
}

// Get 按名称获取插件,未注册时返回 nil。
func (r *Registry) Get(name string) Plugin {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.plugins[name]
}

// List 返回所有已注册插件,按注册顺序排列。
// 返回切片为副本,调用方可安全修改。
func (r *Registry) List() []Plugin {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Plugin, len(r.ordered))
	copy(out, r.ordered)
	return out
}

// ByCategory 返回指定分类下的所有插件,按注册顺序排列。
// 大小写敏感,与 Plugin.Category() 返回值匹配。
func (r *Registry) ByCategory(cat string) []Plugin {
	if cat == "" {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Plugin, 0)
	for _, p := range r.ordered {
		if p.Category() == cat {
			out = append(out, p)
		}
	}
	return out
}

// ByService 返回支持指定服务的所有插件,按注册顺序排列。
// 大小写敏感,与 Plugin.SupportedServices() 返回值匹配。
func (r *Registry) ByService(svc string) []Plugin {
	if svc == "" {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Plugin, 0)
	for _, p := range r.ordered {
		for _, s := range p.SupportedServices() {
			if s == svc {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

// Names 返回所有已注册插件的名称,按字母序排列。
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.plugins))
	for n := range r.plugins {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// Count 返回已注册插件数量。
func (r *Registry) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.plugins)
}

// globalRegistry 是包级默认 Registry,供 RegisterPlugin/GetPlugin 等
// 包级便捷函数使用。各具体插件包在 init() 中调用 RegisterPlugin 完成注册。
var globalRegistry = NewRegistry()

// RegisterPlugin 将插件 p 注册到全局 Registry。
// 包级便捷函数,等价于 globalRegistry.Register(p)。
// 主要供各插件包在 init() 中调用。
func RegisterPlugin(p Plugin) {
	globalRegistry.Register(p)
}

// GetPlugin 按名称从全局 Registry 获取插件。
// 未注册时返回 nil。
func GetPlugin(name string) Plugin {
	return globalRegistry.Get(name)
}

// ListPlugins 返回全局 Registry 中所有插件,按注册顺序排列。
func ListPlugins() []Plugin {
	return globalRegistry.List()
}

// PluginsByCategory 返回全局 Registry 中指定分类的插件。
func PluginsByCategory(cat string) []Plugin {
	return globalRegistry.ByCategory(cat)
}

// PluginsByService 返回全局 Registry 中支持指定服务的插件。
func PluginsByService(svc string) []Plugin {
	return globalRegistry.ByService(svc)
}

// GlobalRegistry 返回全局 Registry 实例。
// 主要供测试与高级用法使用,业务代码应优先使用包级便捷函数。
func GlobalRegistry() *Registry {
	return globalRegistry
}
