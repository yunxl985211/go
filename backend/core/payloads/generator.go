// Package payloads 提供无影扫描器的 Payload 字典加载与变异生成能力。
//
// Generator 从 embed 包加载内嵌的 payload 字典(sqli/xss/
// command_injection/path_traversal/xxe),并提供按分类获取与
// 按变异规则生成变种的能力。变异规则分 low/medium/high 三档,
// 由 payloads/mutation.go 实现。
//
// Generator 内部使用 sync.RWMutex 保护,可被并发安全调用。
package payloads

import (
	"fmt"
	"strings"
	"sync"

	"shadowless/backend/embed"
)

// canonicalCategories 是对外暴露的规范分类名到 embed 字典文件名的映射。
// 规范名采用 PascalCase,与 Plugin.Category() 风格一致;embed 字典文件
// 名采用小写下划线,与 backend/embed/payloads/*.txt 一致。
var canonicalCategories = map[string]string{
	"SQLi":          "sqli",
	"XSS":           "xss",
	"CmdInjection":  "command_injection",
	"PathTraversal": "path_traversal",
	"XXE":           "xxe",
}

// embedToCanonical 是 embed 字典文件名到规范分类名的反向映射,
// 由 init() 自动构造。
var embedToCanonical = func() map[string]string {
	m := make(map[string]string, len(canonicalCategories))
	for canon, emb := range canonicalCategories {
		m[emb] = canon
	}
	return m
}()

// Generator 是无影扫描器的 Payload 生成器,从 embed 加载 payload 字典
// 并提供按分类获取、按变异规则生成变种的能力。
//
// Generator 内部缓存已加载的字典以避免重复读取,所有方法协程安全。
type Generator struct {
	mu      sync.RWMutex
	loaded  bool
	byCanon map[string][]string // 规范分类 -> payloads
	byEmbed map[string][]string // embed 文件名 -> payloads(等价于 byCanon 的另一种 key)
}

// NewGenerator 创建一个新的 Generator,但不会自动加载。
// 调用方需随后调用 LoadFromEmbed 完成加载,或调用 MustLoad 在失败时 panic。
func NewGenerator() *Generator {
	return &Generator{
		byCanon: make(map[string][]string),
		byEmbed: make(map[string][]string),
	}
}

// LoadFromEmbed 调用 embed.Load() 加载内嵌 payload 字典并缓存到本 Generator。
// 重复调用是幂等的,会覆盖先前缓存。
// 若 embed.Load 失败,返回错误且 Generator 保持未加载状态。
func (g *Generator) LoadFromEmbed() error {
	if err := embed.Load(); err != nil {
		return fmt.Errorf("payloads: load embed: %w", err)
	}
	canon := make(map[string][]string, len(canonicalCategories))
	emb := make(map[string][]string, len(canonicalCategories))
	for canonicalName, embedName := range canonicalCategories {
		list := embed.Resources.Payloads(embedName)
		// 拷贝避免外部修改影响 embed 内部状态(其实 Payloads 已返回副本,但显式拷贝更稳妥)。
		cp := make([]string, len(list))
		copy(cp, list)
		canon[canonicalName] = cp
		emb[embedName] = cp
	}
	g.mu.Lock()
	g.byCanon = canon
	g.byEmbed = emb
	g.loaded = true
	g.mu.Unlock()
	return nil
}

// MustLoad 调用 LoadFromEmbed,在失败时 panic。
// 主要供需要确定性行为的初始化场景使用。
func (g *Generator) MustLoad() {
	if err := g.LoadFromEmbed(); err != nil {
		panic(err)
	}
}

// IsLoaded 返回 Generator 是否已完成 LoadFromEmbed。
func (g *Generator) IsLoaded() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.loaded
}

// GetPayloads 按分类返回 payload 列表。
// category 既支持规范名(SQLi/XSS/CmdInjection/PathTraversal/XXE),
// 也兼容 embed 文件名(sqli/xss/command_injection/path_traversal/xxe),
// 大小写不敏感(对规范名首字母大小写敏感的部分通过 normalize 处理)。
// 未识别的类别返回 nil。
// 返回切片为副本,调用方可安全修改。
func (g *Generator) GetPayloads(category string) []string {
	if category == "" {
		return nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	if list, ok := g.byCanon[category]; ok {
		out := make([]string, len(list))
		copy(out, list)
		return out
	}
	if list, ok := g.byEmbed[category]; ok {
		out := make([]string, len(list))
		copy(out, list)
		return out
	}
	// 大小写不敏感的兜底匹配。
	lower := strings.ToLower(category)
	for canon, list := range g.byCanon {
		if strings.ToLower(canon) == lower {
			out := make([]string, len(list))
			copy(out, list)
			return out
		}
	}
	for emb, list := range g.byEmbed {
		if strings.ToLower(emb) == lower {
			out := make([]string, len(list))
			copy(out, list)
			return out
		}
	}
	return nil
}

// Categories 返回所有可用的规范分类名,按字母序排列。
// 已加载时返回 ["CmdInjection","PathTraversal","SQLi","XSS","XXE"] 等。
// 未加载时返回空切片。
func (g *Generator) Categories() []string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]string, 0, len(g.byCanon))
	for c := range g.byCanon {
		out = append(out, c)
	}
	// 按字母序排序以稳定输出。
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j-1] > out[j]; j-- {
			out[j-1], out[j] = out[j], out[j-1]
		}
	}
	return out
}

// GenerateVariants 根据 mutation 规则对 payload 生成变种。
// mutation 取值为 "low"/"medium"/"high"(大小写不敏感),
// 未识别值按 "low" 处理。返回结果始终包含原始 payload,且去重。
// payload 为空时返回 [""]。
func (g *Generator) GenerateVariants(payload string, mutation string) []string {
	level, _ := ParseMutationLevel(mutation)
	return Mutate(payload, level)
}

// GenerateAllVariants 对给定 payload 列表批量生成变种。
// 对每个 payload 调用 GenerateVariants(payload, mutation),
// 合并所有结果并去重。未加载时返回 nil。
// mutation 取值同 GenerateVariants。
func (g *Generator) GenerateAllVariants(payloads []string, mutation string) []string {
	if len(payloads) == 0 {
		return nil
	}
	level, _ := ParseMutationLevel(mutation)
	seen := make(map[string]struct{})
	out := make([]string, 0, len(payloads)*2)
	for _, p := range payloads {
		for _, v := range Mutate(p, level) {
			if v == "" {
				continue
			}
			if _, ok := seen[v]; ok {
				continue
			}
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}

// Count 返回指定分类下的 payload 数量。
// 未识别的类别返回 0。未加载时返回 0。
func (g *Generator) Count(category string) int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if list, ok := g.byCanon[category]; ok {
		return len(list)
	}
	if list, ok := g.byEmbed[category]; ok {
		return len(list)
	}
	return 0
}

// CanonicalName 返回 embed 字典文件名对应的规范分类名,
// 或规范分类名对应的 embed 字典文件名。
// 输入无法识别时返回空字符串。
// 例如:
//
//	CanonicalName("sqli")             // -> "SQLi"
//	CanonicalName("SQLi")             // -> "sqli"
//	CanonicalName("command_injection") // -> "CmdInjection"
func CanonicalName(name string) string {
	if n, ok := canonicalCategories[name]; ok {
		return n
	}
	if n, ok := embedToCanonical[name]; ok {
		return n
	}
	return ""
}
