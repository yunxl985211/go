// mutation.go 提供 Payload 变异函数,通过组合大小写翻转、SQL 注释插入、
// 编码转换与空字节插入等手段生成 payload 变种,用于绕过基于关键字或
// 签名匹配的 WAF 规则。
//
// 三个层级对应不同激进程度:
//   - MutateLow:    仅大小写翻转,变异最少,适合保守扫描。
//   - MutateMedium: 大小写翻转 + SQL 注释插入,中等绕过能力。
//   - MutateHigh:   大小写翻转 + SQL 注释插入 + URL 编码 + 空字节插入,
//                   最激进,变种数量最多。
//
// 所有变异函数均不修改输入字符串,可被并发安全调用。
// 为避免同一变种重复出现,返回结果会去重,但不保证顺序稳定。
package payloads

import (
	"net/url"
	"sort"

	"shadowless/backend/utils"
)

// MutationLevel 描述 payload 变异的激进程度。
type MutationLevel string

const (
	// MutationLow 保守变异:仅大小写翻转。
	MutationLow MutationLevel = "low"
	// MutationMedium 中等变异:大小写翻转 + SQL 注释插入。
	MutationMedium MutationLevel = "medium"
	// MutationHigh 激进变异:大小写翻转 + SQL 注释插入 + URL 编码 + 空字节插入。
	MutationHigh MutationLevel = "high"
)

// MutateLow 对 payload 进行保守变异,仅生成大小写翻转的若干变种。
// 始终包含原始 payload 作为第一个元素。
// 由于 utils.RandomCase 内部使用 rand,多次调用结果可能不同。
func MutateLow(payload string) []string {
	if payload == "" {
		return []string{""}
	}
	// 使用 map 去重,避免重复变种。
	seen := map[string]struct{}{payload: {}}
	out := []string{payload}
	// 生成 2 个大小写变种。
	for i := 0; i < 2; i++ {
		v := utils.RandomCase(payload)
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}

// MutateMedium 对 payload 进行中等变异,在大小写翻转基础上
// 额外插入 SQL 风格注释,生成更多变种。
// 始终包含原始 payload 作为第一个元素。
func MutateMedium(payload string) []string {
	if payload == "" {
		return []string{""}
	}
	seen := map[string]struct{}{payload: {}}
	out := []string{payload}
	// 1) 大小写变种。
	for i := 0; i < 2; i++ {
		v := utils.RandomCase(payload)
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	// 2) 注释插入变种(默认 /**/)。
	if c := utils.InsertComment(payload, "/**/"); c != payload {
		if _, ok := seen[c]; !ok {
			seen[c] = struct{}{}
			out = append(out, c)
		}
	}
	// 3) 大小写 + 注释组合变种。
	for i := 0; i < 2; i++ {
		v := utils.InsertComment(utils.RandomCase(payload), "/**/")
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}

// MutateHigh 对 payload 进行激进变异,在中等变异基础上额外加入
// URL 编码与空字节插入变种,生成最多数量的变种。
// 始终包含原始 payload 作为第一个元素。
func MutateHigh(payload string) []string {
	if payload == "" {
		return []string{""}
	}
	seen := map[string]struct{}{payload: {}}
	out := []string{payload}
	add := func(v string) {
		if v == "" {
			return
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	// 1) 大小写变种。
	for i := 0; i < 2; i++ {
		add(utils.RandomCase(payload))
	}
	// 2) 注释插入变种。
	add(utils.InsertComment(payload, "/**/"))
	// 3) 大小写 + 注释组合变种。
	for i := 0; i < 2; i++ {
		add(utils.InsertComment(utils.RandomCase(payload), "/**/"))
	}
	// 4) URL 编码变种(整串 URL 编码)。
	add(url.QueryEscape(payload))
	// 5) 大小写 + URL 编码变种。
	add(url.QueryEscape(utils.RandomCase(payload)))
	// 6) 空字节插入变种:在中间位置插入 NUL。
	mid := len(payload) / 2
	add(utils.InsertNullBytes(payload, []int{mid}))
	// 7) 大小写 + 空字节变种。
	add(utils.InsertNullBytes(utils.RandomCase(payload), []int{mid}))
	// 8) Unicode 转义变种。
	add(utils.ToUnicodeEscape(payload))
	return out
}

// Mutate 是 MutationLevel 的统一入口,根据 level 调用对应变异函数。
// 未识别的 level 一律按 MutateLow 处理。
func Mutate(payload string, level MutationLevel) []string {
	switch level {
	case MutationMedium:
		return MutateMedium(payload)
	case MutationHigh:
		return MutateHigh(payload)
	default:
		return MutateLow(payload)
	}
}

// ParseMutationLevel 将字符串解析为 MutationLevel。
// 输入 "low"/"medium"/"high"(大小写不敏感)时返回对应级别与 true,
// 否则返回 (MutationLow, false)。
func ParseMutationLevel(s string) (MutationLevel, bool) {
	switch normalizeMutation(s) {
	case "medium":
		return MutationMedium, true
	case "high":
		return MutationHigh, true
	case "low":
		return MutationLow, true
	}
	return MutationLow, false
}

// normalizeMutation 将输入规范化为小写并去除首尾空白。
func normalizeMutation(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c = c - 'A' + 'a'
		}
		out = append(out, c)
	}
	// 去除首尾空白。
	start, end := 0, len(out)
	for start < end && (out[start] == ' ' || out[start] == '\t') {
		start++
	}
	for end > start && (out[end-1] == ' ' || out[end-1] == '\t') {
		end--
	}
	return string(out[start:end])
}

// SortVariants 将 variants 按字典序排序并去重,返回新切片。
// 主要用于测试断言与稳定输出。
func SortVariants(variants []string) []string {
	seen := make(map[string]struct{}, len(variants))
	out := make([]string, 0, len(variants))
	for _, v := range variants {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}
