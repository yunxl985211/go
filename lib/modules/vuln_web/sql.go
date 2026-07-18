// Package vulnweb 中的 sql.go 提供 SQL 注入辅助函数与 Payload 库。
//
// 主要职责：
//   - 定义 SQL 注入 Payload 数据结构与上下文类型
//   - 提供内置 Payload 库的加载入口
//   - 提供基于上下文与基础 Payload 构造完整 Payload 的工具函数
package vulnweb

// SQLiContext 表示 SQL 注入的上下文类型。
type SQLiContext int

const (
	// SQLiCtxString 表示字符串上下文（payload 需闭合单引号）。
	SQLiCtxString SQLiContext = iota
	// SQLiCtxNumeric 表示数字上下文。
	SQLiCtxNumeric
	// SQLiCtxOrderBy 表示 ORDER BY 子句上下文。
	SQLiCtxOrderBy
	// SQLiCtxInline 表示内联注释上下文。
	SQLiCtxInline
)

// SQLPayload 表示一条 SQL 注入 Payload 定义。
type SQLPayload struct {
	// Name 表示 Payload 名称（如 boolean_based_single_quote）。
	Name string
	// Payload 表示原始 Payload 字符串。
	Payload string
	// DBType 表示目标数据库类型（mysql/mssql/oracle/postgresql，空表示通用）。
	DBType string
	// Context 表示该 Payload 适用的注入上下文。
	Context SQLiContext
	// Technique 表示注入技术（error/boolean/time/stacked/widebyte）。
	Technique string
}

// LoadSQLPayloads 加载内置的 SQL 注入 Payload 库，返回 Payload 列表。
func LoadSQLPayloads() []SQLPayload {
	// 骨架实现：返回空列表。
	return nil
}

// BuildSQLPayload 基于给定基础字符串与 Payload 定义构造完整的注入 Payload。
func BuildSQLPayload(base string, payload SQLPayload) string {
	// 骨架实现：直接返回基础字符串。
	_ = payload
	return base
}
