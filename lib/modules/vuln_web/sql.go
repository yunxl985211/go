// Package vuln_web 实现 GOSM Web 漏洞扫描模块。
//
// sql.go 实现 SQL 注入检测的共享类型与辅助工具，
// 被 sql_injection.go 使用，包含注入类型枚举、Payload 模型与响应判定工具。
package vuln_web

// SQLInjectType 表示 SQL 注入的具体子类型。
type SQLInjectType int

const (
	// SQLInjectErrorBased 表示基于报错的 SQL 注入。
	SQLInjectErrorBased SQLInjectType = iota
	// SQLInjectBooleanBlind 表示布尔型盲注。
	SQLInjectBooleanBlind
	// SQLInjectTimeBlind 表示基于时间的盲注。
	SQLInjectTimeBlind
	// SQLInjectStacked 表示堆叠注入。
	SQLInjectStacked
	// SQLInjectWideByte 表示宽字节注入。
	SQLInjectWideByte
)

// String 返回注入类型的人类可读名称。
func (t SQLInjectType) String() string {
	// TODO: 返回枚举名映射字符串
	switch t {
	case SQLInjectErrorBased:
		return "error-based"
	case SQLInjectBooleanBlind:
		return "boolean-blind"
	case SQLInjectTimeBlind:
		return "time-blind"
	case SQLInjectStacked:
		return "stacked"
	case SQLInjectWideByte:
		return "wide-byte"
	default:
		return "unknown"
	}
}

// SQLPayload 表示单个 SQL 注入测试 Payload。
type SQLPayload struct {
	// Type 注入类型。
	Type SQLInjectType
	// DBType 适配的数据库类型（mysql/mssql/oracle/postgres/universal）。
	DBType string
	// Payload 具体的注入 Payload 字符串。
	Payload string
	// ExpectPattern 命中判定使用的正则或字符串。
	ExpectPattern string
	// ExpectDelay 时间盲注期望的延迟阈值（毫秒）。
	ExpectDelay int
}

// SQLDBType 表示目标数据库类型枚举。
type SQLDBType int

const (
	// SQLDBUnknown 表示数据库类型未知，使用通用 Payload。
	SQLDBUnknown SQLDBType = iota
	// SQLDBMySQL 表示 MySQL 数据库。
	SQLDBMySQL
	// SQLDBMSSQL 表示 Microsoft SQL Server。
	SQLDBMSSQL
	// SQLDBOracle 表示 Oracle 数据库。
	SQLDBOracle
	// SQLDBPostgres 表示 PostgreSQL 数据库。
	SQLDBPostgres
	// SQLDBSQLite 表示 SQLite 数据库。
	SQLDBSQLite
)

// SQLErrorPattern 表示数据库报错特征模式，用于识别报错注入。
type SQLErrorPattern struct {
	// DBType 数据库类型。
	DBType SQLDBType
	// Pattern 报错关键字正则（如 "SQL syntax.*MySQL"、"ORA-\d+"）。
	Pattern string
}

// sqlErrorPatterns 内置的数据库报错特征库。
var sqlErrorPatterns = []SQLErrorPattern{
	// TODO: 补充各数据库典型报错特征正则
	{DBType: SQLDBMySQL, Pattern: `SQL syntax.*MySQL`},
	{DBType: SQLDBMSSQL, Pattern: `Unclosed quotation mark`},
	{DBType: SQLDBOracle, Pattern: `ORA-\d{5}`},
	{DBType: SQLDBPostgres, Pattern: `PostgreSQL.*ERROR`},
	{DBType: SQLDBSQLite, Pattern: `SQLite3::query`},
}

// loadSQLPayloads 加载内置 SQL 注入 Payload 库（300+ 条）。
func loadSQLPayloads() []SQLPayload {
	// TODO: 从 embed 资源加载完整 Payload 列表
	// TODO: 涵盖五种注入类型与五种数据库
	return []SQLPayload{
		{Type: SQLInjectErrorBased, DBType: "mysql", Payload: "'", ExpectPattern: `SQL syntax`},
		{Type: SQLInjectBooleanBlind, DBType: "universal", Payload: "AND 1=1", ExpectPattern: ""},
		{Type: SQLInjectTimeBlind, DBType: "mysql", Payload: "SLEEP(5)", ExpectPattern: "", ExpectDelay: 5000},
	}
}

// matchSQLError 判断响应中是否包含 SQL 报错特征。
func matchSQLError(response string) (bool, SQLDBType) {
	// TODO: 遍历 sqlErrorPatterns 检测响应是否匹配
	// TODO: 返回是否命中与对应数据库类型
	_ = response
	return false, SQLDBUnknown
}

