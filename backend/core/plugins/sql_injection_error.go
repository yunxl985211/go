// sql_injection_error.go 实现基于错误的 SQL 注入检测插件。
//
// 检测原理: 向查询参数注入单引号、双引号、反斜杠等破坏性字符,
// 触发数据库解析错误,然后检查响应体中是否出现 MySQL/PostgreSQL/
// MSSQL/Oracle/SQLite 等数据库的报错关键字,从而判断是否存在 SQL 注入漏洞。
//
// Payload 优先从内嵌字典(embed/payloads/sqli.txt)加载,失败时回退到内置候选集。
package plugins

import (
	"fmt"
	"net/http"
	"strings"

	"shadowless/backend/core/scanner"
	"shadowless/backend/types"
)

// ErrorBasedSQLiPlugin 是基于错误的 SQL 注入检测插件。
type ErrorBasedSQLiPlugin struct{}

// sqlErrorKeywords 是常见数据库的报错关键字,大小写不敏感匹配。
// 涵盖 MySQL、PostgreSQL、MSSQL、Oracle、SQLite、DB2、Informix 等。
var sqlErrorKeywords = []string{
	// MySQL
	"SQL syntax", "mysql_fetch", "mysql_numrows", "You have an error in your SQL syntax",
	"mysqli_query", "MySQLException", "valid MySQL result", "MySQL server version",
	// PostgreSQL
	"PG_ERROR", "psql:", "PostgreSQL query failed", "valid PostgreSQL result",
	"pg_query", "pg_exec", "pg_send_query",
	// MSSQL
	"Microsoft SQL Server", "ODBC SQL Server Driver", "OLE DB Provider SQL",
	"SQLServer JDBC Driver", "Unclosed quotation mark", "sqlsrv_query",
	"Incorrect syntax near",
	// Oracle
	"ORA-", "Oracle error", "Oracle ODBC", "OracleException",
	"quoted string not properly terminated",
	// SQLite
	"SQLite3::query", "SQLITE_ERROR", "[SQLITE_ERROR]",
	"sqlite_query", "sqlite_array_query", "SQLite3::exec",
	// 其他
	"DB2 SQL error", "Sybase", "Informix", "ODBC Microsoft Access Driver",
	"Incorrect integer value",
}

// errorSQLiFallbackPayloads 是从内嵌字典加载失败时使用的回退 payload。
// 仅包含破坏性字符,不含 SLEEP/WAITFOR/BENCHMARK 等时间盲注 payload。
var errorSQLiFallbackPayloads = []string{
	"'",
	"\"",
	"\\",
	"';",
	"\";",
	"`",
	"'\"",
	"' AND '1'='1",
	"' AND '1'='2",
	"1'",
}

// init 将基于错误的 SQL 注入检测插件注册到全局 Registry。
func init() {
	Register(&ErrorBasedSQLiPlugin{})
}

// Name 返回插件唯一名称。
func (p *ErrorBasedSQLiPlugin) Name() string { return "sqli-error-based" }

// Description 返回插件的可读描述。
func (p *ErrorBasedSQLiPlugin) Description() string {
	return "向查询参数注入单引号、双引号等破坏性字符,检查响应中是否包含数据库报错关键字,以检测基于错误的 SQL 注入漏洞。"
}

// Category 返回插件分类。
func (p *ErrorBasedSQLiPlugin) Category() string { return "SQLi" }

// Severity 返回默认严重等级。
func (p *ErrorBasedSQLiPlugin) Severity() types.Severity { return types.SeverityHigh }

// SupportedServices 返回支持的服务列表。
func (p *ErrorBasedSQLiPlugin) SupportedServices() []string { return []string{"http", "https"} }

// Check 对当前目标执行基于错误的 SQL 注入检测。
// 不适用于非 HTTP 服务时返回 nil, nil。
func (p *ErrorBasedSQLiPlugin) Check(ctx *scanner.ScanContext) ([]types.Vulnerability, error) {
	if !supportsHTTP(ctx) {
		return nil, nil
	}
	params := queryParamValues(ctx.URL)
	if len(params) == 0 {
		return nil, nil
	}

	// 从内嵌字典加载破坏性 payload,过滤掉时间盲注 payload。
	candidates := p.selectCandidates()
	logDebug(ctx, p.Name(), fmt.Sprintf("已加载 %d 条破坏性 payload,将测试 %d 个参数", len(candidates), len(params)))

	var vulns []types.Vulnerability
	seen := make(map[string]bool)
	headers := map[string]string{"Accept": "text/html,application/json;q=0.9"}

	for key, vals := range params {
		if ctx.IsCancelled() {
			break
		}
		if len(vals) == 0 {
			vals = []string{""}
		}
		for _, val := range vals {
			found := false
			for _, payload := range candidates {
				if ctx.IsCancelled() {
					break
				}
				injected := withQueryParam(ctx.URL, key, val+payload)
				resp, body, err := sendRequest(ctx, http.MethodGet, injected, "", headers)
				if err != nil {
					logDebug(ctx, p.Name(), fmt.Sprintf("请求失败 %s=%s: %v", key, payload, err))
					continue
				}
				if !containsAnyFold(body, sqlErrorKeywords) {
					continue
				}
				sig := fmt.Sprintf("%s|%s|%d", key, payload, resp.StatusCode)
				if seen[sig] {
					continue
				}
				seen[sig] = true
				snippet := p.snippetAround(body, sqlErrorKeywords)
				evidence := fmt.Sprintf("参数 %q 注入 %q 后响应(状态码 %d)包含数据库报错: %s",
					key, payload, resp.StatusCode, snippet)
				vulns = append(vulns, newVuln(ctx, p.Name(),
					"基于错误的 SQL 注入 (参数: "+key+")",
					"目标参数在注入破坏性字符后返回了数据库原生报错信息,可被利用于枚举数据库结构与敏感数据。",
					evidence,
					"GET "+injected,
					truncateString(body, 500),
					"使用参数化查询或预编译语句(Prepared Statement),严禁拼接 SQL;对输入进行白名单校验与转义;关闭生产环境的详细错误输出。",
					types.SeverityHigh))
				found = true
				break // 参数已检出,跳到下一个参数
			}
			if found {
				break
			}
		}
	}
	return vulns, nil
}

// selectCandidates 从内嵌 SQLi 字典中选取破坏性 payload,
// 过滤掉 SLEEP/WAITFOR/BENCHMARK 等时间盲注 payload,
// 限制总数以控制请求数量。失败时回退到内置候选集。
func (p *ErrorBasedSQLiPlugin) selectCandidates() []string {
	loaded := getGenerator().GetPayloads("SQLi")
	candidates := make([]string, 0, len(loaded))
	for _, pl := range loaded {
		up := strings.ToUpper(pl)
		if strings.Contains(up, "SLEEP") ||
			strings.Contains(up, "WAITFOR") ||
			strings.Contains(up, "BENCHMARK") {
			continue
		}
		candidates = append(candidates, pl)
		if len(candidates) >= 12 {
			break
		}
	}
	if len(candidates) == 0 {
		return errorSQLiFallbackPayloads
	}
	return candidates
}

// snippetAround 返回 body 中首个报错关键字周围的片段,便于人工核查。
func (p *ErrorBasedSQLiPlugin) snippetAround(body string, keywords []string) string {
	idx := indexOfAnyFold(body, keywords)
	if idx < 0 {
		return ""
	}
	start := idx - 60
	if start < 0 {
		start = 0
	}
	end := idx + 120
	if end > len(body) {
		end = len(body)
	}
	return truncateString(body[start:end], 200)
}
