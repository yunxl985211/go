// sql_injection_time.go 实现基于时间的盲注 SQL 注入检测插件。
//
// 检测原理: 向查询参数注入会触发数据库延时的 payload
// (如 MySQL 的 SLEEP(5)、MSSQL 的 WAITFOR DELAY '0:0:5'、
// PostgreSQL 的 pg_sleep(5)),测量响应时间是否较基线请求显著延长。
// 若延长幅度与注入的延时时长一致,可判定存在基于时间的 SQL 注入。
package plugins

import (
	"fmt"
	"net/http"
	"time"

	"shadowless/backend/core/scanner"
	"shadowless/backend/types"
)

// TimeBasedSQLiPlugin 是基于时间的 SQL 注入检测插件。
type TimeBasedSQLiPlugin struct{}

// timeSQLiPayloads 是覆盖多种数据库的时间盲注 payload。
// 每个 payload 预期产生约 5 秒延时。
var timeSQLiPayloads = []string{
	"' AND SLEEP(5)-- -",
	"' AND SLEEP(5)#",
	"1' AND SLEEP(5)-- -",
	"1' AND (SELECT * FROM (SELECT(SLEEP(5)))a)-- -",
	"' AND IF(1=1,SLEEP(5),0)-- -",
	"'; WAITFOR DELAY '0:0:5'-- -",
	"'; SELECT pg_sleep(5)-- -",
	"' AND (SELECT CASE WHEN (1=1) THEN pg_sleep(5) ELSE 0 END)-- -",
	"1; WAITFOR DELAY '0:0:5'-- -",
	"'; IF(1=1) WAITFOR DELAY '0:0:5'-- -",
}

// timeSQLiDelayThreshold 是判定为时间盲注所需的最小延时差。
const timeSQLiDelayThreshold = 4 * time.Second

// timeSQLiBaselineTimeout 是基线请求的最大超时,超过则视为不可靠。
const timeSQLiBaselineTimeout = 8 * time.Second

// init 注册基于时间的 SQL 注入插件。
func init() {
	Register(&TimeBasedSQLiPlugin{})
}

// Name 返回插件唯一名称。
func (p *TimeBasedSQLiPlugin) Name() string { return "sqli-time-based" }

// Description 返回插件的可读描述。
func (p *TimeBasedSQLiPlugin) Description() string {
	return "通过注入 SLEEP/WAITFOR DELAY/pg_sleep 等延时 payload,测量响应时间是否较基线延长,以检测基于时间的 SQL 盲注。"
}

// Category 返回插件分类。
func (p *TimeBasedSQLiPlugin) Category() string { return "SQLi" }

// Severity 返回默认严重等级。
func (p *TimeBasedSQLiPlugin) Severity() types.Severity { return types.SeverityHigh }

// SupportedServices 返回支持的服务列表。
func (p *TimeBasedSQLiPlugin) SupportedServices() []string { return []string{"http", "https"} }

// Check 对当前目标执行基于时间的 SQL 注入检测。
func (p *TimeBasedSQLiPlugin) Check(ctx *scanner.ScanContext) ([]types.Vulnerability, error) {
	if !supportsHTTP(ctx) {
		return nil, nil
	}
	params := queryParamValues(ctx.URL)
	if len(params) == 0 {
		return nil, nil
	}

	// 先获取基线响应耗时。
	baseline, baselineDur, err := p.measureBaseline(ctx)
	if err != nil {
		logDebug(ctx, p.Name(), fmt.Sprintf("基线请求失败: %v", err))
		return nil, nil
	}
	logDebug(ctx, p.Name(), fmt.Sprintf("基线耗时 %v,状态码 %d", baselineDur, baseline.StatusCode))

	// 基线请求若已超过延时阈值,说明目标响应缓慢,无法可靠测量延时。
	if baselineDur >= timeSQLiDelayThreshold {
		logWarn(ctx, p.Name(), "基线响应过慢,跳过时间盲注检测")
		return nil, nil
	}

	headers := map[string]string{"Accept": "text/html,application/json;q=0.9"}
	var vulns []types.Vulnerability
	seen := make(map[string]bool)

	for key, vals := range params {
		if ctx.IsCancelled() {
			break
		}
		if len(vals) == 0 {
			vals = []string{""}
		}
		for _, val := range vals {
			found := false
			for _, payload := range timeSQLiPayloads {
				if ctx.IsCancelled() {
					break
				}
				injected := withQueryParam(ctx.URL, key, val+payload)
				start := time.Now()
				resp, body, err := sendRequest(ctx, http.MethodGet, injected, "", headers)
				elapsed := time.Since(start)
				if err != nil {
					logDebug(ctx, p.Name(), fmt.Sprintf("请求失败 %s=%s: %v", key, payload, err))
					continue
				}
				delay := elapsed - baselineDur
				if delay < timeSQLiDelayThreshold {
					continue
				}
				sig := fmt.Sprintf("%s|%s", key, payload)
				if seen[sig] {
					continue
				}
				seen[sig] = true
				evidence := fmt.Sprintf("参数 %q 注入 %q 后响应耗时 %v(基线 %v,延时差 %v,状态码 %d)",
					key, payload, elapsed, baselineDur, delay, resp.StatusCode)
				vulns = append(vulns, newVuln(ctx, p.Name(),
					"基于时间的 SQL 盲注 (参数: "+key+")",
					"目标参数在注入延时 payload 后响应时间显著延长,推断 SQL 语句已拼接并被数据库执行,可被利用于盲注提取数据。",
					evidence,
					"GET "+injected,
					truncateString(body, 500),
					"使用参数化查询或预编译语句;对输入进行白名单校验与转义;对延时类操作做最小权限限制。",
					types.SeverityHigh))
				found = true
				break
			}
			if found {
				break
			}
		}
	}
	return vulns, nil
}

// measureBaseline 向原始 URL 发送一次请求并测量响应耗时,作为基线对照。
func (p *TimeBasedSQLiPlugin) measureBaseline(ctx *scanner.ScanContext) (*http.Response, time.Duration, error) {
	headers := map[string]string{"Accept": "text/html,application/json;q=0.9"}
	start := time.Now()
	resp, _, err := sendRequest(ctx, http.MethodGet, ctx.URL, "", headers)
	if err != nil {
		return nil, 0, err
	}
	return resp, time.Since(start), nil
}
