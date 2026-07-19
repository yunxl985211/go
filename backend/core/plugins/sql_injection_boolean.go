// sql_injection_boolean.go 实现基于布尔的 SQL 盲注检测插件。
//
// 检测原理: 向查询参数分别注入恒真条件 "AND 1=1" 与恒假条件 "AND 1=2",
// 对比两个响应。若两者内容/长度显著差异,且 "AND 1=1" 响应接近原始基线,
// 则可判定 SQL 语句被拼接并被数据库执行,存在布尔型盲注漏洞。
package plugins

import (
	"fmt"
	"net/http"
	"strings"

	"shadowless/backend/core/scanner"
	"shadowless/backend/types"
)

// BooleanBasedSQLiPlugin 是基于布尔的 SQL 盲注检测插件。
type BooleanBasedSQLiPlugin struct{}

// booleanSQLiSuffixes 是布尔条件后缀模板,覆盖单引号/双引号/无引号
// 三种上下文,适用于数值与字符串参数。
// 用 {cond} 占位符表示替换 "1=1" 或 "1=2"。
var booleanSQLiSuffixes = []string{
	" AND {cond}-- -",
	"' AND {cond}-- -",
	"\" AND {cond}-- -",
	") AND {cond}-- -",
	"')) AND {cond}-- -",
	" AND {cond}#",
	"' AND {cond}#",
}

// booleanLengthThreshold 是判断两个响应"显著差异"的最小长度差(字节)。
const booleanLengthThreshold = 30

// booleanMaxLength 是请求 payload 数量上限,避免对单一参数发过多请求。
const booleanMaxLength = 8

// init 注册基于布尔的 SQL 注入插件。
func init() {
	Register(&BooleanBasedSQLiPlugin{})
}

// Name 返回插件唯一名称。
func (p *BooleanBasedSQLiPlugin) Name() string { return "sqli-boolean-based" }

// Description 返回插件的可读描述。
func (p *BooleanBasedSQLiPlugin) Description() string {
	return "向参数分别注入 AND 1=1 与 AND 1=2 条件,对比响应差异,以检测基于布尔的 SQL 盲注。"
}

// Category 返回插件分类。
func (p *BooleanBasedSQLiPlugin) Category() string { return "SQLi" }

// Severity 返回默认严重等级。
func (p *BooleanBasedSQLiPlugin) Severity() types.Severity { return types.SeverityHigh }

// SupportedServices 返回支持的服务列表。
func (p *BooleanBasedSQLiPlugin) SupportedServices() []string { return []string{"http", "https"} }

// Check 对当前目标执行基于布尔的 SQL 注入检测。
func (p *BooleanBasedSQLiPlugin) Check(ctx *scanner.ScanContext) ([]types.Vulnerability, error) {
	if !supportsHTTP(ctx) {
		return nil, nil
	}
	params := queryParamValues(ctx.URL)
	if len(params) == 0 {
		return nil, nil
	}

	headers := map[string]string{"Accept": "text/html,application/json;q=0.9"}
	// 取基线响应长度。
	_, baseBody, err := sendRequest(ctx, http.MethodGet, ctx.URL, "", headers)
	if err != nil {
		logDebug(ctx, p.Name(), fmt.Sprintf("基线请求失败: %v", err))
		return nil, nil
	}
	baseLen := len(baseBody)
	logDebug(ctx, p.Name(), fmt.Sprintf("基线响应长度 %d 字节", baseLen))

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
			found := p.detectOnValue(ctx, key, val, baseLen, headers)
			if found == nil {
				continue
			}
			sig := fmt.Sprintf("%s|%s", key, found.Payload)
			if seen[sig] {
				continue
			}
			seen[sig] = true
			evidence := fmt.Sprintf("参数 %q 注入 %q 后,1=1 响应长度=%d(状态码 %d),1=2 响应长度=%d(状态码 %d),基线长度=%d;显著差异表明 SQL 条件被拼接执行。",
				key, found.Payload, found.LenTrue, found.StatusCodeTrue,
				found.LenFalse, found.StatusCodeFalse, baseLen)
			vulns = append(vulns, newVuln(ctx, p.Name(),
				"基于布尔的 SQL 盲注 (参数: "+key+")",
				"目标参数在注入布尔条件后,恒真(1=1)与恒假(1=2)的响应内容存在显著差异,可被利用于逐字节盲注提取数据。",
				evidence,
				"GET "+withQueryParam(ctx.URL, key, val+found.Payload),
				truncateString(found.BodySample, 500),
				"使用参数化查询或预编译语句;对输入进行白名单校验与转义;敏感接口增加行为校验。",
				types.SeverityHigh))
			break
		}
	}
	return vulns, nil
}

// booleanResult 描述一次布尔对比的结果。
type booleanResult struct {
	Payload         string
	LenTrue         int
	LenFalse        int
	StatusCodeTrue  int
	StatusCodeFalse int
	BodySample      string
}

// detectOnValue 对指定参数值尝试所有布尔后缀模板,返回首个命中的结果。
// 返回 nil 表示未检出。
func (p *BooleanBasedSQLiPlugin) detectOnValue(ctx *scanner.ScanContext, key, val string, baseLen int, headers map[string]string) *booleanResult {
	tried := 0
	for _, tpl := range booleanSQLiSuffixes {
		if tried >= booleanMaxLength {
			break
		}
		if ctx.IsCancelled() {
			break
		}
		// 替换占位符构造两个 payload。
		truePayload := strings.ReplaceAll(tpl, "{cond}", "1=1")
		falsePayload := strings.ReplaceAll(tpl, "{cond}", "1=2")
		tried++

		trueURL := withQueryParam(ctx.URL, key, val+truePayload)
		falseURL := withQueryParam(ctx.URL, key, val+falsePayload)

		trueResp, trueBody, err := sendRequest(ctx, http.MethodGet, trueURL, "", headers)
		if err != nil {
			continue
		}
		if ctx.IsCancelled() {
			break
		}
		falseResp, falseBody, err := sendRequest(ctx, http.MethodGet, falseURL, "", headers)
		if err != nil {
			continue
		}
		lenTrue := len(trueBody)
		lenFalse := len(falseBody)
		// 命中条件: 两者长度差异超过阈值,且恒真响应更接近基线。
		diff := lenTrue - lenFalse
		if diff < 0 {
			diff = -diff
		}
		if diff < booleanLengthThreshold {
			continue
		}
		trueDev := lenTrue - baseLen
		if trueDev < 0 {
			trueDev = -trueDev
		}
		falseDev := lenFalse - baseLen
		if falseDev < 0 {
			falseDev = -falseDev
		}
		if trueDev > falseDev {
			continue
		}
		return &booleanResult{
			Payload:         truePayload,
			LenTrue:         lenTrue,
			LenFalse:        lenFalse,
			StatusCodeTrue:  trueResp.StatusCode,
			StatusCodeFalse: falseResp.StatusCode,
			BodySample:      falseBody,
		}
	}
	return nil
}
