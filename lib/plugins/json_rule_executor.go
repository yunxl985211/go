// Package plugins 文件 json_rule_executor.go：JSON 规则执行器。
//
// 主要职责：
//   - 解析 JSON 格式漏洞检测规则
//   - 对指定目标执行 JSON 规则并返回检测结果
package plugins

// JSONRule 是 JSON 格式漏洞检测规则结构。
type JSONRule struct {
	Name   string `json:"name"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Match  string `json:"match"`
}

// JSONRuleExecutor 是 JSON 规则执行器。
type JSONRuleExecutor struct{}

// NewJSONRuleExecutor 创建 JSON 规则执行器实例。
func NewJSONRuleExecutor() *JSONRuleExecutor {
	return &JSONRuleExecutor{}
}

// Execute 对指定目标执行 JSON 规则，返回检测结果。
func (e *JSONRuleExecutor) Execute(rule JSONRule, target string) (Result, error) {
	// 骨架实现：后续发送请求并匹配响应
	return Result{}, nil
}

// ParseRule 解析 JSON 规则字节流为结构化规则对象。
func (e *JSONRuleExecutor) ParseRule(data []byte) (JSONRule, error) {
	// 骨架实现：后续用 encoding/json 解析
	return JSONRule{}, nil
}
