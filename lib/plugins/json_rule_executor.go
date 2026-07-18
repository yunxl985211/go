// Package plugins 提供 JSON 规则执行器。
// 本文件解析并执行 JSON 格式的漏洞检测规则，
// 规则结构包含 request、matcher、extractor 三段式定义。
package plugins

// JSONRuleExecutor 是 JSON 规则执行器，解析并执行 JSON 格式漏洞检测规则。
type JSONRuleExecutor struct {
	// ruleCache JSON 规则缓存（key 为规则名，value 为解析后的规则结构）
	ruleCache map[string]any
}

// NewJSONRuleExecutor 创建并返回一个 JSONRuleExecutor 实例。
func NewJSONRuleExecutor() *JSONRuleExecutor {
	// TODO: 初始化规则缓存
	return &JSONRuleExecutor{}
}

// Execute 对指定目标执行 JSON 检测规则，返回检测结果。
// 实现 RuleExecutor 接口。
func (j *JSONRuleExecutor) Execute(target string, rule any) (Result, error) {
	// TODO: 1. 将 rule 序列化为 JSON 结构（包含 request、matcher、extractor）
	// TODO: 2. 根据 request 构造 HTTP 请求（method、path、headers、body）
	// TODO: 3. 发送请求并获取响应
	// TODO: 4. 应用 matcher 规则匹配响应（status、header、body 关键字/正则）
	// TODO: 5. 应用 extractor 提取关键信息
	// TODO: 6. 根据 matcher 命中情况封装 Result 返回
	return Result{}, nil
}

// LoadRule 加载并缓存 JSON 规则文件。
func (j *JSONRuleExecutor) LoadRule(path string) error {
	// TODO: 读取规则文件，使用 encoding/json 反序列化
	// TODO: 校验规则字段完整性（name、request、matcher）
	// TODO: 缓存规则
	return nil
}

// Name 返回执行器名称，实现 Plugin 接口。
func (j *JSONRuleExecutor) Name() string {
	// TODO: 返回固定名称 "json-rule-executor"
	return ""
}

// Version 返回执行器版本，实现 Plugin 接口。
func (j *JSONRuleExecutor) Version() string {
	// TODO: 返回执行器版本号
	return ""
}

// Type 返回插件类型，实现 Plugin 接口。
func (j *JSONRuleExecutor) Type() PluginType {
	// TODO: 返回 PluginTypeJSONRule
	return PluginTypeJSONRule
}

// Init 初始化执行器资源，实现 Plugin 接口。
func (j *JSONRuleExecutor) Init() error {
	// TODO: 初始化 HTTP 客户端与规则缓存
	return nil
}

// Close 释放执行器资源，实现 Plugin 接口。
func (j *JSONRuleExecutor) Close() error {
	// TODO: 清空规则缓存
	return nil
}
