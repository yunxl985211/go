// pipeline.go 实现基于 DSL 的 Evasion Pipeline 执行器,串联多个 Evasion 步骤
// 以构造复合 WAF 规避流水线。
//
// Pipeline 通过 RegisterEvasion 注册绕过技术,Execute 按 steps 顺序应用变换,
// FromDSL/ToDSL 提供 DSL 字符串与 Pipeline 之间的相互转换。
//
// DSL 格式: 以 " -> " 分隔的多个 Evasion 名称,例如:
//
//	url_encode -> random_case -> insert_null_bytes
//
// 每个名称必须已通过 RegisterEvasion 注册,否则 FromDSL 返回错误。
// DSL 中可以使用 "evasion_name(params)" 形式传递参数,例如:
//
//	encoder(algorithm=url,iterations=2) -> random_case
//
// params 以 key=value 形式指定,逗号分隔;值会被尝试解析为 int/bool/string。
package waf_bypass

import (
	"fmt"
	"strconv"
	"strings"

	"shadowless/backend/logger"
	"shadowless/backend/types"
)

// Pipeline 是 Evasion 流水线执行器,持有步骤列表与已注册的 Evasion 实现。
//
// Pipeline 自身不可变(在 Execute 调用前完成 steps 与 executor 注册),
// 可被并发安全调用 Execute。
type Pipeline struct {
	// steps 流水线中的步骤序列,按顺序执行。
	steps []types.EvasionStep
	// executor 已注册的 Evasion 实现映射,name -> Evasion。
	executor map[string]Evasion
	// log 用于输出调试日志,可为 nil。
	log *logger.Hub
}

// NewPipeline 创建一个空的 Pipeline 实例,不带任何注册的 Evasion。
// 调用方可通过 RegisterEvasion 自定义注册,或使用 NewDefaultPipeline 获取
// 已注册所有内置 Evasion 的实例。
func NewPipeline(log *logger.Hub) *Pipeline {
	return &Pipeline{
		executor: make(map[string]Evasion),
		log:      log,
	}
}

// NewDefaultPipeline 创建一个已注册所有内置 Evasion 实现的 Pipeline。
// 内置 Evasion 包括: random_case、keyword_replace、hpp、chunked_transfer、
// protocol_confusion、content_type_switch、fragment_injection、null_byte、
// comment_insertion、unicode、encoder。
func NewDefaultPipeline(log *logger.Hub) *Pipeline {
	p := NewPipeline(log)
	p.RegisterEvasion(RandomCaseEvasion{})
	p.RegisterEvasion(KeywordReplaceEvasion{})
	p.RegisterEvasion(HPPEvasion{})
	p.RegisterEvasion(ChunkedTransferEvasion{})
	p.RegisterEvasion(NewProtocolConfusionEvasion())
	p.RegisterEvasion(ContentTypeSwitchEvasion{})
	p.RegisterEvasion(FragmentInjectionEvasion{})
	p.RegisterEvasion(NullByteEvasion{})
	p.RegisterEvasion(CommentInsertionEvasion{})
	p.RegisterEvasion(UnicodeEvasion{})
	p.RegisterEvasion(NewEncoderEvasion())
	return p
}

// RegisterEvasion 注册一个 Evasion 实现到 Pipeline,后续可通过名称引用。
// 重复注册同名 Evasion 会覆盖先前注册。
// 传入 nil 会被忽略。
func (p *Pipeline) RegisterEvasion(e Evasion) {
	if p == nil || e == nil {
		return
	}
	if p.executor == nil {
		p.executor = make(map[string]Evasion)
	}
	p.executor[e.Name()] = e
}

// SetSteps 设置 Pipeline 的执行步骤序列。
// 调用方应在 Execute 前设置;运行时修改 steps 不影响已开始的 Execute。
func (p *Pipeline) SetSteps(steps []types.EvasionStep) {
	if p == nil {
		return
	}
	p.steps = append([]types.EvasionStep(nil), steps...)
}

// Steps 返回当前 Pipeline 的步骤序列副本。
func (p *Pipeline) Steps() []types.EvasionStep {
	if p == nil {
		return nil
	}
	out := make([]types.EvasionStep, len(p.steps))
	copy(out, p.steps)
	return out
}

// Execute 按 steps 顺序应用各 Evasion 变换,返回最终变换结果。
// 任一步骤返回错误时立即停止并返回错误。
// 未注册的 Evasion 名称返回错误。
func (p *Pipeline) Execute(input []byte) ([]byte, error) {
	if p == nil {
		return nil, fmt.Errorf("pipeline: nil receiver")
	}
	data := append([]byte(nil), input...)
	for i, step := range p.steps {
		e, ok := p.executor[step.Type]
		if !ok {
			return nil, fmt.Errorf("pipeline: step %d unknown evasion %q", i, step.Type)
		}
		out, err := e.Apply(data, step.Params)
		if err != nil {
			return nil, fmt.Errorf("pipeline: step %d (%s) failed: %w", i, step.Type, err)
		}
		if p.log != nil {
			p.log.Debug("waf_bypass.pipeline",
				fmt.Sprintf("step %d %s: %d -> %d bytes", i, step.Type, len(data), len(out)))
		}
		data = out
	}
	return data, nil
}

// FromDSL 解析 DSL 字符串为 Pipeline 步骤序列,覆盖当前 steps。
// DSL 格式: "name1 -> name2(params) -> name3",以 " -> " 分隔。
// params 形式: "key1=value1,key2=value2",值会尝试解析为 int/bool/string。
// 未注册的 Evasion 名称返回错误。
func (p *Pipeline) FromDSL(dsl string) (*Pipeline, error) {
	if p == nil {
		return nil, fmt.Errorf("pipeline: nil receiver")
	}
	dsl = strings.TrimSpace(dsl)
	if dsl == "" {
		p.steps = nil
		return p, nil
	}
	parts := strings.Split(dsl, "->")
	steps := make([]types.EvasionStep, 0, len(parts))
	for i, raw := range parts {
		name, params, err := parseDslStep(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("pipeline: dsl step %d: %w", i, err)
		}
		if _, ok := p.executor[name]; !ok {
			return nil, fmt.Errorf("pipeline: dsl step %d unknown evasion %q", i, name)
		}
		steps = append(steps, types.EvasionStep{Type: name, Params: params})
	}
	p.steps = steps
	return p, nil
}

// ToDSL 将当前 steps 序列化为 DSL 字符串。
// 步骤含参数时会以 "name(k=v,...)" 形式输出;无参数时仅输出名称。
func (p *Pipeline) ToDSL() string {
	if p == nil || len(p.steps) == 0 {
		return ""
	}
	parts := make([]string, 0, len(p.steps))
	for _, step := range p.steps {
		if len(step.Params) == 0 {
			parts = append(parts, step.Type)
			continue
		}
		parts = append(parts, step.Type+serializeParams(step.Params))
	}
	return strings.Join(parts, " -> ")
}

// parseDslStep 解析单个 DSL 步骤,返回 Evasion 名称与参数 map。
// 输入形如 "name" 或 "name(k1=v1,k2=v2)"。
func parseDslStep(s string) (string, map[string]interface{}, error) {
	if s == "" {
		return "", nil, fmt.Errorf("empty step")
	}
	openIdx := strings.Index(s, "(")
	if openIdx < 0 {
		// 无参数。
		return s, nil, nil
	}
	closeIdx := strings.LastIndex(s, ")")
	if closeIdx < openIdx {
		return "", nil, fmt.Errorf("missing closing paren in %q", s)
	}
	name := strings.TrimSpace(s[:openIdx])
	if name == "" {
		return "", nil, fmt.Errorf("empty name in %q", s)
	}
	paramsStr := strings.TrimSpace(s[openIdx+1 : closeIdx])
	params, err := parseParams(paramsStr)
	if err != nil {
		return "", nil, fmt.Errorf("parse params %q: %w", paramsStr, err)
	}
	return name, params, nil
}

// parseParams 解析 "k1=v1,k2=v2" 形式的参数串为 map。
// 空字符串返回 nil。值会尝试解析为 int/bool,失败则保留为 string。
func parseParams(s string) (map[string]interface{}, error) {
	if s == "" {
		return nil, nil
	}
	out := make(map[string]interface{})
	pairs := strings.Split(s, ",")
	for _, pair := range pairs {
		eqIdx := strings.Index(pair, "=")
		if eqIdx < 0 {
			return nil, fmt.Errorf("invalid pair %q (missing =)", pair)
		}
		key := strings.TrimSpace(pair[:eqIdx])
		val := strings.TrimSpace(pair[eqIdx+1:])
		if key == "" {
			return nil, fmt.Errorf("empty key in pair %q", pair)
		}
		out[key] = parseParamValue(val)
	}
	return out, nil
}

// parseParamValue 尝试将字符串值解析为 int/bool,失败则保留为 string。
func parseParamValue(s string) interface{} {
	if i, err := strconv.Atoi(s); err == nil {
		return i
	}
	switch strings.ToLower(s) {
	case "true":
		return true
	case "false":
		return false
	}
	return s
}

// serializeParams 将参数 map 序列化为 "(k=v,k=v)" 形式字符串。
func serializeParams(params map[string]interface{}) string {
	if len(params) == 0 {
		return ""
	}
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	// 排序保证 ToDSL 输出稳定,便于测试断言。
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[i] > keys[j] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+serializeParamValue(params[k]))
	}
	return "(" + strings.Join(parts, ",") + ")"
}

// serializeParamValue 将单个参数值序列化为字符串。
// bool 输出 "true"/"false";int 输出十进制字符串;其他用 fmt.Sprint。
func serializeParamValue(v interface{}) string {
	switch x := v.(type) {
	case string:
		return x
	case bool:
		if x {
			return "true"
		}
		return "false"
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return fmt.Sprint(v)
}
