// pipeline_test.go 提供 Pipeline DSL 执行器的单元测试。
package waf_bypass

import (
	"strings"
	"testing"

	"shadowless/backend/logger"
	"shadowless/backend/types"
)

// TestNewDefaultPipeline 验证 NewDefaultPipeline 注册所有内置 Evasion。
func TestNewDefaultPipeline(t *testing.T) {
	p := NewDefaultPipeline(logger.Default())
	want := []string{
		"random_case", "keyword_replace", "hpp", "chunked_transfer",
		"protocol_confusion", "content_type_switch", "fragment_injection",
		"null_byte", "comment_insertion", "unicode", "encoder",
	}
	for _, name := range want {
		if _, ok := p.executor[name]; !ok {
			t.Errorf("expected Evasion %q to be registered", name)
		}
	}
}

// TestExecuteChain 验证 Pipeline 按顺序应用变换。
func TestExecuteChain(t *testing.T) {
	p := NewDefaultPipeline(logger.Default())
	p.SetSteps([]types.EvasionStep{
		{Type: "keyword_replace"},
		{Type: "comment_insertion"},
	})
	input := []byte("SELECT UNION FROM users")
	out, err := p.Execute(input)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if len(out) == 0 {
		t.Error("expected non-empty output")
	}
	// 经过 keyword_replace + comment_insertion,输出应包含 /**/。
	if !strings.Contains(string(out), "/**/") {
		t.Errorf("expected /**/ in output after comment_insertion: %s", out)
	}
}

// TestExecuteUnknownEvasion 验证未注册的 Evasion 名称返回错误。
func TestExecuteUnknownEvasion(t *testing.T) {
	p := NewDefaultPipeline(logger.Default())
	p.SetSteps([]types.EvasionStep{{Type: "nonexistent"}})
	_, err := p.Execute([]byte("payload"))
	if err == nil {
		t.Error("expected error for unknown evasion name")
	}
}

// TestFromDSL 验证 DSL 字符串解析为步骤序列。
func TestFromDSL(t *testing.T) {
	p := NewDefaultPipeline(logger.Default())
	dsl := "random_case -> comment_insertion -> encoder(algorithm=url,iterations=2)"
	if _, err := p.FromDSL(dsl); err != nil {
		t.Fatalf("FromDSL failed: %v", err)
	}
	steps := p.Steps()
	if len(steps) != 3 {
		t.Fatalf("expected 3 steps, got %d", len(steps))
	}
	if steps[0].Type != "random_case" {
		t.Errorf("step[0] = %q, want random_case", steps[0].Type)
	}
	if steps[2].Type != "encoder" {
		t.Errorf("step[2] = %q, want encoder", steps[2].Type)
	}
	if alg, ok := steps[2].Params["algorithm"].(string); !ok || alg != "url" {
		t.Errorf("step[2] params[algorithm] = %v, want url", steps[2].Params["algorithm"])
	}
	if iters, ok := steps[2].Params["iterations"].(int); !ok || iters != 2 {
		t.Errorf("step[2] params[iterations] = %v, want 2", steps[2].Params["iterations"])
	}
}

// TestFromDSLUnknownEvasion 验证 DSL 中未注册的 Evasion 名称返回错误。
func TestFromDSLUnknownEvasion(t *testing.T) {
	p := NewDefaultPipeline(logger.Default())
	if _, err := p.FromDSL("random_case -> nonexistent"); err == nil {
		t.Error("expected error for unknown evasion in DSL")
	}
}

// TestToDSL 验证步骤序列序列化为 DSL 字符串。
func TestToDSL(t *testing.T) {
	p := NewDefaultPipeline(logger.Default())
	p.SetSteps([]types.EvasionStep{
		{Type: "random_case"},
		{Type: "encoder", Params: map[string]interface{}{"algorithm": "url", "iterations": 2}},
	})
	dsl := p.ToDSL()
	if !strings.Contains(dsl, "random_case") {
		t.Errorf("expected 'random_case' in DSL: %s", dsl)
	}
	if !strings.Contains(dsl, "encoder") {
		t.Errorf("expected 'encoder' in DSL: %s", dsl)
	}
	if !strings.Contains(dsl, "algorithm=url") {
		t.Errorf("expected 'algorithm=url' in DSL: %s", dsl)
	}
	if !strings.Contains(dsl, "iterations=2") {
		t.Errorf("expected 'iterations=2' in DSL: %s", dsl)
	}
}

// TestFromDSLToDSLRoundTrip 验证 FromDSL -> ToDSL 往返一致性(无参数情况)。
func TestFromDSLToDSLRoundTrip(t *testing.T) {
	p := NewDefaultPipeline(logger.Default())
	original := "random_case -> comment_insertion -> null_byte"
	if _, err := p.FromDSL(original); err != nil {
		t.Fatalf("FromDSL failed: %v", err)
	}
	roundTrip := p.ToDSL()
	if roundTrip != original {
		t.Errorf("round-trip DSL = %q, want %q", roundTrip, original)
	}
}

// TestRegisterEvasionNil 验证注册 nil Evasion 被忽略。
func TestRegisterEvasionNil(t *testing.T) {
	p := NewDefaultPipeline(logger.Default())
	before := len(p.executor)
	p.RegisterEvasion(nil)
	if len(p.executor) != before {
		t.Errorf("registering nil should not change executor count")
	}
}

// TestExecuteEmptySteps 验证空 steps 时 Execute 返回输入副本。
func TestExecuteEmptySteps(t *testing.T) {
	p := NewDefaultPipeline(logger.Default())
	input := []byte("payload")
	out, err := p.Execute(input)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if string(out) != "payload" {
		t.Errorf("empty steps should return input, got %s", out)
	}
}
