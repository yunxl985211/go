package utils

import "fmt"

// PassiveScanEngine (bedong.go) 被动式漏洞扫描引擎。
// 通过流量镜像、代理转发解析 HTTP 流量，被动提取请求与响应中的漏洞特征与风险点，
// 全程不主动向目标发包，适用于需要隐蔽检测的场景。
//
// 在当前垂直切片中，被动扫描的完整实现依赖 Burp 联动流量入口（core.BurpIntegration）。
// 本结构提供规则匹配能力：给定一组请求/响应特征，输出命中的风险项。
type PassiveScanEngine struct {
	rules []PassiveRule
}

// PassiveRule 描述一条被动检测规则。
type PassiveRule struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Risk      string `json:"risk"` // info | low | medium | high | critical
	MatchType string `json:"match_type"` // header | body | url | status
	Pattern   string `json:"pattern"`    // 关键字或正则
	Solution  string `json:"solution"`
}

// NewPassiveScanEngine 构造被动扫描引擎，加载内置规则。
func NewPassiveScanEngine() *PassiveScanEngine {
	return &PassiveScanEngine{
		rules: builtinPassiveRules(),
	}
}

// Inspect 对一组请求/响应快照进行被动检测，返回命中规则。
// 该方法不发起任何网络请求，纯本地匹配。
func (p *PassiveScanEngine) Inspect(reqSnapshot, respSnapshot string, headers map[string]string, status int) []PassiveRule {
	var hits []PassiveRule
	for _, r := range p.rules {
		if p.match(r, reqSnapshot, respSnapshot, headers, status) {
			hits = append(hits, r)
		}
	}
	return hits
}

func (p *PassiveScanEngine) match(r PassiveRule, req, resp string, headers map[string]string, status int) bool {
	switch r.MatchType {
	case "header":
		for _, v := range headers {
			if contains(v, r.Pattern) {
				return true
			}
		}
	case "body":
		return contains(resp, r.Pattern) || contains(req, r.Pattern)
	case "url":
		return contains(req, r.Pattern)
	case "status":
		return fmt.Sprintf("%d", status) == r.Pattern
	}
	return false
}

func contains(s, sub string) bool {
	if sub == "" {
		return false
	}
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// builtinPassiveRules 内置被动检测规则（最小集）。
func builtinPassiveRules() []PassiveRule {
	return []PassiveRule{
		{ID: "PS-001", Name: "敏感信息泄露-内网 IP", Risk: "low", MatchType: "body", Pattern: "10.0.", Solution: "响应体中出现内网 IP，检查是否泄露内网拓扑"},
		{ID: "PS-002", Name: "敏感信息泄露-邮箱", Risk: "info", MatchType: "body", Pattern: "@", Solution: "响应体中出现邮箱，评估是否泄露员工信息"},
		{ID: "PS-003", Name: "明文密码提交", Risk: "high", MatchType: "url", Pattern: "password=", Solution: "密码以明文出现在 URL，应改用 POST body"},
		{ID: "PS-004", Name: "SQL 注入尝试特征", Risk: "medium", MatchType: "url", Pattern: "' OR '1'='1", Solution: "请求中包含 SQL 注入特征，疑似攻击流量"},
		{ID: "PS-005", Name: "XSS 尝试特征", Risk: "medium", MatchType: "url", Pattern: "<script>", Solution: "请求中包含 XSS 特征"},
		{ID: "PS-006", Name: "Server 头泄露版本", Risk: "info", MatchType: "header", Pattern: "/", Solution: "Server 头暴露组件版本，建议隐藏"},
	}
}
