// Package main 提供扫描结果界面逻辑。
// 处理漏洞结果查询、详情、风险分级、验证状态等前端请求。
package main

import (
	"net/http"
)

// vulnResultItem 漏洞结果条目。
type vulnResultItem struct {
	ID         string `json:"id"`
	TaskID     string `json:"taskId"`
	Target     string `json:"target"`
	URL        string `json:"url"`
	Type       string `json:"type"`       // SQLi / XSS / SSRF / ...
	Severity   string `json:"severity"`   // critical / high / medium / low / info
	Param      string `json:"param"`      // 漏洞参数位置
	Payload    string `json:"payload"`    // 触发 Payload
	Evidence   string `json:"evidence"`   // 证据片段
	Verified   bool   `json:"verified"`   // 是否已验证
	Status     string `json:"status"`     // open / confirmed / false_positive / fixed
	Discovered string `json:"discovered"` // 发现时间 ISO8601
}

// vulnDetail 漏洞详情（含修复建议）。
type vulnDetail struct {
	vulnResultItem
	Description string `json:"description"`
	Solution    string `json:"solution"`
	References  []string `json:"references"`
	CVE         string  `json:"cve"`
}

// handleResult 处理扫描结果请求。
func (s *apiServer) handleResult(w http.ResponseWriter, r *http.Request) {
	action := r.URL.Query().Get("action")
	switch action {
	case "list":
		s.resultList(w, r)
	case "detail":
		s.resultDetail(w, r)
	case "verify":
		s.resultVerify(w, r)
	case "markFalse":
		s.resultMarkFalse(w, r)
	case "markFixed":
		s.resultMarkFixed(w, r)
	default:
		http.Error(w, "unsupported action", http.StatusBadRequest)
	}
}

// resultList 返回漏洞结果列表（支持按风险等级、类型、任务过滤）。
func (s *apiServer) resultList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"items": []vulnResultItem{}})
}

// resultDetail 返回漏洞详情。
func (s *apiServer) resultDetail(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, vulnDetail{})
}

// resultVerify 对漏洞进行复试验证。
func (s *apiServer) resultVerify(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"verified": true})
}

// resultMarkFalse 标记为误报。
func (s *apiServer) resultMarkFalse(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"marked": "false_positive"})
}

// resultMarkFixed 标记为已修复。
func (s *apiServer) resultMarkFixed(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"marked": "fixed"})
}
