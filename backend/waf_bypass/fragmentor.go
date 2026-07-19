// fragmentor.go 实现 payload 与 HTTP 请求的分片器,用于绕过基于请求体整体
// 匹配的 WAF 规则。
//
// Fragmentor 提供两种分片方式:
//   - Fragment: 将单个 payload 字符串切分为多个分片,可独立通过注释/参数拼接
//   - FragmentHTTP: 将单个 HTTP 请求切分为多个 HTTP 请求,每片含部分 payload,
//     通过流水线或 HPP 方式重建
//
// 所有方法均为无状态、可并发安全调用。
package waf_bypass

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"

	"shadowless/backend/logger"
	"shadowless/backend/utils"
)

// Fragmentor 是 WAF 绕过用的分片器,支持字符串 payload 与 HTTP 请求分片。
//
// Fragmentor 不发起任何网络请求,仅做切片与请求构造,调用方负责发送。
type Fragmentor struct {
	// log 仅用于可选的调试日志输出。
	log *logger.Hub
}

// NewFragmentor 创建一个新的 Fragmentor 实例。
// log 可为 nil,此时不输出调试日志。
func NewFragmentor(log *logger.Hub) *Fragmentor {
	return &Fragmentor{log: log}
}

// Fragment 将 payload 切分为 chunks 个近似等长的分片,按 rune 处理避免破坏
// 多字节字符。chunks <= 0 时按 1 处理。
// 返回的分片切片顺序与原始 payload 一致,拼接后可还原 payload。
func (f *Fragmentor) Fragment(payload string, chunks int) []string {
	if chunks <= 0 {
		chunks = 1
	}
	if payload == "" {
		return []string{""}
	}
	return utils.SplitPayload(payload, chunks)
}

// FragmentHTTP 将单个 HTTP 请求切分为多个 HTTP 请求,每片含原请求的元信息
// 与 payload 的一部分,适合通过流水线或 HPP 方式重建。
//
// 切分策略:
//   - GET 请求: 将查询参数按 chunks 切分,每片独立携带部分参数(同名参数 HPP 化)
//   - POST 请求: 将请求体按 chunks 切分,每片独立发送,使用 Content-Length 标识
//
// chunks <= 0 时按 1 处理,返回包含原始请求单元素的切片。
// 返回的请求切片顺序与原始 payload 一致。
func (f *Fragmentor) FragmentHTTP(req *http.Request, chunks int) []*http.Request {
	if req == nil {
		return nil
	}
	if chunks <= 0 {
		chunks = 1
	}
	if chunks == 1 {
		return []*http.Request{req}
	}
	if req.Method == http.MethodGet || req.Body == nil {
		return f.fragmentGet(req, chunks)
	}
	return f.fragmentPost(req, chunks)
}

// fragmentGet 处理 GET 请求的分片: 将查询参数按 chunks 切分,每片独立携带部分参数。
func (f *Fragmentor) fragmentGet(req *http.Request, chunks int) []*http.Request {
	rawQuery := req.URL.RawQuery
	if rawQuery == "" {
		// 无查询参数,无法切分,返回原始请求单元素。
		return []*http.Request{req}
	}
	// 按 & 切分参数对,然后按 chunks 分组。
	pairs := strings.Split(rawQuery, "&")
	groups := groupItems(pairs, chunks)
	out := make([]*http.Request, 0, len(groups))
	for _, g := range groups {
		clone := req.Clone(req.Context())
		clone.URL.RawQuery = strings.Join(g, "&")
		out = append(out, clone)
	}
	return out
}

// fragmentPost 处理 POST 请求的分片: 将请求体按 chunks 切分,每片独立发送。
// 注意: HTTP 服务器通常需要 Content-Length 才能正确读取请求体,因此本方法
// 返回的分片请求不会自动设置 Transfer-Encoding: chunked,调用方可根据场景决定
// 是否手动包装为 chunked 编码。
func (f *Fragmentor) fragmentPost(req *http.Request, chunks int) []*http.Request {
	if req.Body == nil {
		return []*http.Request{req}
	}
	body, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	if err != nil {
		if f.log != nil {
			f.log.Debug("waf_bypass.fragmentor", fmt.Sprintf("read body failed: %v", err))
		}
		return []*http.Request{req}
	}
	if len(body) == 0 {
		req.Body = nil
		return []*http.Request{req}
	}
	parts := utils.SplitPayload(string(body), chunks)
	out := make([]*http.Request, 0, len(parts))
	for _, p := range parts {
		clone := req.Clone(req.Context())
		clone.Body = io.NopCloser(bytes.NewReader([]byte(p)))
		clone.ContentLength = int64(len(p))
		out = append(out, clone)
	}
	return out
}

// groupItems 将 items 切片按 groups 份近似等长分组。
// 用于将查询参数对按 chunks 分组,实现 GET 请求的 HPP 分片。
func groupItems(items []string, groups int) [][]string {
	if groups <= 0 {
		groups = 1
	}
	if len(items) == 0 {
		return nil
	}
	if groups > len(items) {
		groups = len(items)
	}
	out := make([][]string, 0, groups)
	base := len(items) / groups
	remainder := len(items) % groups
	idx := 0
	for i := 0; i < groups; i++ {
		size := base
		if i < remainder {
			size++
		}
		end := idx + size
		if end > len(items) {
			end = len(items)
		}
		out = append(out, items[idx:end])
		idx = end
	}
	return out
}
