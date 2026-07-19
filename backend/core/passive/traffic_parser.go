// traffic_parser.go 实现无影扫描器的被动流量规范化解析器,
// 将 *http.Request / *http.Response 转换为统一的 types.HTTPTransaction,
// 并提供参数提取、URL 提取与 body 编解码能力供被动分析器使用。
//
// 所有方法均为无状态纯函数式实现,可被并发安全调用。
package passive

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"shadowless/backend/types"
)

// maxParseBodyBytes 限制单次请求/响应 body 读取的最大字节数,
// 防止超大响应导致内存爆炸。
const maxParseBodyBytes = 4 * 1024 * 1024

// htmlURLPattern 匹配 HTML 属性与 JSON 字符串中的 URL。
var htmlURLPattern = regexp.MustCompile(`(?:href|src|action|location)\s*[:=]\s*['"]?\s*(https?://[^\s'"<>]+)`)

// plainURLPattern 匹配文本中直接出现的 http(s) URL。
var plainURLPattern = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>()\]]+`)

// TrafficParser 是被动流量规范化解析器,提供 HTTP 请求/响应到
// types.HTTPTransaction 的转换,以及参数、URL 与 body 编解码辅助方法。
//
// TrafficParser 自身无状态,可被多个 goroutine 共享并发使用。
type TrafficParser struct{}

// NewTrafficParser 创建一个新的 TrafficParser 实例。
func NewTrafficParser() *TrafficParser {
	return &TrafficParser{}
}

// ParseRequest 将 *http.Request 解析为规范化的 HTTPTransaction。
// 请求 body 会被完整读取(上限 maxParseBodyBytes),Body 字段填入原始字节;
// Response 字段留空,等待 ParseResponse 补充。
// req 为 nil 时返回 nil。
func (p *TrafficParser) ParseRequest(req *http.Request) *types.HTTPTransaction {
	if req == nil {
		return nil
	}
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(io.LimitReader(req.Body, maxParseBodyBytes))
		_ = req.Body.Close()
		// 还原 body 供后续转发使用。
		req.Body = io.NopCloser(strings.NewReader(string(body)))
	}
	headers := make(map[string]string, len(req.Header))
	for k, vs := range req.Header {
		if len(vs) > 0 {
			headers[k] = vs[0]
		}
	}
	if _, ok := headers["Host"]; !ok && req.Host != "" {
		headers["Host"] = req.Host
	}
	targetURL := req.URL.String()
	if targetURL == "" {
		targetURL = req.URL.RequestURI()
	}
	return &types.HTTPTransaction{
		ID:        uuid.NewString(),
		Method:    req.Method,
		URL:       targetURL,
		Headers:   headers,
		Body:      body,
		Timestamp: time.Now(),
	}
}

// ParseResponse 解析 *http.Response,将状态码、响应头与响应体补充到 tx 中。
// 原 tx 的请求字段保留不变。resp 为 nil 时直接返回 tx 不做修改。
func (p *TrafficParser) ParseResponse(tx *types.HTTPTransaction, resp *http.Response) *types.HTTPTransaction {
	if tx == nil || resp == nil {
		return tx
	}
	var body []byte
	if resp.Body != nil {
		body, _ = io.ReadAll(io.LimitReader(resp.Body, maxParseBodyBytes))
		_ = resp.Body.Close()
		// 还原 body 供调用方继续使用。
		resp.Body = io.NopCloser(strings.NewReader(string(body)))
	}
	respHeaders := make(map[string]string, len(resp.Header))
	for k, vs := range resp.Header {
		if len(vs) > 0 {
			respHeaders[k] = vs[0]
		}
	}
	tx.StatusCode = resp.StatusCode
	tx.Response = resp.Status
	tx.ResponseHeaders = respHeaders
	tx.ResponseBody = body
	return tx
}

// ExtractParameters 从 HTTPTransaction 提取所有参数(Query/Body JSON/Body Form/Cookie/Header),
// 返回 key->value 映射。同名参数后出现的值覆盖前者。
// 解析失败的 body 部分会被静默跳过,不影响其他来源的提取。
func (p *TrafficParser) ExtractParameters(tx *types.HTTPTransaction) map[string]string {
	out := make(map[string]string)
	if tx == nil {
		return out
	}
	// 1. URL Query 参数。
	if u, err := url.Parse(tx.URL); err == nil {
		for k, vs := range u.Query() {
			if len(vs) > 0 {
				out[k] = vs[0]
			}
		}
	}
	// 2. Cookie。
	if cookieHeader := headerGet(tx.Headers, "Cookie"); cookieHeader != "" {
		for _, pair := range strings.Split(cookieHeader, ";") {
			pair = strings.TrimSpace(pair)
			if pair == "" {
				continue
			}
			eq := strings.Index(pair, "=")
			if eq <= 0 {
				continue
			}
			k := strings.TrimSpace(pair[:eq])
			v := strings.TrimSpace(pair[eq+1:])
			out[k] = v
		}
	}
	// 3. 自定义请求头(排除标准转发头)。
	for k, v := range tx.Headers {
		lower := strings.ToLower(k)
		switch lower {
		case "host", "cookie", "content-length", "content-type", "connection",
			"accept", "accept-encoding", "accept-language", "user-agent":
			continue
		}
		out["header:"+k] = v
	}
	if len(tx.Body) == 0 {
		return out
	}
	ct := strings.ToLower(headerGet(tx.Headers, "Content-Type"))
	// 4. Form-urlencoded body。
	if strings.Contains(ct, "application/x-www-form-urlencoded") {
		if vals, err := url.ParseQuery(string(tx.Body)); err == nil {
			for k, vs := range vals {
				if len(vs) > 0 {
					out[k] = vs[0]
				}
			}
		}
		return out
	}
	// 5. JSON body:扁平化顶层 key->value,跳过嵌套对象/数组(以 JSON 字符串形式保留)。
	if strings.Contains(ct, "application/json") {
		var m map[string]interface{}
		if err := json.Unmarshal(tx.Body, &m); err == nil {
			for k, v := range m {
				out[k] = stringifyJSONValue(v)
			}
		}
		return out
	}
	// 6. XML body:扁平化顶层元素。
	if strings.Contains(ct, "xml") {
		var m map[string]interface{}
		if err := xml.Unmarshal(tx.Body, &m); err == nil {
			for k, v := range m {
				out[k] = stringifyJSONValue(v)
			}
		}
	}
	return out
}

// ExtractURLs 从 HTTP 事务的响应体中提取所有 URL,
// 同时扫描 HTML 属性(href/src/action)与纯文本中的 http(s) URL。
// 重复的 URL 会被去重,顺序按首次出现。
func (p *TrafficParser) ExtractURLs(tx *types.HTTPTransaction) []string {
	if tx == nil || len(tx.ResponseBody) == 0 {
		return nil
	}
	body := string(tx.ResponseBody)
	seen := make(map[string]struct{})
	var urls []string
	// 优先匹配 HTML 属性形式的 URL。
	for _, m := range htmlURLPattern.FindAllStringSubmatch(body, -1) {
		if len(m) >= 2 {
			u := strings.TrimSpace(m[1])
			if _, ok := seen[u]; !ok {
				seen[u] = struct{}{}
				urls = append(urls, u)
			}
		}
	}
	// 再匹配纯文本 URL,补充未在属性中的。
	for _, m := range plainURLPattern.FindAllStringSubmatch(body, -1) {
		if len(m) >= 1 {
			u := strings.TrimSpace(m[0])
			if _, ok := seen[u]; !ok {
				seen[u] = struct{}{}
				urls = append(urls, u)
			}
		}
	}
	return urls
}

// EncodeBody 根据 Content-Type 解码 body 为可读字符串。
//   - application/x-www-form-urlencoded: 返回 key=value&key=value 形式原样
//   - application/json: 返回紧凑 JSON 文本(无效 JSON 时回退原样)
//   - text/* 或默认: 直接以字符串返回
//   - 二进制(如 image/*、application/octet-stream): 返回 "<binary N bytes>" 占位
//
// contentType 为空时按文本处理。
func (p *TrafficParser) EncodeBody(body []byte, contentType string) string {
	if len(body) == 0 {
		return ""
	}
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if i := strings.Index(ct, ";"); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	switch {
	case strings.Contains(ct, "application/x-www-form-urlencoded"):
		return string(body)
	case strings.Contains(ct, "application/json"):
		// 若为合法 JSON,使用 Compact 规范化输出;否则原样返回。
		var buf bytes.Buffer
		if err := json.Compact(&buf, body); err == nil {
			return buf.String()
		}
		return string(body)
	case strings.Contains(ct, "application/xml"), strings.Contains(ct, "text/xml"):
		return string(body)
	case strings.HasPrefix(ct, "text/"), ct == "", ct == "application/javascript":
		return string(body)
	case strings.HasPrefix(ct, "image/"),
		strings.HasPrefix(ct, "video/"),
		strings.HasPrefix(ct, "audio/"),
		ct == "application/octet-stream":
		return "<binary " + itoa(len(body)) + " bytes>"
	default:
		return string(body)
	}
}

// stringifyJSONValue 将 JSON 解析出的任意值转换为字符串,
// 嵌套对象/数组以 JSON 字符串形式返回,基础类型直接转字符串。
func stringifyJSONValue(v interface{}) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		if x {
			return "true"
		}
		return "false"
	case float64:
		return ftoa(x)
	case json.Number:
		return x.String()
	case map[string]interface{}, []interface{}:
		b, err := json.Marshal(x)
		if err != nil {
			return ""
		}
		return string(b)
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return ""
		}
		return string(b)
	}
}

// headerGet 大小写不敏感地从 header map 中读取指定 key 的值,
// 未找到返回空字符串。
func headerGet(headers map[string]string, key string) string {
	if headers == nil {
		return ""
	}
	if v, ok := headers[key]; ok {
		return v
	}
	lk := strings.ToLower(key)
	for k, v := range headers {
		if strings.ToLower(k) == lk {
			return v
		}
	}
	return ""
}

// ftoa 将 float64 转为字符串,整数部分无小数点。
func ftoa(f float64) string {
	if f == float64(int64(f)) {
		return itoa(int(int64(f)))
	}
	b, _ := json.Marshal(f)
	return string(b)
}

// itoa 将 int 转为十进制字符串,避免引入 strconv(本包已用 encoding/json)。
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	negative := n < 0
	if negative {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if negative {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// ErrEmptyInput 指示输入为空时的错误。
var ErrEmptyInput = errors.New("passive: empty input")
