// resources.go 通过 //go:embed 指令将指纹库、WAF 签名、字典与 payload
// 嵌入到无影扫描器的二进制中。所有资源在编译时静态嵌入,运行时只读,
// 严禁任何写文件操作。
//
// 使用方式:
//
//	if err := embed.Load(); err != nil { ... }
//	fps := embed.Resources.Fingerprints()
//	wafs := embed.Resources.WafSignatures()
//	words := embed.Resources.Wordlist()
//	sqli := embed.Resources.Payloads("sqli")
package embed

import (
	"embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
)

//go:embed fingerprints.json waf_signatures.json default_wordlist.txt payloads
var rawFS embed.FS

// Resources 是全局资源容器,在 Load() 完成后各字段非空。
// 调用方应先调用 Load(),再通过方法访问。
var Resources = &resourceHolder{}

// resourceHolder 持有解析后的内嵌资源。
// 通过方法访问以保证并发安全与对外接口稳定。
type resourceHolder struct {
	mu             sync.RWMutex
	fingerprints   []Fingerprint
	wafSignatures  []WafSignature
	wordlist       []string
	payloads       map[string][]string
	fingerprintsOK bool
	wafOK          bool
	wordlistOK     bool
	payloadsOK     bool
}

// Load 解析所有内嵌 JSON 资源并填充到 Resources。
// 重复调用是幂等的,会覆盖先前解析结果。
// 返回遇到的第一个解析错误,失败时已成功解析的部分仍可使用。
func Load() error {
	Resources.mu.Lock()
	defer Resources.mu.Unlock()

	// 重置状态,保证幂等。
	Resources.fingerprintsOK = false
	Resources.wafOK = false
	Resources.wordlistOK = false
	Resources.payloadsOK = false
	Resources.fingerprints = nil
	Resources.wafSignatures = nil
	Resources.wordlist = nil
	Resources.payloads = nil

	// 解析 fingerprints.json。
	fpData, err := rawFS.ReadFile("fingerprints.json")
	if err != nil {
		return fmt.Errorf("embed: read fingerprints.json: %w", err)
	}
	var fps []Fingerprint
	if err := json.Unmarshal(fpData, &fps); err != nil {
		return fmt.Errorf("embed: parse fingerprints.json: %w", err)
	}
	Resources.fingerprints = fps
	Resources.fingerprintsOK = true

	// 解析 waf_signatures.json。
	wafData, err := rawFS.ReadFile("waf_signatures.json")
	if err != nil {
		return fmt.Errorf("embed: read waf_signatures.json: %w", err)
	}
	var wafs []WafSignature
	if err := json.Unmarshal(wafData, &wafs); err != nil {
		return fmt.Errorf("embed: parse waf_signatures.json: %w", err)
	}
	Resources.wafSignatures = wafs
	Resources.wafOK = true

	// 读取 default_wordlist.txt,按行拆分,去除空行与首尾空白。
	wlData, err := rawFS.ReadFile("default_wordlist.txt")
	if err != nil {
		return fmt.Errorf("embed: read default_wordlist.txt: %w", err)
	}
	Resources.wordlist = splitNonEmptyLines(string(wlData))
	Resources.wordlistOK = true

	// 读取 payloads/ 目录下所有 .txt 文件。
	entries, err := rawFS.ReadDir("payloads")
	if err != nil {
		return fmt.Errorf("embed: read payloads dir: %w", err)
	}
	Resources.payloads = make(map[string][]string, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".txt") {
			continue
		}
		category := strings.TrimSuffix(name, ".txt")
		data, err := rawFS.ReadFile("payloads/" + name)
		if err != nil {
			return fmt.Errorf("embed: read payloads/%s: %w", name, err)
		}
		Resources.payloads[category] = splitNonEmptyLines(string(data))
	}
	Resources.payloadsOK = true
	return nil
}

// Fingerprints 返回加载的协议指纹列表。
// 若 Load() 未调用或失败,返回 nil。
func (h *resourceHolder) Fingerprints() []Fingerprint {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if !h.fingerprintsOK {
		return nil
	}
	out := make([]Fingerprint, len(h.fingerprints))
	copy(out, h.fingerprints)
	return out
}

// WafSignatures 返回加载的 WAF 探测规则列表。
// 若 Load() 未调用或失败,返回 nil。
func (h *resourceHolder) WafSignatures() []WafSignature {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if !h.wafOK {
		return nil
	}
	out := make([]WafSignature, len(h.wafSignatures))
	copy(out, h.wafSignatures)
	return out
}

// Wordlist 返回默认字典的字符串切片(已去重与去空行)。
// 若 Load() 未调用或失败,返回 nil。
func (h *resourceHolder) Wordlist() []string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if !h.wordlistOK {
		return nil
	}
	out := make([]string, len(h.wordlist))
	copy(out, h.wordlist)
	return out
}

// Payloads 返回指定类别下的 payload 列表,如 "sqli"、"xss"、
// "command_injection"、"path_traversal"、"xxe"。
// 类别不存在时返回 nil。若 Load() 未调用或失败,返回 nil。
func (h *resourceHolder) Payloads(category string) []string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if !h.payloadsOK {
		return nil
	}
	list, ok := h.payloads[category]
	if !ok {
		return nil
	}
	out := make([]string, len(list))
	copy(out, list)
	return out
}

// PayloadCategories 返回所有可用的 payload 类别名,按字母序排序。
// 若 Load() 未调用或失败,返回 nil。
func (h *resourceHolder) PayloadCategories() []string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if !h.payloadsOK {
		return nil
	}
	cats := make([]string, 0, len(h.payloads))
	for k := range h.payloads {
		cats = append(cats, k)
	}
	sort.Strings(cats)
	return cats
}

// splitNonEmptyLines 按行切分字符串,去除每行首尾空白并丢弃空行。
func splitNonEmptyLines(s string) []string {
	parts := strings.Split(s, "\n")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		line := strings.TrimSpace(strings.TrimRight(p, "\r"))
		if line == "" {
			continue
		}
		out = append(out, line)
	}
	return out
}
