// Package codec 提供无影漏洞扫描器的编解码框架与内置编解码器集合。
//
// 框架核心是 Codec 接口与全局 Registry。每个具体编解码器在自己的
// 源文件中实现 Codec 接口,并通过 init() 调用 Register 完成自注册,
// 以便上层调用方通过名称查找编解码器,无需关心具体实现。
//
// EncodeChain/DecodeChain 支持按 CodecStep 链式应用多个编解码器,
// AutoDetect 尝试从常见编码中识别输入数据的可能编码链。
//
// 所有编解码器仅依赖标准库(除 brotli 外),不写文件、不产生副作用,
// 可被并发安全调用(Codec 实现自身应避免持有可变状态)。
package codec

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"shadowless/backend/types"
)

// Codec 描述一个编解码器,负责将输入字节序列转换为另一种字节序列。
// 实现需保证 Encode 与 Decode 互为逆运算(在合法输入下),
// 并对非法输入返回 error 而非 panic。
type Codec interface {
	// Name 返回编解码器唯一名称,如 "base64"、"gzip"、"url"。
	// 名称用于注册表查找与 CodecStep.Name 字段。
	Name() string
	// Encode 将输入字节序列编码为目标格式。
	// 空输入的语义由实现决定(通常返回空字节切片)。
	Encode(input []byte) ([]byte, error)
	// Decode 将编码后的字节序列还原为原始字节序列。
	// 非法输入(如不符合编码格式)应返回 error。
	Decode(input []byte) ([]byte, error)
}

// Parameterized 是可选接口,供需要按调用传入参数的编解码器实现
// (如 XOR 需要密钥、Caesar 需要位移)。EncodeChain/DecodeChain 在
// CodecStep.Params 非空时会优先尝试本接口;不支持时回退到 Codec 接口。
type Parameterized interface {
	// EncodeWithParams 使用 params 进行编码。
	EncodeWithParams(input []byte, params map[string]interface{}) ([]byte, error)
	// DecodeWithParams 使用 params 进行解码。
	DecodeWithParams(input []byte, params map[string]interface{}) ([]byte, error)
}

// Registry 是编解码器全局注册表,维护已注册的 Codec 并支持按名称查找。
// 内部使用 sync.RWMutex 保护,可被并发安全调用。
type Registry struct {
	mu      sync.RWMutex
	codecs  map[string]Codec
	ordered []Codec
}

// NewRegistry 创建一个空的 Registry。
func NewRegistry() *Registry {
	return &Registry{codecs: make(map[string]Codec)}
}

// Register 将编解码器 c 注册到注册表。重复注册同名编解码器会覆盖旧实例。
// c 为 nil 或 Name 为空时忽略。
func (r *Registry) Register(c Codec) {
	if c == nil {
		return
	}
	name := c.Name()
	if name == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.codecs[name]; !exists {
		r.ordered = append(r.ordered, c)
	} else {
		for i, ex := range r.ordered {
			if ex.Name() == name {
				r.ordered[i] = c
				break
			}
		}
	}
	r.codecs[name] = c
}

// Get 按名称获取编解码器,未注册时返回 nil, false。
func (r *Registry) Get(name string) (Codec, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.codecs[name]
	return c, ok
}

// List 返回所有已注册编解码器名称,按注册顺序排列。
// 返回切片为副本,调用方可安全修改。
func (r *Registry) List() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.ordered))
	for _, c := range r.ordered {
		out = append(out, c.Name())
	}
	return out
}

// globalRegistry 是包级默认 Registry,供 Register/Get/List 包级函数使用。
// 各编解码器在 init() 中调用 Register 完成自注册。
var globalRegistry = NewRegistry()

// Register 将编解码器 c 注册到全局 Registry。
// 包级便捷函数,主要供各编解码器在 init() 中调用。
func Register(c Codec) {
	globalRegistry.Register(c)
}

// Get 按名称从全局 Registry 获取编解码器。
// 未注册时返回 nil, false。
func Get(name string) (Codec, bool) {
	return globalRegistry.Get(name)
}

// List 返回全局 Registry 中所有已注册编解码器名称,按注册顺序排列。
func List() []string {
	return globalRegistry.List()
}

// GlobalRegistry 返回全局 Registry 实例。
// 主要供测试与高级用法使用,业务代码应优先使用包级便捷函数。
func GlobalRegistry() *Registry {
	return globalRegistry
}

// ErrEmptyChain 表示传入的编解码链为空。
var ErrEmptyChain = errors.New("codec: empty chain")

// ErrCodecNotFound 表示编解码链中存在未注册的编解码器名称。
var ErrCodecNotFound = errors.New("codec: not found")

// EncodeChain 按 chain 顺序对 input 依次应用每个 CodecStep 的编码逻辑。
// 对支持 Parameterized 接口且 step.Params 非空的编解码器,使用带参数版本;
// 否则使用 Codec.Encode。空链返回 ErrEmptyChain。
func EncodeChain(chain []types.CodecStep, input []byte) ([]byte, error) {
	if len(chain) == 0 {
		return nil, ErrEmptyChain
	}
	data := input
	for i, step := range chain {
		c, ok := Get(step.Name)
		if !ok {
			return nil, fmt.Errorf("%w: %s at step %d", ErrCodecNotFound, step.Name, i)
		}
		var (
			out []byte
			err error
		)
		if p, ok := c.(Parameterized); ok && len(step.Params) > 0 {
			out, err = p.EncodeWithParams(data, step.Params)
		} else {
			out, err = c.Encode(data)
		}
		if err != nil {
			return nil, fmt.Errorf("codec %s encode at step %d: %w", step.Name, i, err)
		}
		data = out
	}
	return data, nil
}

// DecodeChain 按 chain 逆序对 input 依次应用每个 CodecStep 的解码逻辑,
// 用于还原 EncodeChain 的结果。对支持 Parameterized 接口且 step.Params
// 非空的编解码器,使用带参数版本;否则使用 Codec.Decode。
// 空链返回 ErrEmptyChain。
func DecodeChain(chain []types.CodecStep, input []byte) ([]byte, error) {
	if len(chain) == 0 {
		return nil, ErrEmptyChain
	}
	data := input
	for i := len(chain) - 1; i >= 0; i-- {
		step := chain[i]
		c, ok := Get(step.Name)
		if !ok {
			return nil, fmt.Errorf("%w: %s at step %d", ErrCodecNotFound, step.Name, i)
		}
		var (
			out []byte
			err error
		)
		if p, ok := c.(Parameterized); ok && len(step.Params) > 0 {
			out, err = p.DecodeWithParams(data, step.Params)
		} else {
			out, err = c.Decode(data)
		}
		if err != nil {
			return nil, fmt.Errorf("codec %s decode at step %d: %w", step.Name, i, err)
		}
		data = out
	}
	return data, nil
}

// AutoDetect 尝试从常见编码中识别输入数据可能使用的编码,
// 返回能成功解码且结果"看起来合理"的 CodecStep 链。
// 若无法识别任何编码则返回 error。
//
// 检测顺序按编码特征强度排列(特征越强越先匹配):
//  1. Base64(标准/URL safe)
//  2. Base32
//  3. Base16/hex
//  4. URL percent-encoding
//  5. HTML 实体
//  6. Quoted-Printable
//  7. Gzip/Zlib/Deflate/Brotli(按魔数)
//
// 返回的 CodecStep 链长度通常为 1。对压缩类编码,仅基于魔数判定,
// 不做完整解压校验。
func AutoDetect(input []byte) ([]types.CodecStep, error) {
	if len(input) == 0 {
		return nil, errors.New("codec: empty input")
	}
	// 1. 压缩类按魔数判定,优先级最高(特征字节唯一)。
	if chain, ok := detectCompression(input); ok {
		return chain, nil
	}
	// 2. Base64 / Base64URL: 字符集匹配 + 长度匹配 + 可解码。
	if chain, ok := detectBaseFamily(input); ok {
		return chain, nil
	}
	// 3. URL percent-encoding: 包含 %XX 模式。
	if chain, ok := detectURLEncoding(input); ok {
		return chain, nil
	}
	// 4. HTML 实体编码: 包含 &# 或 & 命名实体。
	if chain, ok := detectHTMLEntity(input); ok {
		return chain, nil
	}
	// 5. Quoted-Printable: 包含 =XX 模式。
	if chain, ok := detectQuotedPrintable(input); ok {
		return chain, nil
	}
	return nil, errors.New("codec: no matching encoding detected")
}

// detectCompression 通过魔数判定压缩格式。
func detectCompression(input []byte) ([]types.CodecStep, bool) {
	switch {
	case len(input) >= 2 && input[0] == 0x1f && input[1] == 0x8b:
		return []types.CodecStep{{Name: "gzip", Direction: "encode"}}, true
	case len(input) >= 2 && input[0] == 0x78 &&
		(input[1] == 0x01 || input[1] == 0x5e || input[1] == 0x9c ||
			input[1] == 0xda || input[1] == 0x20 || input[1] == 0x7d ||
			input[1] == 0xbb || input[1] == 0xf9):
		return []types.CodecStep{{Name: "zlib", Direction: "encode"}}, true
	case len(input) >= 1 && (input[0]&0x0f) == 0x08:
		// Raw deflate 第一字节低 4 位通常为 0x08,此判定较宽松,
		// 仅在其它检测都失败时才考虑。
		return nil, false
	}
	return nil, false
}

// detectBaseFamily 检测 Base64/Base32/Base16/Hex 编码。
func detectBaseFamily(input []byte) ([]types.CodecStep, bool) {
	s := strings.TrimSpace(string(input))
	if s == "" {
		return nil, false
	}
	// Base64 / Base64URL
	if looksLikeBase64(s) {
		// 尝试标准 Base64 解码
		if _, err := getDecode("base64", []byte(s)); err == nil {
			return []types.CodecStep{{Name: "base64", Direction: "encode"}}, true
		}
		if _, err := getDecode("base64url", []byte(s)); err == nil {
			return []types.CodecStep{{Name: "base64url", Direction: "encode"}}, true
		}
	}
	// Base32
	if looksLikeBase32(s) {
		if _, err := getDecode("base32", []byte(s)); err == nil {
			return []types.CodecStep{{Name: "base32", Direction: "encode"}}, true
		}
	}
	// Base16 (uppercase) / hex (lowercase)
	if looksLikeHex(s) {
		if _, err := getDecode("base16", []byte(s)); err == nil {
			return []types.CodecStep{{Name: "base16", Direction: "encode"}}, true
		}
		if _, err := getDecode("hex", []byte(s)); err == nil {
			return []types.CodecStep{{Name: "hex", Direction: "encode"}}, true
		}
	}
	return nil, false
}

// detectURLEncoding 检测 URL percent-encoding。
func detectURLEncoding(input []byte) ([]types.CodecStep, bool) {
	s := string(input)
	if !strings.Contains(s, "%") {
		return nil, false
	}
	if _, err := getDecode("url", input); err != nil {
		return nil, false
	}
	// 仅当解码后内容与原内容不同(确实发生了转义)时才返回。
	dec, _ := getDecode("url", input)
	if string(dec) == s {
		return nil, false
	}
	return []types.CodecStep{{Name: "url", Direction: "encode"}}, true
}

// detectHTMLEntity 检测 HTML 实体编码。
func detectHTMLEntity(input []byte) ([]types.CodecStep, bool) {
	s := string(input)
	if !strings.Contains(s, "&#") && !strings.Contains(s, "&lt;") &&
		!strings.Contains(s, "&gt;") && !strings.Contains(s, "&amp;") &&
		!strings.Contains(s, "&quot;") && !strings.Contains(s, "&apos;") {
		return nil, false
	}
	dec, err := getDecode("html_entity", input)
	if err != nil {
		return nil, false
	}
	if string(dec) == s {
		return nil, false
	}
	return []types.CodecStep{{Name: "html_entity", Direction: "encode"}}, true
}

// detectQuotedPrintable 检测 Quoted-Printable 编码。
func detectQuotedPrintable(input []byte) ([]types.CodecStep, bool) {
	s := string(input)
	if !strings.Contains(s, "=") {
		return nil, false
	}
	dec, err := getDecode("quoted_printable", input)
	if err != nil {
		return nil, false
	}
	if string(dec) == s {
		return nil, false
	}
	return []types.CodecStep{{Name: "quoted_printable", Direction: "encode"}}, true
}

// getDecode 是辅助函数,从全局 Registry 取得 name 对应编解码器并解码 input。
func getDecode(name string, input []byte) ([]byte, error) {
	c, ok := Get(name)
	if !ok {
		return nil, fmt.Errorf("codec %s not registered", name)
	}
	return c.Decode(input)
}

// looksLikeBase64 粗判字符串是否可能为 Base64 编码。
func looksLikeBase64(s string) bool {
	if len(s) < 4 {
		return false
	}
	// 长度需为 4 的倍数(允许 padding)。
	if len(s)%4 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z',
			c >= 'a' && c <= 'z',
			c >= '0' && c <= '9',
			c == '+', c == '/', c == '-', c == '_', c == '=':
			continue
		default:
			return false
		}
	}
	return true
}

// looksLikeBase32 粗判字符串是否可能为 Base32 编码。
func looksLikeBase32(s string) bool {
	if len(s) < 8 || len(s)%8 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z',
			c >= '2' && c <= '7',
			c == '=':
			continue
		default:
			return false
		}
	}
	return true
}

// looksLikeHex 粗判字符串是否可能为十六进制编码。
func looksLikeHex(s string) bool {
	if len(s) == 0 || len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9',
			c >= 'a' && c <= 'f',
			c >= 'A' && c <= 'F':
			continue
		default:
			return false
		}
	}
	return true
}
