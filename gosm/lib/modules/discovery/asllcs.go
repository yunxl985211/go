// Package discovery: asllcs.go 统一编解码调度器。
// 将 URL、Base64、MD5、Unicode、HTML 等编解码器注册在一起，
// 通过名称调用 Encode/Decode。
package discovery

import (
	"fmt"
	"sync"
)

// Codec 编解码器接口
type Codec interface {
	Encode(s string) string
	Decode(s string) (string, error)
	Name() string
}

// CodecRegistry 编解码器注册表
type CodecRegistry struct {
	mu     sync.RWMutex
	codecs map[string]Codec
}

var defaultRegistry = NewCodecRegistry()

// NewCodecRegistry 创建新的注册表
func NewCodecRegistry() *CodecRegistry {
	r := &CodecRegistry{codecs: make(map[string]Codec)}
	r.Register(&URLCodec{})
	r.Register(&Base64Codec{})
	r.Register(&UnicodeCodec{})
	r.Register(&HTMLCodec{})
	r.Register(&MD5Codec{})
	return r
}

// Register 注册编解码器
func (r *CodecRegistry) Register(c Codec) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.codecs[c.Name()] = c
}

// Get 获取编解码器
func (r *CodecRegistry) Get(name string) (Codec, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.codecs[name]
	if !ok {
		return nil, fmt.Errorf("codec not found: %s", name)
	}
	return c, nil
}

// Names 返回所有已注册编解码器名称
func (r *CodecRegistry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.codecs))
	for n := range r.codecs {
		names = append(names, n)
	}
	return names
}

// Encode 通过名称调用编码
func Encode(name, s string) (string, error) {
	c, err := defaultRegistry.Get(name)
	if err != nil {
		return "", err
	}
	return c.Encode(s), nil
}

// Decode 通过名称调用解码
func Decode(name, s string) (string, error) {
	c, err := defaultRegistry.Get(name)
	if err != nil {
		return "", err
	}
	return c.Decode(s)
}

// GetRegistry 返回默认注册表
func GetRegistry() *CodecRegistry {
	return defaultRegistry
}

// === 各编解码器实现 ===

// URLCodec URL 编解码器
type URLCodec struct{}

func (c *URLCodec) Name() string                  { return "url" }
func (c *URLCodec) Encode(s string) string        { return URLEncode(s) }
func (c *URLCodec) Decode(s string) (string, error) { return URLDecode(s) }

// Base64Codec Base64 编解码器
type Base64Codec struct{}

func (c *Base64Codec) Name() string                  { return "base64" }
func (c *Base64Codec) Encode(s string) string        { return Base64Encode(s) }
func (c *Base64Codec) Decode(s string) (string, error) { return Base64Decode(s) }

// UnicodeCodec Unicode 编解码器
type UnicodeCodec struct{}

func (c *UnicodeCodec) Name() string           { return "unicode" }
func (c *UnicodeCodec) Encode(s string) string { return UnicodeEncode(s) }
func (c *UnicodeCodec) Decode(s string) (string, error) {
	return UnicodeDecode(s), nil
}

// HTMLCodec HTML 编解码器
type HTMLCodec struct{}

func (c *HTMLCodec) Name() string           { return "html" }
func (c *HTMLCodec) Encode(s string) string { return HTMLEscape(s) }
func (c *HTMLCodec) Decode(s string) (string, error) {
	return HTMLUnescape(s), nil
}

// MD5Codec MD5 哈希编码器（单向，Decode 返回错误）
type MD5Codec struct{}

func (c *MD5Codec) Name() string           { return "md5" }
func (c *MD5Codec) Encode(s string) string { return MD5(s) }
func (c *MD5Codec) Decode(s string) (string, error) {
	return "", fmt.Errorf("md5 is one-way hash, cannot decode")
}
