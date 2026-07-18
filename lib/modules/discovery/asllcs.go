// Package discovery 提供 GOSM 资产发现与编解码能力。
//
// asllcs.go 实现编解码总调度器：统一管理所有编码解码算法的入口与调度逻辑，
// 支持多重编码组合调用。定义 Codec 接口、CodecDispatcher 类型与 Encode/Decode 方法。
package discovery

// Codec 表示一种可被调度器管理的编解码算法实现。
// 所有具体编码器（URL/MD5/Base64/HTML/Unicode 等）均需实现该接口。
type Codec interface {
	// Name 返回算法名称，用于调度器注册与查找。
	Name() string
	// Encode 对输入字符串执行编码，返回编码后的字符串。
	Encode(input string) (string, error)
	// Decode 对输入字符串执行解码，返回解码后的原始字符串。
	// 对于单向哈希算法（如 MD5），Decode 应返回 ErrNotReversible。
	Decode(input string) (string, error)
}

// ErrNotReversible 表示当前算法为单向不可逆编码（如 MD5），不支持 Decode 操作。
var ErrNotReversible = errNotReversible{}

// errNotReversible 是 ErrNotReversible 的内部类型实现。
type errNotReversible struct{}

// Error 实现 error 接口。
func (errNotReversible) Error() string { return "codec: algorithm is not reversible" }

// CodecDispatcher 统一管理所有编码解码算法的入口与调度逻辑。
// 通过内部 codec 注册表支持按名称查找算法，并支持多重编码组合调用。
type CodecDispatcher struct {
	// codecs 保存已注册的编解码器，key 为 Codec.Name() 返回值。
	codecs map[string]Codec
}

// NewCodecDispatcher 创建并初始化一个空的编解码调度器。
// 调用方需通过 Register 注册具体的编解码器后才可使用。
func NewCodecDispatcher() *CodecDispatcher {
	// TODO: 初始化 codecs 映射，可选预注册内置编解码器
	return &CodecDispatcher{codecs: make(map[string]Codec)}
}

// Register 向调度器注册一个编解码器。
// 若同名 Codec 已存在，新注册将覆盖旧实现。
func (d *CodecDispatcher) Register(c Codec) {
	// TODO: 校验 c 与 c.Name() 非空，写入 codecs 映射
	if c == nil || d == nil {
		return
	}
	if d.codecs == nil {
		d.codecs = make(map[string]Codec)
	}
	d.codecs[c.Name()] = c
}

// Get 按名称获取已注册的编解码器。
// 若名称不存在则返回 nil。
func (d *CodecDispatcher) Get(name string) Codec {
	// TODO: 从 codecs 映射查找并返回
	if d == nil || d.codecs == nil {
		return nil
	}
	return d.codecs[name]
}

// Encode 应用指定的编码算法组合，按顺序对输入依次编码。
// algorithms 为算法名称列表，按数组顺序串联执行。
func (d *CodecDispatcher) Encode(algorithms []string, input string) (string, error) {
	// TODO: 依次查找算法 Codec 并调用 Encode，将上一步输出作为下一步输入
	// TODO: 任一算法查找失败或编码出错时立即返回错误
	_ = algorithms
	return input, nil
}

// Decode 应用指定的解码算法组合，按逆序对输入依次解码。
// algorithms 为编码时使用的算法名称列表，按数组逆序执行解码。
func (d *CodecDispatcher) Decode(algorithms []string, input string) (string, error) {
	// TODO: 逆序遍历 algorithms，依次调用对应 Codec 的 Decode
	// TODO: 任一算法不可逆或查找失败时立即返回错误
	_ = algorithms
	return input, nil
}

// List 返回已注册的全部算法名称，便于调试与展示。
func (d *CodecDispatcher) List() []string {
	// TODO: 收集 codecs 映射的 key 返回
	if d == nil || d.codecs == nil {
		return nil
	}
	names := make([]string, 0, len(d.codecs))
	for name := range d.codecs {
		names = append(names, name)
	}
	return names
}

