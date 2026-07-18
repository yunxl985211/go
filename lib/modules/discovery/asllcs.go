// Package discovery 中的 asllcs.go 实现编解码总调度器。
//
// 主要职责：
//   - 统一管理所有编码解码算法入口与调度逻辑
//   - 支持多重编码组合调用（ChainEncode）
//   - 提供统一的 Encode/Decode 接口屏蔽底层算法差异
package discovery

// CodecType 表示编解码算法类型。
type CodecType int

const (
	// CodecURL 表示 URL 编解码。
	CodecURL CodecType = iota
	// CodecMD5 表示 MD5 编解码（仅编码可逆，解码为碰撞比对）。
	CodecMD5
	// CodecBase64Std 表示标准 Base64 编解码。
	CodecBase64Std
	// CodecBase64URL 表示 URL 安全的 Base64 编解码。
	CodecBase64URL
	// CodecHTML 表示 HTML 实体编解码。
	CodecHTML
	// CodecUnicode 表示 Unicode 编解码。
	CodecUnicode
)

// CodecDispatcher 是编解码总调度器，统一管理所有编码解码算法入口与调度逻辑。
type CodecDispatcher struct {
	// supportedCodecs 记录当前调度器支持的编解码类型集合。
	supportedCodecs map[CodecType]bool
}

// NewCodecDispatcher 创建并返回一个新的编解码总调度器实例。
func NewCodecDispatcher() *CodecDispatcher {
	return &CodecDispatcher{
		supportedCodecs: map[CodecType]bool{
			CodecURL:        true,
			CodecMD5:        true,
			CodecBase64Std:  true,
			CodecBase64URL:  true,
			CodecHTML:       true,
			CodecUnicode:    true,
		},
	}
}

// Encode 按指定算法对输入字符串进行编码，返回编码后的字符串。
func (d *CodecDispatcher) Encode(input string, codec CodecType) (string, error) {
	switch codec {
	case CodecURL:
		return URLEncode(input), nil
	case CodecMD5:
		return MD5Hex(input), nil
	case CodecBase64Std:
		return Base64StdEncode(input), nil
	case CodecBase64URL:
		return Base64URLEncode(input), nil
	case CodecHTML:
		return HTMLEncode(input), nil
	case CodecUnicode:
		return UnicodeEncode(input), nil
	default:
		return "", nil
	}
}

// Decode 按指定算法对输入字符串进行解码，返回解码后的字符串。
func (d *CodecDispatcher) Decode(input string, codec CodecType) (string, error) {
	switch codec {
	case CodecURL:
		return URLDecode(input)
	case CodecBase64Std:
		return Base64StdDecode(input)
	case CodecBase64URL:
		return Base64URLDecode(input)
	case CodecHTML:
		return HTMLDecode(input), nil
	case CodecUnicode:
		return UnicodeDecode(input)
	case CodecMD5:
		// MD5 不可逆，直接返回原值。
		return input, nil
	default:
		return "", nil
	}
}

// ChainEncode 对输入字符串按指定算法序列依次进行多重编码，返回最终结果。
func (d *CodecDispatcher) ChainEncode(input string, codecs []CodecType) (string, error) {
	current := input
	for _, c := range codecs {
		encoded, err := d.Encode(current, c)
		if err != nil {
			return "", err
		}
		current = encoded
	}
	return current, nil
}
