// xor.go 实现 XOR 单字节密钥编解码器。
//
// XOR 是对称操作: Encode 与 Decode 互为逆运算。
// 密钥从 Params["key"] 获取,支持以下形式:
//   - 字符串: 取第一个字节(或全部字节按位置循环,本实现取单字节)
//   - 数字: 取低 8 位作为单字节密钥
//
// 默认密钥(无 params 时): 0x55。
package codec

import (
	"errors"
	"fmt"
)

// XORDefaultKey 是无 params 时使用的默认单字节密钥。
const XORDefaultKey byte = 0x55

// XORCodec 是单字节 XOR 编解码器。
type XORCodec struct{}

// Name 返回 "xor"。
func (XORCodec) Name() string { return "xor" }

// Encode 使用默认密钥(0x55)对 input 进行 XOR。
// 无 params 时使用此方法。空输入返回空切片。
func (XORCodec) Encode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	return xorWithKey(input, XORDefaultKey), nil
}

// Decode 与 Encode 等价(XOR 对称),使用默认密钥(0x55)。
func (XORCodec) Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	return xorWithKey(input, XORDefaultKey), nil
}

// EncodeWithParams 使用 params["key"] 指定的密钥进行 XOR 编码。
// key 类型可以是 string(取首字节)、int/uint8(取低 8 位)、float64(取低 8 位)。
// 缺失 key 时使用默认密钥 0x55。
func (XORCodec) EncodeWithParams(input []byte, params map[string]interface{}) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	k, err := xorKeyFromParams(params)
	if err != nil {
		return nil, err
	}
	return xorWithKey(input, k), nil
}

// DecodeWithParams 使用 params["key"] 指定的密钥进行 XOR 解码(与编码等价)。
func (XORCodec) DecodeWithParams(input []byte, params map[string]interface{}) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	k, err := xorKeyFromParams(params)
	if err != nil {
		return nil, err
	}
	return xorWithKey(input, k), nil
}

// xorKeyFromParams 从 params 提取单字节密钥。
func xorKeyFromParams(params map[string]interface{}) (byte, error) {
	if params == nil {
		return XORDefaultKey, nil
	}
	v, ok := params["key"]
	if !ok {
		return XORDefaultKey, nil
	}
	switch val := v.(type) {
	case string:
		if val == "" {
			return 0, errors.New("xor: empty key string")
		}
		return val[0], nil
	case byte:
		return val, nil
	case int:
		return byte(val & 0xff), nil
	case int8:
		return byte(val), nil
	case int16:
		return byte(val & 0xff), nil
	case int32:
		return byte(val & 0xff), nil
	case int64:
		return byte(val & 0xff), nil
	case uint:
		return byte(val & 0xff), nil
	case uint16:
		return byte(val & 0xff), nil
	case uint32:
		return byte(val & 0xff), nil
	case uint64:
		return byte(val & 0xff), nil
	case float64:
		return byte(int(val) & 0xff), nil
	case float32:
		return byte(int(val) & 0xff), nil
	default:
		return 0, fmt.Errorf("xor: unsupported key type %T", v)
	}
}

// xorWithKey 对 input 与 k 进行逐字节 XOR。
func xorWithKey(input []byte, k byte) []byte {
	out := make([]byte, len(input))
	for i, c := range input {
		out[i] = c ^ k
	}
	return out
}

func init() {
	Register(XORCodec{})
}
