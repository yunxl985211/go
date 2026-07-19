// caesar.go 实现 Caesar 位移编解码器。
//
// Caesar 是经典字母位移密码,对 A-Z / a-z 字母做指定位移。
// 位移从 Params["shift"] 获取,默认值为 3(历史 Caesar 使用的位移)。
// Encode 与 Decode 互为逆运算(Decode 使用 -shift)。
package codec

import (
	"fmt"
)

// CaesarDefaultShift 是无 params 时使用的默认位移。
const CaesarDefaultShift int = 3

// CaesarCodec 是 Caesar 位移编解码器。
type CaesarCodec struct{}

// Name 返回 "caesar"。
func (CaesarCodec) Name() string { return "caesar" }

// Encode 使用默认位移(3)对 input 中的英文字母做正向位移。
// 空输入返回空切片。
func (CaesarCodec) Encode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	return rotByte(input, CaesarDefaultShift), nil
}

// Decode 使用默认位移(3)对 input 中的英文字母做反向位移。
// 空输入返回空切片。
func (CaesarCodec) Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	return rotByte(input, -CaesarDefaultShift), nil
}

// EncodeWithParams 使用 params["shift"] 指定的位移进行编码。
// shift 类型可以是 int/int8/.../float64 等数值类型。
// 缺失 shift 时使用默认值 3。
func (CaesarCodec) EncodeWithParams(input []byte, params map[string]interface{}) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	shift, err := caesarShiftFromParams(params)
	if err != nil {
		return nil, err
	}
	return rotByte(input, shift), nil
}

// DecodeWithParams 使用 params["shift"] 指定的位移进行反向解码。
func (CaesarCodec) DecodeWithParams(input []byte, params map[string]interface{}) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	shift, err := caesarShiftFromParams(params)
	if err != nil {
		return nil, err
	}
	return rotByte(input, -shift), nil
}

// caesarShiftFromParams 从 params 提取 shift 值。
func caesarShiftFromParams(params map[string]interface{}) (int, error) {
	if params == nil {
		return CaesarDefaultShift, nil
	}
	v, ok := params["shift"]
	if !ok {
		return CaesarDefaultShift, nil
	}
	switch val := v.(type) {
	case int:
		return val, nil
	case int8:
		return int(val), nil
	case int16:
		return int(val), nil
	case int32:
		return int(val), nil
	case int64:
		return int(val), nil
	case uint:
		return int(val), nil
	case uint8:
		return int(val), nil
	case uint16:
		return int(val), nil
	case uint32:
		return int(val), nil
	case uint64:
		return int(val), nil
	case float64:
		return int(val), nil
	case float32:
		return int(val), nil
	default:
		return 0, fmt.Errorf("caesar: unsupported shift type %T", v)
	}
}

func init() {
	Register(CaesarCodec{})
}
