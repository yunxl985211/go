// Package vulnweb 中的 upload.go 提供文件上传辅助函数与 Payload 库。
//
// 主要职责：
//   - 定义文件上传 Payload 数据结构
//   - 提供内置 Payload 库的加载入口
//   - 提供 Payload 到恶意文件名与文件内容的构造工具
package vulnweb

// UploadPayload 表示一条文件上传绕过 Payload 定义。
type UploadPayload struct {
	// Name 表示 Payload 名称（如 double_extension、content_type_bypass）。
	Name string
	// Filename 表示构造的恶意文件名。
	Filename string
	// ContentType 表示构造的 HTTP Content-Type 头。
	ContentType string
	// Content 表示文件内容模板。
	Content string
	// Technique 表示绕过技术（extension/parse/htaccess/double_render）。
	Technique string
}

// LoadUploadPayloads 加载内置的文件上传绕过 Payload 库，返回 Payload 列表。
func LoadUploadPayloads() []UploadPayload {
	// 骨架实现：返回空列表。
	return nil
}

// BuildMaliciousFile 根据给定 Payload 构造恶意文件名与文件内容，返回文件名与内容字节切片。
func BuildMaliciousFile(payload UploadPayload) (filename string, content []byte) {
	// 骨架实现：返回 Payload 自带的文件名与空内容。
	return payload.Filename, []byte(payload.Content)
}
