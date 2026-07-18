// Package vuln_web 实现 GOSM Web 漏洞扫描模块。
//
// upload.go 实现文件上传漏洞检测的共享类型与辅助工具，
// 被 file_upload.go 使用，包含上传绕过类型枚举、Payload 模型与文件名生成工具。
package vuln_web

// UploadBypassType 表示文件上传绕过技术的具体类型。
type UploadBypassType int

const (
	// UploadBypassExtension 表示后缀绕过（如 .php5、.phtml、.PhP）。
	UploadBypassExtension UploadBypassType = iota
	// UploadBypassParse 表示解析漏洞（如 IIS Nginx 解析）。
	UploadBypassParse
	// UploadBypassDoubleRender 表示二次渲染绕过（如图片马）。
	UploadBypassDoubleRender
	// UploadBypassHTAccess 表示 .htaccess 上传绕过。
	UploadBypassHTAccess
	// UploadBypassMIME 表示 MIME 类型伪造绕过。
	UploadBypassMIME
)

// String 返回绕过类型的人类可读名称。
func (t UploadBypassType) String() string {
	// TODO: 返回枚举名映射字符串
	switch t {
	case UploadBypassExtension:
		return "extension-bypass"
	case UploadBypassParse:
		return "parse-vuln"
	case UploadBypassDoubleRender:
		return "double-render"
	case UploadBypassHTAccess:
		return "htaccess"
	case UploadBypassMIME:
		return "mime-spoof"
	default:
		return "unknown"
	}
}

// UploadPayload 表示单个文件上传测试 Payload。
type UploadPayload struct {
	// Type 绕过类型。
	Type UploadBypassType
	// Filename 上传文件名（含绕过变体，如 shell.php5、shell.php/.jpg）。
	Filename string
	// ContentType 模拟的 MIME 类型（如 image/jpeg）。
	ContentType string
	// Body 文件内容（含 webshell 代码或图片马 payload）。
	Body string
	// ExecPath 预期执行路径（用于上传后验证 webshell 可访问性）。
	ExecPath string
}

// WebShellMarker 表示 webshell 验证使用的唯一标记。
type WebShellMarker struct {
	// Marker 注入到 webshell 中的随机字符串。
	Marker string
	// VerifyPath 验证 URL 模板（含 %s 占位符替换 Marker）。
	VerifyPath string
	// ExpectResponse 验证响应期望内容。
	ExpectResponse string
}

// uploadPayloads 内置文件上传 Payload 列表。
var uploadPayloads = []UploadPayload{
	// TODO: 加载完整 Payload 列表
	{Type: UploadBypassExtension, Filename: "shell.php5", ContentType: "application/octet-stream", Body: "<?php echo 'rce_marker'; ?>"},
	{Type: UploadBypassMIME, Filename: "shell.php", ContentType: "image/jpeg", Body: "<?php echo 'rce_marker'; ?>"},
}

// loadUploadPayloads 加载内置文件上传 Payload 库。
func loadUploadPayloads() []UploadPayload {
	// TODO: 从 embed 资源加载完整 Payload 列表
	return uploadPayloads
}

// generateImageShell 生成图片马 Payload（合法图片头 + webshell 尾部）。
func generateImageShell(imageType, shell string) (string, error) {
	// TODO: 构造 GIF89a / PNG 头部 + shell 内容
	_ = imageType
	_ = shell
	return "", nil
}

