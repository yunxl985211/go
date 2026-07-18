// Package config 文件 upload.go：文件上传检测配置定义。
//
// 主要职责：
//   - 定义文件上传绕过后缀集
//   - 定义上传 Payload 集与检测场景
package config

// UploadConfig 是文件上传检测配置结构体。
type UploadConfig struct {
	BypassExtensions []string `json:"bypass_extensions"` // 绕过后缀集
	Payloads         []string `json:"payloads"`          // 上传 Payload 集合
	Scenes           []string `json:"scenes"`            // 检测场景，如头像、附件
}
