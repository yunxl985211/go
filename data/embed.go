// Package data 通过 go:embed 将静态指纹库、字典与扫描模板嵌入二进制。
// 嵌入的资源在运行时通过 FS 变量统一访问，避免外部文件依赖。
package data

import "embed"

// FS 是嵌入的静态资源文件系统，包含 data 目录下的所有 JSON 与 TXT 文件，
// 以及 scan_templates 子目录下的扫描模板。
//
//go:embed *.json *.txt
//go:embed scan_templates
var FS embed.FS
