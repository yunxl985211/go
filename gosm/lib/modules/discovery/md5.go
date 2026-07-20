// Package discovery: md5.go 提供 MD5 哈希计算，封装 lib/utils。
package discovery

import "gosm/lib/utils"

// MD5 计算字符串的 MD5 哈希
func MD5(s string) string {
	return utils.MD5(s)
}

// MD5File MD5 文件指纹（此处用于字节切片）
func MD5Bytes(b []byte) string {
	return utils.MD5(string(b))
}

// MD5HexLower 计算小写 MD5（默认即小写）
func MD5HexLower(s string) string {
	return utils.MD5(s)
}
