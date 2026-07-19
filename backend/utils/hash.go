// hash.go 提供常用哈希与 HMAC 计算函数,包括 MD5、SHA1、SHA256、
// SHA512、CRC32 与 HMAC-SHA256。
//
// 所有函数均对输入数据只读,不修改原切片,可被并发安全调用。
package utils

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"hash/crc32"
)

// MD5 计算输入数据的 MD5 哈希,返回 32 字符小写十六进制字符串。
func MD5(data []byte) string {
	sum := md5.Sum(data)
	return hex.EncodeToString(sum[:])
}

// SHA1 计算输入数据的 SHA-1 哈希,返回 40 字符小写十六进制字符串。
func SHA1(data []byte) string {
	sum := sha1.Sum(data)
	return hex.EncodeToString(sum[:])
}

// SHA256 计算输入数据的 SHA-256 哈希,返回 64 字符小写十六进制字符串。
func SHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// SHA512 计算输入数据的 SHA-512 哈希,返回 128 字符小写十六进制字符串。
func SHA512(data []byte) string {
	sum := sha512.Sum512(data)
	return hex.EncodeToString(sum[:])
}

// CRC32 计算输入数据的 CRC32 校验和(IEEE 多项式),返回 uint32。
func CRC32(data []byte) uint32 {
	return crc32.ChecksumIEEE(data)
}

// HMACSHA256 使用给定密钥计算输入数据的 HMAC-SHA256,
// 返回 32 字节的原始 MAC 值(未做十六进制编码)。
// 调用方如需十六进制表示可使用 hex.EncodeToString 处理返回值。
func HMACSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}
