// Package utils 中的 crypto.go 文件提供密码学工具库。
// 封装 MD5、SHA 系列、AES、DES、RSA 等加解密算法，
// 以及 Base64、Hex、URL 等常见编码转换，供扫描器各模块复用。
package utils

import (
	"crypto/cipher"
)

// CryptoMode 表示对称加密模式。
type CryptoMode int

const (
	// CryptoECB 表示电子密码本模式。
	CryptoECB CryptoMode = iota
	// CryptoCBC 表示密码分组链接模式。
	CryptoCBC
	// CryptoCFB 表示密码反馈模式。
	CryptoCFB
	// CryptoOFB 表示输出反馈模式。
	CryptoOFB
	// CryptoCTR 表示计数器模式。
	CryptoCTR
	// CryptoGCM 表示伽罗瓦/计数器模式。
	CryptoGCM
)

// PaddingType 表示分组填充方式。
type PaddingType int

const (
	// PaddingPKCS5 表示 PKCS#5 填充。
	PaddingPKCS5 PaddingType = iota
	// PaddingPKCS7 表示 PKCS#7 填充。
	PaddingPKCS7
	// PaddingZero 表示零填充。
	PaddingZero
	// PaddingNone 表示不填充。
	PaddingNone
)

// RSAKeyPair 表示 RSA 公私钥对。
type RSAKeyPair struct {
	PublicKey  []byte // PEM 编码的公钥
	PrivateKey []byte // PEM 编码的私钥
}

// MD5 计算输入数据的 MD5 散列值（小写十六进制）。
func MD5(data []byte) string {
	// TODO: 调用 crypto/md5 计算散列，
	//  返回 32 位小写十六进制字符串
	return ""
}

// SHA1 计算输入数据的 SHA-1 散列值。
func SHA1(data []byte) string {
	// TODO: 调用 crypto/sha1 计算散列，返回十六进制字符串
	return ""
}

// SHA256 计算输入数据的 SHA-256 散列值。
func SHA256(data []byte) string {
	// TODO: 调用 crypto/sha256 计算散列，返回十六进制字符串
	return ""
}

// SHA512 计算输入数据的 SHA-512 散列值。
func SHA512(data []byte) string {
	// TODO: 调用 crypto/sha512 计算散列，返回十六进制字符串
	return ""
}

// HMACSHA256 使用 HMAC-SHA256 计算消息认证码。
func HMACSHA256(key, data []byte) []byte {
	// TODO: 调用 crypto/hmac + sha256 计算 MAC
	return nil
}

// AESEncrypt 使用 AES 算法加密数据，支持 CBC/CTR/GCM 等模式。
func AESEncrypt(key, iv, plaintext []byte, mode CryptoMode, padding PaddingType) ([]byte, error) {
	// TODO: 校验 key 长度（16/24/32 字节），
	//  根据 mode 构造 cipher.Block，按 padding 处理明文，
	//  返回密文
	return nil, nil
}

// AESDecrypt 使用 AES 算法解密数据。
func AESDecrypt(key, iv, ciphertext []byte, mode CryptoMode, padding PaddingType) ([]byte, error) {
	// TODO: 与 AESEncrypt 对称，解密后按 padding 去除填充
	return nil, nil
}

// DESEncrypt 使用 DES 算法加密数据（8 字节密钥）。
func DESEncrypt(key, iv, plaintext []byte, mode CryptoMode, padding PaddingType) ([]byte, error) {
	// TODO: 校验 key 长度为 8 字节，构造 des.NewCipher，
	//  按 mode 与 padding 加密返回
	return nil, nil
}

// DESDecrypt 使用 DES 算法解密数据。
func DESDecrypt(key, iv, ciphertext []byte, mode CryptoMode, padding PaddingType) ([]byte, error) {
	// TODO: 与 DESEncrypt 对称
	return nil, nil
}

// GenerateRSAKey 生成指定位数的 RSA 密钥对（默认 2048 位）。
func GenerateRSAKey(bits int) (*RSAKeyPair, error) {
	// TODO: 调用 rsa.GenerateKey 生成密钥，
	//  使用 x509 编码并以 PEM 包装返回
	return nil, nil
}

// RSAEncrypt 使用 RSA 公钥加密数据。
func RSAEncrypt(pubKeyPEM, plaintext []byte) ([]byte, error) {
	// TODO: 解析 PEM 公钥，调用 rsa.EncryptPKCS1v15 或 OAEP 加密
	return nil, nil
}

// RSADecrypt 使用 RSA 私钥解密数据。
func RSADecrypt(privKeyPEM, ciphertext []byte) ([]byte, error) {
	// TODO: 解析 PEM 私钥，调用 rsa.DecryptPKCS1v15 或 OAEP 解密
	return nil, nil
}

// Base64Encode 进行 Base64 标准编码。
func Base64Encode(data []byte) string {
	// TODO: 调用 encoding/base64.StdEncoding.EncodeToString
	return ""
}

// Base64Decode 进行 Base64 标准解码。
func Base64Decode(s string) ([]byte, error) {
	// TODO: 调用 encoding/base64.StdEncoding.DecodeString
	return nil, nil
}

// HexEncode 进行十六进制编码。
func HexEncode(data []byte) string {
	// TODO: 调用 encoding/hex.EncodeToString
	return ""
}

// HexDecode 进行十六进制解码。
func HexDecode(s string) ([]byte, error) {
	// TODO: 调用 encoding/hex.DecodeString
	return nil, nil
}

// URLEncode 进行 URL 编码（含特殊字符转义）。
func URLEncode(s string) string {
	// TODO: 调用 url.QueryEscape 编码
	return ""
}

// URLDecode 进行 URL 解码。
func URLDecode(s string) (string, error) {
	// TODO: 调用 url.QueryUnescape 解码
	return "", nil
}

// newBlockMode 根据算法与模式构造 cipher.BlockMode 或 cipher.Stream。
func newBlockMode(block cipher.Block, iv []byte, mode CryptoMode, encrypt bool) (any, error) {
	// TODO: 根据 mode 构造对应加密/解密器，返回
	return nil, nil
}

// applyPadding 对明文进行分组填充。
func applyPadding(data []byte, blockSize int, padding PaddingType) []byte {
	// TODO: 根据 padding 类型对 data 填充至 blockSize 整数倍
	return nil
}

// removePadding 去除分组填充。
func removePadding(data []byte, padding PaddingType) []byte {
	// TODO: 根据 padding 类型去除尾部填充字节
	return nil
}
