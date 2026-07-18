// Package utils 文件 crypto.go：密码学工具库。
//
// 主要职责：
//   - MD5/SHA 系列/AES/DES/RSA 加解密
//   - Base64/Hex/URL 编码转换
package utils

import (
	"crypto/aes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"net/url"
)

// MD5 计算输入数据的 MD5 摘要（十六进制字符串）。
func MD5(data []byte) string {
	sum := md5.Sum(data)
	return hex.EncodeToString(sum[:])
}

// SHA1 计算输入数据的 SHA1 摘要（十六进制字符串）。
func SHA1(data []byte) string {
	sum := sha1.Sum(data)
	return hex.EncodeToString(sum[:])
}

// SHA256 计算输入数据的 SHA256 摘要（十六进制字符串）。
func SHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// AESEncrypt 使用 AES 算法加密明文，stub 实现。
func AESEncrypt(key, plaintext []byte) ([]byte, error) {
	_, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return nil, nil
}

// AESDecrypt 使用 AES 算法解密密文，stub 实现。
func AESDecrypt(key, ciphertext []byte) ([]byte, error) {
	_, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return nil, nil
}

// DESDecrypt 使用 DES 算法解密密文，stub 实现。
func DESDecrypt(key, ciphertext []byte) ([]byte, error) {
	_ = key
	_ = ciphertext
	return nil, nil
}

// RSAEncrypt 使用 RSA 公钥加密明文，stub 实现。
func RSAEncrypt(pubKey []byte, plaintext []byte) ([]byte, error) {
	_ = plaintext
	block, _ := pem.Decode(pubKey)
	if block == nil {
		return nil, nil
	}
	_, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	return nil, nil
}

// Base64Encode 对输入数据进行 Base64 编码。
func Base64Encode(data []byte) string {
	return base64.StdEncoding.EncodeToString(data)
}

// Base64Decode 对 Base64 字符串解码。
func Base64Decode(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}

// HexEncode 对输入数据进行十六进制编码。
func HexEncode(data []byte) string {
	return hex.EncodeToString(data)
}

// URLEncode 对字符串进行 URL 编码。
func URLEncode(s string) string {
	return url.QueryEscape(s)
}
