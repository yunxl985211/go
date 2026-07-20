// Package discovery: password.go 密码生成器，纯内存运算，严禁生成文件。
package discovery

import (
	"crypto/rand"
	"fmt"
	"math/big"
)

// PasswordOptions 密码生成选项
type PasswordOptions struct {
	Length     int  // 长度
	Lowercase  bool // 是否包含小写字母
	Uppercase  bool // 是否包含大写字母
	Digits     bool // 是否包含数字
	Special    bool // 是否包含特殊字符
	NoSimilar  bool // 是否排除易混淆字符 (l, I, O, 0, 1)
}

// DefaultPasswordOptions 返回默认密码选项
func DefaultPasswordOptions() PasswordOptions {
	return PasswordOptions{
		Length:    12,
		Lowercase: true,
		Uppercase: true,
		Digits:    true,
		Special:   false,
		NoSimilar: false,
	}
}

const (
	lowercaseChars = "abcdefghijklmnopqrstuvwxyz"
	uppercaseChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digitChars     = "0123456789"
	specialChars   = "!@#$%^&*()-_=+[]{}|;:,.<>?"
	similarChars   = "lIO01"
)

// Generate 生成随机密码，纯内存运算
func Generate(opts PasswordOptions) (string, error) {
	if opts.Length <= 0 {
		return "", fmt.Errorf("length must be positive")
	}

	var pool string
	if opts.Lowercase {
		pool += lowercaseChars
	}
	if opts.Uppercase {
		pool += uppercaseChars
	}
	if opts.Digits {
		pool += digitChars
	}
	if opts.Special {
		pool += specialChars
	}
	if opts.NoSimilar {
		for _, c := range similarChars {
			pool = removeChar(pool, byte(c))
		}
	}
	if pool == "" {
		return "", fmt.Errorf("no character set selected")
	}

	result := make([]byte, opts.Length)
	poolLen := big.NewInt(int64(len(pool)))
	for i := 0; i < opts.Length; i++ {
		n, err := rand.Int(rand.Reader, poolLen)
		if err != nil {
			return "", err
		}
		result[i] = pool[n.Int64()]
	}
	return string(result), nil
}

// GenerateBatch 批量生成密码
func GenerateBatch(count int, opts PasswordOptions) ([]string, error) {
	if count <= 0 {
		return nil, fmt.Errorf("count must be positive")
	}
	result := make([]string, count)
	for i := 0; i < count; i++ {
		p, err := Generate(opts)
		if err != nil {
			return nil, err
		}
		result[i] = p
	}
	return result, nil
}

// Mutate 密码变异（基于原始密码生成变体）
func Mutate(password string, count int) []string {
	variants := make([]string, 0, count+1)
	variants = append(variants, password)
	suffixes := []string{"1", "123", "1234", "!", "@123", "2024", "2025", "#1", "$1", "%1"}
	for i := 0; i < count && i < len(suffixes); i++ {
		variants = append(variants, password+suffixes[i])
	}
	return variants
}

func removeChar(s string, c byte) string {
	var result []byte
	for i := 0; i < len(s); i++ {
		if s[i] != c {
			result = append(result, s[i])
		}
	}
	return string(result)
}
