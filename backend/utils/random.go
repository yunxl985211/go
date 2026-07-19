// Package utils 提供无影扫描器各模块共享的工具函数,包括随机数据生成、
// 哈希、文件读取(仅内嵌资源,严禁写文件)、字符串变形与 URL 处理。
//
// 本包所有函数均为并发安全(无包级可变状态),可被任意协程并发调用。
package utils

import (
	"math/rand"
	"sync"
	"time"
)

// randomMu 仅用于在 Go 1.20 以下保护全局 rand 源。
// Go 1.20+ 的 rand 顶层函数已自动并发安全,此处保留以兼容旧版。
var randomMu sync.Mutex

// randomLetters 是用于生成随机字符串的字母表,包含大小写字母与数字。
const randomLetters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

// userAgents 是常见浏览器的 User-Agent 池,用于随机化扫描请求头。
var userAgents = []string{
	// Chrome on Windows
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/117.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/116.0.0.0 Safari/537.36",
	// Chrome on macOS
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36",
	// Chrome on Linux
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
	"Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
	"Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0",
	// Firefox on Windows
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:119.0) Gecko/20100101 Firefox/119.0",
	// Firefox on macOS
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 14.2; rv:121.0) Gecko/20100101 Firefox/121.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 14.1; rv:120.0) Gecko/20100101 Firefox/120.0",
	// Safari on macOS
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Safari/605.1.15",
	// Edge on Windows
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36 Edg/119.0.0.0",
	// Opera
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 OPR/106.0.0.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 OPR/106.0.0.0",
	// Mobile Safari iOS
	"Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
	"Mozilla/5.0 (iPad; CPU OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
	// Chrome on Android
	"Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
	"Mozilla/5.0 (Linux; Android 13; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
	// Bots / tools
	"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
	"Mozilla/5.0 (compatible; Bingbot/2.0; +http://www.bing.com/bingbot.htm)",
	"Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm) Chrome/120.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; Xbox; Xbox One) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edge/40.15063.0",
}

// RandomString 返回长度为 n 的随机字符串,字符取自大小写字母与数字。
// n <= 0 时返回空字符串。
func RandomString(n int) string {
	if n <= 0 {
		return ""
	}
	b := make([]byte, n)
	randomMu.Lock()
	for i := range b {
		b[i] = randomLetters[rand.Intn(len(randomLetters))]
	}
	randomMu.Unlock()
	return string(b)
}

// RandomUserAgent 从内置 User-Agent 池中随机返回一个。
// 池内包含 30+ 个常见桌面与移动浏览器 UA,适合用于扫描请求头伪装。
func RandomUserAgent() string {
	randomMu.Lock()
	idx := rand.Intn(len(userAgents))
	randomMu.Unlock()
	return userAgents[idx]
}

// RandomDelay 返回介于 [minMs, maxMs] 毫秒之间的随机延迟。
// minMs > maxMs 时会被自动交换;两者都 <= 0 时返回 0。
func RandomDelay(minMs, maxMs int) time.Duration {
	if minMs > maxMs {
		minMs, maxMs = maxMs, minMs
	}
	if maxMs <= 0 {
		return 0
	}
	if minMs < 0 {
		minMs = 0
	}
	randomMu.Lock()
	delta := 0
	if maxMs > minMs {
		delta = rand.Intn(maxMs - minMs)
	}
	randomMu.Unlock()
	return time.Duration(minMs+delta) * time.Millisecond
}

// RandomInt 返回介于 [min, max] 之间的随机整数(闭区间)。
// min > max 时会被自动交换。
func RandomInt(min, max int) int {
	if min > max {
		min, max = max, min
	}
	if min == max {
		return min
	}
	randomMu.Lock()
	defer randomMu.Unlock()
	return min + rand.Intn(max-min+1)
}

// RandomChoice 从字符串切片中随机返回一个元素。
// 切片为空时返回空字符串。
func RandomChoice(slice []string) string {
	if len(slice) == 0 {
		return ""
	}
	randomMu.Lock()
	idx := rand.Intn(len(slice))
	randomMu.Unlock()
	return slice[idx]
}

// UserAgentCount 返回内置 User-Agent 池大小,主要供测试断言使用。
func UserAgentCount() int {
	return len(userAgents)
}
