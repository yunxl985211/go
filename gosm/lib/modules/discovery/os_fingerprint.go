// Package discovery: os_fingerprint.go 操作系统指纹识别。
// 基于 TTL、TCP Window Size 等启发式判断。
package discovery

import (
	"net"
	"strconv"
	"strings"
	"time"
)

// OSFingerprint OS 指纹结果
type OSFingerprint struct {
	IP         string
	Guess      string   // 猜测的 OS 名称
	Confidence float64  // 置信度 0-1
	TTL        int      // 观察到的 TTL
	Window     int      // TCP Window Size
	Alternates []string // 备选 OS
}

// GuessOS 基于 TTL 猜测操作系统
// 常见默认 TTL:
//   Linux/Unix: 64
//   Windows: 128
//   macOS: 64
//   Solaris: 254
//   Cisco/Network devices: 255
func GuessOS(ttl int) (string, float64, []string) {
	if ttl <= 0 {
		return "unknown", 0, nil
	}
	switch {
	case ttl >= 240 && ttl <= 255:
		return "Cisco/Network Device", 0.85, []string{"Solaris"}
	case ttl >= 120 && ttl <= 130:
		return "Windows", 0.9, nil
	case ttl >= 60 && ttl <= 70:
		return "Linux/Unix/macOS", 0.85, nil
	case ttl >= 240:
		return "Solaris", 0.7, []string{"Network Device"}
	default:
		return "unknown", 0.3, nil
	}
}

// FingerprintOS 探测目标 OS（通过 TCP 连接获取 TTL）
func FingerprintOS(ip string, port int, timeout time.Duration) *OSFingerprint {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return &OSFingerprint{IP: ip, Guess: "unknown"}
	}
	defer conn.Close()

	// 注意：Go 标准库不直接暴露 TTL，需要原始套接字
	// 这里通过 TCP 连接成功判断主机存活，并基于服务 banner 猜测
	fp := &OSFingerprint{
		IP: ip,
	}
	// 抓取 banner
	buf := make([]byte, 256)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _ := conn.Read(buf)
	banner := strings.ToLower(string(buf[:n]))
	if strings.Contains(banner, "ubuntu") || strings.Contains(banner, "debian") {
		fp.Guess = "Linux (Ubuntu/Debian)"
		fp.Confidence = 0.7
	} else if strings.Contains(banner, "centos") || strings.Contains(banner, "redhat") {
		fp.Guess = "Linux (CentOS/RHEL)"
		fp.Confidence = 0.7
	} else if strings.Contains(banner, "microsoft") || strings.Contains(banner, "iis") {
		fp.Guess = "Windows"
		fp.Confidence = 0.7
	} else {
		fp.Guess = "unknown"
		fp.Confidence = 0.3
	}
	return fp
}

// FingerprintFromBanner 基于 banner 推测 OS
func FingerprintFromBanner(banner string) string {
	banner = strings.ToLower(banner)
	switch {
	case strings.Contains(banner, "ubuntu"), strings.Contains(banner, "debian"):
		return "Linux (Ubuntu/Debian)"
	case strings.Contains(banner, "centos"), strings.Contains(banner, "rhel"), strings.Contains(banner, "redhat"):
		return "Linux (CentOS/RHEL)"
	case strings.Contains(banner, "microsoft"), strings.Contains(banner, "iis"), strings.Contains(banner, "windows"):
		return "Windows"
	case strings.Contains(banner, "freebsd"):
		return "FreeBSD"
	case strings.Contains(banner, "macos"), strings.Contains(banner, "darwin"):
		return "macOS"
	case strings.Contains(banner, "openssh"):
		// OpenSSH 在多种系统上运行，难以精确判断
		return "Linux/Unix"
	case strings.Contains(banner, "openssh_for_windows"):
		return "Windows"
	}
	return "unknown"
}

// TCPWindowToOS 根据 TCP Window Size 推测 OS
func TCPWindowToOS(windowSize int) string {
	switch windowSize {
	case 8192:
		return "Windows 7/8/10"
	case 65535:
		return "macOS / FreeBSD"
	case 5840:
		return "Linux 2.4+"
	case 29200:
		return "Linux 3.x+"
	case 14600:
		return "Linux (some)"
	}
	return "unknown"
}
