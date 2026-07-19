// portscanner_syn_other.go 在非 Linux 平台(Windows/macOS 等)下提供 SYN 扫描的降级实现。
// 由于 Windows/macOS 不支持原生 raw socket,ScanSYN 直接降级为 TCP 全连接扫描。
// 任何错误返回降级结果,不 panic。

//go:build !linux
// +build !linux

package scanner

// scanSYNPlatform 在非 Linux 平台下降级为 TCP 全连接扫描。
// Windows/macOS 不支持原生 raw socket 发送 SYN 包,直接调用 scanSYNFallback。
func (s *PortScanner) scanSYNPlatform(host string, ports []int) []OpenPort {
	return s.scanSYNFallback(host, ports)
}
