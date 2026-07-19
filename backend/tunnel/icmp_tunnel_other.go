//go:build !linux
// +build !linux

// icmp_tunnel_other.go 在非 Linux 平台(Windows/macOS 等)提供 ICMP 隧道的
// 降级实现。由于 raw socket 在这些平台上需要管理员权限且行为不一致,
// 此文件直接返回明确错误,提示用户切换到 Linux 平台或使用其他隧道类型。
package tunnel

import (
	"errors"
	"net"
)

// errICMPUnsupported 是非 Linux 平台返回的标准错误信息。
var errICMPUnsupported = errors.New("icmp_tunnel: raw socket 仅在 Linux 平台支持,需 root/管理员权限;当前平台不可用,请使用 http/dns/websocket/ssh 隧道替代")

// openICMPSocket 在非 Linux 平台直接返回错误,提示用户切换平台或隧道类型。
// localAddr 参数仅为保持与 Linux 实现签名一致,无实际作用。
func openICMPSocket(localAddr string) (net.PacketConn, error) {
	return nil, errICMPUnsupported
}

// sendICMPEcho 在非 Linux 平台始终返回错误。
func sendICMPEcho(pc net.PacketConn, dst net.IP, ident, seq uint16, payload []byte) error {
	return errICMPUnsupported
}

// sendICMPReply 在非 Linux 平台始终返回错误。
func sendICMPReply(pc net.PacketConn, dst net.IP, ident, seq uint16, payload []byte) error {
	return errICMPUnsupported
}
