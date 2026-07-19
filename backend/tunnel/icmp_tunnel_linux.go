//go:build linux
// +build linux

// icmp_tunnel_linux.go 在 Linux 平台通过 raw socket 实现 ICMP 隧道的
// 底层收发能力。需要 root 或 CAP_NET_RAW 权限才能成功打开 raw socket。
package tunnel

import (
	"errors"
	"fmt"
	"net"
)

// openICMPSocket 在 Linux 上通过 net.ListenPacket("ip4:icmp", localAddr)
// 打开一个 ICMP raw socket。localAddr 为本机绑定 IP,空字符串或 "0.0.0.0"
// 表示绑定所有接口。需要 root 或 CAP_NET_RAW 权限,否则返回 EPERM 错误。
func openICMPSocket(localAddr string) (net.PacketConn, error) {
	if localAddr == "" {
		localAddr = "0.0.0.0"
	}
	pc, err := net.ListenPacket("ip4:icmp", localAddr)
	if err != nil {
		return nil, fmt.Errorf("linux raw socket (needs root/CAP_NET_RAW): %w", err)
	}
	return pc, nil
}

// sendICMPEcho 通过 raw socket 发送 ICMP Echo Request 到 dst。
// ident 与 seq 为 ICMP 头中的标识符与序列号,payload 嵌入 data 字段。
func sendICMPEcho(pc net.PacketConn, dst net.IP, ident, seq uint16, payload []byte) error {
	if dst == nil {
		return errors.New("nil destination IP")
	}
	pkt := buildICMPPacket(icmpEchoType, ident, seq, payload)
	_, err := pc.WriteTo(pkt, &net.IPAddr{IP: dst})
	return err
}

// sendICMPReply 通过 raw socket 发送 ICMP Echo Reply 到 dst。
// 用于服务端模式将响应返回给客户端。
func sendICMPReply(pc net.PacketConn, dst net.IP, ident, seq uint16, payload []byte) error {
	if dst == nil {
		return errors.New("nil destination IP")
	}
	pkt := buildICMPPacket(icmpEchoReplyType, ident, seq, payload)
	_, err := pc.WriteTo(pkt, &net.IPAddr{IP: dst})
	return err
}
