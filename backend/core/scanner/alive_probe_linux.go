// alive_probe_linux.go 在 Linux 平台下提供基于 raw socket 的 ICMP 探测实现。
// 通过 net.ListenPacket("ip4:icmp", ...) 创建原始套接字,需 CAP_NET_RAW 或 root 权限。
// 权限不足或其它失败均返回 false,不 panic。

//go:build linux
// +build linux

package scanner

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

// icmpEchoIdentifier 是本扫描器发送 ICMP Echo 时使用的标识符。
const icmpEchoIdentifier = 0x5A5A

// probeICMPPlatform 在 Linux 下通过 raw socket 发送 ICMP Echo Request。
// host 可为 IP 或域名;域名先经系统 resolver 解析为 IPv4。
// 任何错误(权限不足、解析失败、超时)均返回 false。
func (p *AliveProber) probeICMPPlatform(host string) bool {
	ip, err := resolveHostIPv4(host)
	if err != nil || ip == nil {
		return false
	}
	conn, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		if p.logger != nil {
			p.logger.Debug("scanner.alive_probe",
				fmt.Sprintf("icmp raw socket unavailable (need CAP_NET_RAW): %v", err))
		}
		return false
	}
	defer func() { _ = conn.Close() }()

	// 构造 ICMP Echo Request: type(8) code(0) checksum id seq payload。
	msg := make([]byte, 16)
	msg[0] = 8 // Type: Echo Request
	msg[1] = 0 // Code
	binary.BigEndian.PutUint16(msg[4:6], icmpEchoIdentifier)
	binary.BigEndian.PutUint16(msg[6:8], 1) // Sequence
	// Payload: 时间戳。
	now := time.Now().UnixNano()
	binary.BigEndian.PutUint64(msg[8:16], uint64(now))
	// 计算校验和(在填充字段前)。
	cs := icmpChecksum(msg)
	binary.BigEndian.PutUint16(msg[2:4], cs)

	// 设置写超时。
	_ = conn.SetWriteDeadline(time.Now().Add(p.timeout))
	if _, err := conn.WriteTo(msg, &net.IPAddr{IP: ip}); err != nil {
		return false
	}

	// 读取响应,限制超时与缓冲大小。
	buf := make([]byte, 1500)
	_ = conn.SetReadDeadline(time.Now().Add(p.timeout))
	n, _, err := conn.ReadFrom(buf)
	if err != nil || n < 8 {
		return false
	}
	// 检查 ICMP Type 是否为 Echo Reply(0)。
	if buf[0] != 0 {
		return false
	}
	return true
}

// icmpChecksum 计算 ICMP 报文的校验和,返回网络字节序的 uint16。
// 算法: 将数据按 16 位累加(奇数字节末尾补 0),取反得到校验和。
func icmpChecksum(data []byte) uint16 {
	var sum uint32
	length := len(data)
	for i := 0; i+1 < length; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if length%2 == 1 {
		// 奇数长度: 末尾字节按高位补 0。
		sum += uint32(data[length-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return uint16(^sum)
}

// resolveHostIPv4 将 host(IP 或域名)解析为 net.IP。已是 IPv4 时直接返回。
func resolveHostIPv4(host string) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4, nil
		}
		return nil, fmt.Errorf("not an ipv4 address: %s", host)
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4, nil
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no ip resolved for %s", host)
	}
	return nil, fmt.Errorf("no ipv4 resolved for %s", host)
}
