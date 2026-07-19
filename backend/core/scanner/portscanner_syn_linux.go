// portscanner_syn_linux.go 在 Linux 平台下提供基于 raw socket 的 SYN 半连接扫描。
// 通过 net.ListenPacket("ip4:tcp", ...) 创建原始套接字,构造 TCP SYN 包发送,
// 监听响应报文判断端口开放(SYN-ACK)或关闭(RST)。
// 需要 CAP_NET_RAW 或 root 权限;权限不足时降级为 TCP 全连接扫描。

//go:build linux
// +build linux

package scanner

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"time"
)

// synReadBuffer 是接收响应报文的缓冲大小(足以容纳完整 IP+TCP 头)。
const synReadBuffer = 4096

// synWaitPerPort 是发送 SYN 后等待响应的超时时间。
const synWaitPerPort = 1500 * time.Millisecond

// scanSYNPlatform 在 Linux 下使用 raw socket 发送 SYN 包执行半连接扫描。
// 任一端口收到 SYN-ACK 即视为开放;收到 RST 或超时视为关闭。
// 权限不足或解析失败时降级为 scanSYNFallback。
func (s *PortScanner) scanSYNPlatform(host string, ports []int) []OpenPort {
	if len(ports) == 0 {
		return nil
	}
	dstIP, err := resolveHostIPv4(host)
	if err != nil || dstIP == nil {
		if s.logger != nil {
			s.logger.Warn("scanner.portscanner",
				fmt.Sprintf("SYN scan resolve %s failed, fallback to TCP connect: %v", host, err))
		}
		return s.scanSYNFallback(host, ports)
	}

	// 创建 raw socket 监听所有入站 TCP。
	conn, err := net.ListenPacket("ip4:tcp", "0.0.0.0")
	if err != nil {
		if s.logger != nil {
			s.logger.Warn("scanner.portscanner",
				fmt.Sprintf("SYN raw socket unavailable (need CAP_NET_RAW), fallback: %v", err))
		}
		return s.scanSYNFallback(host, ports)
	}
	defer func() { _ = conn.Close() }()

	srcIP := net.IPv4(0, 0, 0, 0).To4()
	if srcIP == nil {
		return s.scanSYNFallback(host, ports)
	}

	// 并发发送 SYN,但共用一个 raw socket 接收响应。
	sem := make(chan struct{}, s.concurrency)
	var mu sync.Mutex
	results := make(map[int]bool)
	var wg sync.WaitGroup
	overallDeadline := time.Now().Add(time.Duration(len(ports))*synWaitPerPort/4 + synWaitPerPort*2)
	ctx, cancel := context.WithDeadline(context.Background(), overallDeadline)
	defer cancel()

	// 接收 goroutine: 读取响应报文,解析源端口匹配开放端口。
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, synReadBuffer)
		_ = conn.SetReadDeadline(overallDeadline)
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			n, _, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 20+20 {
				continue // 至少需要 IP 头(20) + TCP 头(20)。
			}
			// 解析 IP 头: ip[12:16] 为源 IP, ip[16:20] 为目的 IP。
			srcIPRaw := net.IP(buf[12:16])
			// 仅处理来自目标 IP 的响应。
			if !sameIPv4(srcIPRaw, dstIP) {
				continue
			}
			// IP 头长度(IHL) 字段,单位 4 字节。
			ihl := int(buf[0]&0x0f) * 4
			if ihl < 20 || n < ihl+20 {
				continue
			}
			tcp := buf[ihl:]
			srcPort := int(binary.BigEndian.Uint16(tcp[0:2]))
			flags := tcp[13]
			// SYN-ACK (flags & 0x12 == 0x12)。
			if flags&0x12 == 0x12 {
				mu.Lock()
				results[srcPort] = true
				mu.Unlock()
			}
		}
	}()

	// 并发发送 SYN 包。
	for _, port := range ports {
		select {
		case <-ctx.Done():
			wg.Wait()
			_ = conn.SetReadDeadline(time.Now())
			<-readDone
			return s.collectSynResults(host, results)
		default:
		}
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			pkt := buildSYNPacket(srcIP, dstIP, uint16(60000+p%4096), uint16(p))
			_ = conn.SetWriteDeadline(time.Now().Add(s.timeout))
			_, _ = conn.WriteTo(pkt, &net.IPAddr{IP: dstIP})
		}(port)
	}
	wg.Wait()
	// 等待短暂时间接收最终响应。
	time.Sleep(synWaitPerPort)
	cancel()
	_ = conn.SetReadDeadline(time.Now())
	<-readDone
	return s.collectSynResults(host, results)
}

// collectSynResults 将 SYN 扫描结果转换为 OpenPort 切片。
func (s *PortScanner) collectSynResults(host string, results map[int]bool) []OpenPort {
	var out []OpenPort
	for port, open := range results {
		if !open {
			continue
		}
		out = append(out, OpenPort{
			Port:     port,
			Protocol: "tcp",
			Service:  guessServiceByPort(port),
		})
	}
	return sortOpenPorts(out)
}

// buildSYNPacket 构造 TCP SYN 报文(不含 IP 头,仅 TCP 段)。
// 由于 net.ListenPacket("ip4:tcp", ...) 会自动注入 IP 头,此处仅写 TCP 段。
// src/dst 为 IPv4 4 字节切片。
func buildSYNPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16) []byte {
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], 0x12345678) // Seq
	binary.BigEndian.PutUint32(tcp[8:12], 0)        // Ack
	dataOffset := 5 << 4                              // 20 字节 TCP 头 / 4 = 5
	tcp[12] = byte(dataOffset)
	tcp[13] = 0x02 // SYN flag
	binary.BigEndian.PutUint16(tcp[14:16], 65535) // Window
	// 计算 TCP 校验和(包含 IPv4 伪首部)。
	pseudo := make([]byte, 12)
	copy(pseudo[0:4], srcIP.To4())
	copy(pseudo[4:8], dstIP.To4())
	pseudo[8] = 0
	pseudo[9] = 6 // TCP protocol number
	binary.BigEndian.PutUint16(pseudo[10:12], 20)
	combined := make([]byte, 0, 12+20)
	combined = append(combined, pseudo...)
	combined = append(combined, tcp...)
	sum := tcpChecksum(combined)
	binary.BigEndian.PutUint16(tcp[16:18], sum)
	// 紧急指针保持 0。
	return tcp
}

// tcpChecksum 计算 TCP 段的校验和(含 IPv4 伪首部)。
// 算法与 icmpChecksum 相同,按 16 位累加取反。
func tcpChecksum(data []byte) uint16 {
	var sum uint32
	length := len(data)
	for i := 0; i+1 < length; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if length%2 == 1 {
		sum += uint32(data[length-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return uint16(^sum)
}

// sameIPv4 比较 4 字节 IPv4 是否相等(忽略 4/16 字节表示差异)。
func sameIPv4(a, b net.IP) bool {
	a4 := a.To4()
	b4 := b.To4()
	if a4 == nil || b4 == nil {
		return false
	}
	return a4[0] == b4[0] && a4[1] == b4[1] && a4[2] == b4[2] && a4[3] == b4[3]
}
