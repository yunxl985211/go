// Package discovery 提供 GOSM 资产发现与编解码能力。
//
// os_fingerprint.go 实现操作系统指纹识别：基于 TCP/IP 协议栈特征探测目标操作系统类型与版本。
package discovery

import (
	"context"
	"time"
)

// OSFamily 表示识别到的操作系统大类。
type OSFamily int

const (
	// OSFamilyUnknown 表示未识别。
	OSFamilyUnknown OSFamily = iota
	// OSFamilyLinux 表示 Linux 系列。
	OSFamilyLinux
	// OSFamilyWindows 表示 Windows 系列。
	OSFamilyWindows
	// OSFamilyBSD 表示 BSD / macOS 系列。
	OSFamilyBSD
	// OSFamilySolaris 表示 Solaris / illumos 系列。
	OSFamilySolaris
	// OSFamilyNetworkDevice 表示网络设备（路由器/交换机/防火墙）。
	OSFamilyNetworkDevice
)

// OSInfo 表示识别出的目标操作系统详细信息。
type OSInfo struct {
	// Family 操作系统大类。
	Family OSFamily
	// Name 操作系统名称（如 "Linux Kernel"、"Windows 10"）。
	Name string
	// Version 操作系统版本（如 "5.15.0"）。
	Version string
	// Accuracy 识别置信度（0-100）。
	Accuracy int
	// DeviceType 设备类型（general purpose / router / printer / ...）。
	DeviceType string
	// Details 用于诊断的原始指纹特征详情。
	Details map[string]string
}

// OSFingerprinter 操作系统指纹识别器，基于 TCP/IP 协议栈特征进行 OS 识别。
type OSFingerprinter struct {
	// Host 目标主机 IP 或域名。
	Host string
	// Timeout 单次探测超时。
	Timeout time.Duration
	// Probes 发送的探针集合（TCP/ICMP/UDP 组合）。
	Probes []string
	// ctx 用于取消与超时控制。
	ctx context.Context
}

// NewOSFingerprinter 创建 OS 指纹识别器实例。
func NewOSFingerprinter(host string) *OSFingerprinter {
	// TODO: 初始化 OSFingerprinter，设置默认探针集
	return &OSFingerprinter{
		Host:    host,
		Timeout: 5 * time.Second,
		Probes:  []string{"tcp_syn", "tcp_ack", "icmp_echo", "tcp_win"},
		ctx:     context.Background(),
	}
}

// Fingerprint 执行操作系统指纹识别，返回识别结果。
// 若多个 OS 匹配则返回置信度最高的一项。
func (f *OSFingerprinter) Fingerprint() (OSInfo, error) {
	// TODO: 收集 TCP/IP 协议栈特征（TTL/Window/DF/Options/...）
	// TODO: 与内置 OS 指纹库匹配，按相似度排序
	// TODO: 返回置信度最高的 OSInfo
	return OSInfo{Family: OSFamilyUnknown}, nil
}

// collectTCPSignature 收集 TCP 协议栈指纹特征（TTL、Window、Options、DF 标志等）。
func (f *OSFingerprinter) collectTCPSignature() (map[string]string, error) {
	// TODO: 发送 SYN 探针，解析响应包字段
	// TODO: 输出 SEQ/ACK 行为、TTL、Window、TCP Options 顺序
	return nil, nil
}

// matchFingerprint 将收集到的特征与内置 OS 指纹库匹配。
func (f *OSFingerprinter) matchFingerprint(signature map[string]string) OSInfo {
	// TODO: 遍历内置 OS 指纹库，计算特征相似度
	// TODO: 返回相似度最高的 OSInfo
	_ = signature
	return OSInfo{Family: OSFamilyUnknown}
}

// WithContext 注入 context 用于取消与超时控制。
func (f *OSFingerprinter) WithContext(ctx context.Context) *OSFingerprinter {
	// TODO: 替换内部 ctx 并返回 f
	if ctx == nil {
		return f
	}
	f.ctx = ctx
	return f
}

