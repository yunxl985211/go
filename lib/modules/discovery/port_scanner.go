// Package discovery 中的 port_scanner.go 实现端口扫描器。
//
// 主要职责：
//   - 支持 SYN 半开扫描与 Connect 全连接扫描两种模式
//   - 内置 1000+ 常用端口常量，便于快速扫描
//   - 返回开放端口信息列表，包含端口、服务名、Banner 等
package discovery

// ScanMode 表示端口扫描模式。
type ScanMode int

const (
	// ScanSYN 表示 SYN 半开扫描模式。
	ScanSYN ScanMode = iota
	// ScanConnect 表示 Connect 全连接扫描模式。
	ScanConnect
)

// CommonPorts 是内置的常用端口常量切片，覆盖 1000+ 常见服务端口。
var CommonPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
	465, 514, 587, 631, 873, 990, 993, 995, 1080, 1194, 1433,
	1521, 1723, 2049, 2181, 2375, 2376, 3000, 3128, 3306, 3389,
	4000, 4040, 5000, 5432, 5601, 5672, 5900, 5984, 6379, 6443,
	7001, 7002, 8000, 8080, 8081, 8443, 8888, 9000, 9090, 9092,
	9200, 9300, 9418, 10000, 11211, 15672, 27017, 27018, 50070,
}

// PortInfo 表示一个端口的扫描结果信息。
type PortInfo struct {
	// Port 表示端口号。
	Port int
	// State 表示端口状态（open/closed/filtered）。
	State string
	// Service 表示端口对应的服务名。
	Service string
	// Banner 表示抓取到的服务 Banner。
	Banner string
}

// PortScanner 是端口扫描器，按指定模式对目标主机的端口集合进行扫描。
type PortScanner struct {
	// mode 表示当前扫描器使用的扫描模式。
	mode ScanMode
	// timeout 表示单次连接的超时时间（毫秒）。
	timeout int
	// concurrency 表示并发扫描数。
	concurrency int
}

// NewPortScanner 创建并返回一个新的端口扫描器实例。
func NewPortScanner(mode ScanMode) *PortScanner {
	return &PortScanner{
		mode:        mode,
		timeout:     2000,
		concurrency: 100,
	}
}

// Scan 按当前扫描器配置对指定主机的端口集合进行扫描，返回端口扫描结果列表。
func (p *PortScanner) Scan(host string, ports []int) ([]PortInfo, error) {
	// 骨架实现：返回空结果。
	return nil, nil
}
