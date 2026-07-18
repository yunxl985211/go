// Package brute 中的 rdp_brute.go 实现 RDP 服务爆破。
//
// 主要职责：
//   - 基于用户名与口令字典对目标 RDP 服务进行批量认证尝试
//   - 适配 RDP 协议的安全层协商
//   - 对外暴露 Brute 接口，返回成功结果列表
package brute

// RDPBrute 是 RDP 服务爆破器，对目标 RDP 服务进行用户名与口令的批量认证尝试。
type RDPBrute struct {
	// timeout 表示单次连接超时时间（毫秒）。
	timeout int
	// concurrency 表示并发爆破数。
	concurrency int
}

// NewRDPBrute 创建并返回一个新的 RDP 服务爆破器实例。
func NewRDPBrute() *RDPBrute {
	return &RDPBrute{
		timeout:     8000,
		concurrency: 5,
	}
}

// Brute 对指定主机的 RDP 服务使用给定用户名与口令列表进行爆破，返回成功结果列表。
func (b *RDPBrute) Brute(host string, port int, users, passwords []string) ([]BruteResult, error) {
	// 骨架实现：返回空结果。
	_ = host
	_ = port
	_ = users
	_ = passwords
	return nil, nil
}
