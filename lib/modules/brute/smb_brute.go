// Package brute 中的 smb_brute.go 实现 SMB 服务爆破。
//
// 主要职责：
//   - 基于用户名与口令字典对目标 SMB 服务进行批量认证尝试
//   - 支持空会话与匿名共享检测
//   - 对外暴露 Brute 接口，返回成功结果列表
package brute

// SMBBrute 是 SMB 服务爆破器，对目标 SMB 服务进行用户名与口令的批量认证尝试。
type SMBBrute struct {
	// timeout 表示单次连接超时时间（毫秒）。
	timeout int
	// concurrency 表示并发爆破数。
	concurrency int
}

// NewSMBBrute 创建并返回一个新的 SMB 服务爆破器实例。
func NewSMBBrute() *SMBBrute {
	return &SMBBrute{
		timeout:     5000,
		concurrency: 10,
	}
}

// Brute 对指定主机的 SMB 服务使用给定用户名与口令列表进行爆破，返回成功结果列表。
func (b *SMBBrute) Brute(host string, port int, users, passwords []string) ([]BruteResult, error) {
	// 骨架实现：返回空结果。
	_ = host
	_ = port
	_ = users
	_ = passwords
	return nil, nil
}
