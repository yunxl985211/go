// Package brute 中的 ftp_brute.go 实现 FTP 服务爆破。
//
// 主要职责：
//   - 基于用户名与口令字典对目标 FTP 服务进行批量认证尝试
//   - 支持匿名访问检测
//   - 对外暴露 Brute 接口，返回成功结果列表
package brute

// FTPBrute 是 FTP 服务爆破器，对目标 FTP 服务进行用户名与口令的批量认证尝试。
type FTPBrute struct {
	// timeout 表示单次连接超时时间（毫秒）。
	timeout int
	// concurrency 表示并发爆破数。
	concurrency int
}

// NewFTPBrute 创建并返回一个新的 FTP 服务爆破器实例。
func NewFTPBrute() *FTPBrute {
	return &FTPBrute{
		timeout:     5000,
		concurrency: 10,
	}
}

// Brute 对指定主机的 FTP 服务使用给定用户名与口令列表进行爆破，返回成功结果列表。
func (b *FTPBrute) Brute(host string, port int, users, passwords []string) ([]BruteResult, error) {
	// 骨架实现：返回空结果。
	_ = host
	_ = port
	_ = users
	_ = passwords
	return nil, nil
}
