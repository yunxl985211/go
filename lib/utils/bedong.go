// Package utils 文件 bedong.go：被动式漏洞扫描引擎。
//
// 主要职责：
//   - 通过流量镜像、代理转发解析 HTTP 流量
//   - 被动提取请求参数、响应内容中的漏洞特征与风险点
//   - 全程不主动发包
package utils

import "context"

// VulnFinding 被动扫描发现的漏洞特征。
type VulnFinding struct {
	Type     string
	Severity string
	Target   string
	Evidence string
	Detail   string
}

// TrafficSnapshot HTTP 流量快照，封装请求与响应原始字节。
type TrafficSnapshot struct {
	Request  []byte
	Response []byte
}

// PassiveScanEngine 被动式漏洞扫描引擎。
type PassiveScanEngine struct {
	snapshots []TrafficSnapshot
}

// NewPassiveScanEngine 构造一个新的被动扫描引擎实例。
func NewPassiveScanEngine() *PassiveScanEngine {
	return &PassiveScanEngine{
		snapshots: make([]TrafficSnapshot, 0),
	}
}

// AnalyzeRequest 被动分析 HTTP 请求字节流，返回发现的漏洞特征列表，stub 实现。
func (p *PassiveScanEngine) AnalyzeRequest(req []byte) []VulnFinding {
	return nil
}

// AnalyzeResponse 被动分析 HTTP 响应字节流，返回发现的漏洞特征列表，stub 实现。
func (p *PassiveScanEngine) AnalyzeResponse(resp []byte) []VulnFinding {
	return nil
}

// Start 启动被动扫描引擎，stub 实现。
func (p *PassiveScanEngine) Start(ctx context.Context) error {
	return nil
}
