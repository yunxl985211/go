// Package waf 实现 WAF 绕过核心能力（流量分片子模块）。
package waf

// FragmentStrategy 表示流量分片的策略类型。
type FragmentStrategy string

const (
	// FragmentTCP 表示 TCP 层分片（操纵 PSH/URG 标志与包大小）。
	FragmentTCP FragmentStrategy = "tcp"
	// FragmentChunked 表示 HTTP chunked 分块传输编码。
	FragmentChunked FragmentStrategy = "chunked"
	// FragmentSlowSend 表示慢速发包（按字节/字符延时发送）。
	FragmentSlowSend FragmentStrategy = "slow_send"
	// FragmentOverlap 表示 TCP 重叠分片（绕过有状态重组 WAF）。
	FragmentOverlap FragmentStrategy = "overlap"
)

// Fragmentation 通过流量分片绕过基于流重组的 WAF 规则。
// 支持 TCP 分片、HTTP 分块传输、慢发包技术，并可组合使用以最大化绕过成功率。
type Fragmentation struct {
	// strategy 当前分片策略。
	strategy FragmentStrategy
	// chunkSize 分片大小（字节）。
	chunkSize int
	// delayMs 慢发包延时（毫秒）。
	delayMs int
}

// NewFragmentation 构造分片器实例。
func NewFragmentation(strategy FragmentStrategy, chunkSize, delayMs int) *Fragmentation {
	return &Fragmentation{strategy: strategy, chunkSize: chunkSize, delayMs: delayMs}
}

// Fragment 对原始流量按策略进行分片处理，返回分片序列。
func (f *Fragmentation) Fragment(payload []byte) ([][]byte, error) {
	// TODO: 按策略拆分 payload
	//   - TCP：按 chunkSize 切包并设置 PSH/URG
	//   - Chunked：将 body 改写为 Transfer-Encoding: chunked 格式
	//   - SlowSend：拆为单字节序列并附加延时
	//   - Overlap：构造带偏移的重叠分片
	return nil, nil
}

// Send 将分片序列按策略发送到目标连接。
func (f *Fragmentation) Send(conn any, fragments [][]byte) error {
	// TODO: 通过 conn 逐片发送，按 strategy 决定发送节奏
	return nil
}

