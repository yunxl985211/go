// Package waf 中的 fragmentation.go 实现流量分片模块。
//
// 主要职责：
//   - 支持 TCP 分片、HTTP 分块传输、慢发包三种分片模式
//   - 通过分片绕过 WAF 对完整请求的规则匹配
//   - 对外暴露 TCPFragment、HTTPChunked、SlowSend 接口
package waf

// Fragmentation 是流量分片模块，对请求数据进行分片以绕过 WAF 流量匹配。
type Fragmentation struct {
	// defaultChunkSize 表示默认分片大小（字节）。
	defaultChunkSize int
	// defaultInterval 表示慢发包默认间隔（毫秒）。
	defaultInterval int
}

// NewFragmentation 创建并返回一个新的流量分片模块实例。
func NewFragmentation() *Fragmentation {
	return &Fragmentation{
		defaultChunkSize: 8,
		defaultInterval:  100,
	}
}

// TCPFragment 将数据按指定分片大小切分为多个 TCP 数据包片段，返回片段列表。
func (f *Fragmentation) TCPFragment(data []byte, chunkSize int) [][]byte {
	// 骨架实现：将数据按 chunkSize 简单切分。
	if chunkSize <= 0 || len(data) == 0 {
		return nil
	}
	var chunks [][]byte
	for i := 0; i < len(data); i += chunkSize {
		end := i + chunkSize
		if end > len(data) {
			end = len(data)
		}
		chunk := make([]byte, end-i)
		copy(chunk, data[i:end])
		chunks = append(chunks, chunk)
	}
	return chunks
}

// HTTPChunked 将数据按 HTTP 分块传输编码格式封装，返回封装后的字节流。
func (f *Fragmentation) HTTPChunked(data []byte) []byte {
	// 骨架实现：直接返回原数据。
	return data
}

// SlowSend 按指定间隔对数据进行慢速发送调度（骨架实现仅记录参数）。
func (f *Fragmentation) SlowSend(data []byte, interval int) {
	// 骨架实现：无操作。
	_ = data
	_ = interval
}
