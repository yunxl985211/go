// Package discovery 是资产发现模块。
// 实现主机存活探测、端口扫描、服务指纹识别、操作系统指纹识别等资产探测能力。
// 支持 ICMP、TCP SYN、ARP、UDP 等多种检测模式，高并发下保障准确率。
package discovery

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"gosm/lib/core"
	"gosm/lib/utils"
)

// Module 资产发现业务模块，实现 core.Module 接口。
type Module struct{}

// New 构造资产发现模块实例。
func New() *Module { return &Module{} }

// Name 模块名。
func (m *Module) Name() string { return "资产发现模块" }

// Kind 任务种类。
func (m *Module) Kind() core.TaskKind { return core.KindDiscovery }

// Execute 执行资产发现扫描。
// 流程：解析目标 → 端口扫描 → 服务指纹识别 → 结果汇总。
func (m *Module) Execute(ctx context.Context, task *core.Task, emit core.ResultEmitter) error {
	opts := task.Options
	// 解析端口列表：优先用户指定，否则用 Top-N
	ports := opts.Ports
	if len(ports) == 0 {
		topN := opts.TopPorts
		if topN <= 0 {
			topN = 100
		}
		ports = utils.TopPorts(topN)
	}
	if len(ports) == 0 {
		return fmt.Errorf("无可扫描端口")
	}

	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = 256
	}
	timeoutMs := opts.TimeoutSec * 1000
	if timeoutMs <= 0 {
		timeoutMs = 1500
	}

	total := len(task.Targets) * len(ports)
	task.SetTotal(total)
	emit.Log(core.LogInfo, fmt.Sprintf("开始资产发现: 目标数=%d 端口数=%d 总探测数=%d 并发=%d",
		len(task.Targets), len(ports), total, concurrency))

	var done atomic.Int64
	// 端口扫描器：对每个目标并发探测端口
	scanner := newPortScanner(concurrency, timeoutMs)
	for _, target := range task.Targets {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// 主机名解析为 IP
		host := utils.ResolveHost(target)
		emit.Log(core.LogDebug, fmt.Sprintf("扫描目标 %s (resolved=%s)", target, host))

		openPorts := scanner.scan(ctx, host, ports, func(port int) {
			d := int(done.Add(1))
			emit.Progress(d, total)
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}

		if len(openPorts) == 0 {
			emit.Log(core.LogInfo, fmt.Sprintf("目标 %s 未发现开放端口", host))
			continue
		}

		// 推送端口结果 + 资产结果
		for _, p := range openPorts {
			service, svcName := utils.LookupService(p.Port)
			r := core.NewResult(task.ID)
			r.Type = core.ResultPort
			r.Name = fmt.Sprintf("开放端口 %d/%s", p.Port, p.Protocol)
			r.Risk = core.RiskInfo
			r.Target = fmt.Sprintf("%s:%d", host, p.Port)
			r.Port = p.Port
			r.Protocol = p.Protocol
			r.Service = service
			r.Evidence = p.Banner
			r.Tags = []string{"port", service}
			r.Solution = ""
			emit.Emit(r)

			// 服务指纹识别
			if opts.ServiceFingerprint && service != "" {
				sr := core.NewResult(task.ID)
				sr.Type = core.ResultService
				sr.Name = svcName
				if sr.Name == "" {
					sr.Name = service
				}
				sr.Risk = core.RiskInfo
				sr.Target = fmt.Sprintf("%s:%d", host, p.Port)
				sr.Port = p.Port
				sr.Protocol = p.Protocol
				sr.Service = service
				sr.Evidence = p.Banner
				sr.Tags = []string{"service", service}
				emit.Emit(sr)
			}

			// 资产条目
			ar := core.NewResult(task.ID)
			ar.Type = core.ResultAsset
			ar.Name = host
			ar.Risk = core.RiskInfo
			ar.Target = fmt.Sprintf("%s:%d", host, p.Port)
			ar.Port = p.Port
			ar.Protocol = p.Protocol
			ar.Service = service
			ar.Tags = []string{"asset"}
			emit.Emit(ar)
		}

		emit.Log(core.LogInfo, fmt.Sprintf("目标 %s 发现开放端口 %d 个", host, len(openPorts)))
	}

	emit.Log(core.LogInfo, fmt.Sprintf("资产发现完成, 共发现 %d 个开放端口", done.Load()))
	return nil
}

// openPort 描述一个开放的端口及其抓取到的 Banner。
type openPort struct {
	Port     int
	Protocol string
	Banner   string
}

// portScanner 端口扫描器，使用工作协程池并发探测。
type portScanner struct {
	concurrency int
	timeoutMs   int
}

func newPortScanner(concurrency, timeoutMs int) *portScanner {
	return &portScanner{concurrency: concurrency, timeoutMs: timeoutMs}
}

// scan 对单个 host 的端口列表进行并发 TCP connect 探测。
// onOpen 在每个端口探测完成（无论开闭）后调用，用于进度更新。
func (s *portScanner) scan(ctx context.Context, host string, ports []int, onDone func(port int)) []openPort {
	// 控制并发的信号量
	sem := make(chan struct{}, s.concurrency)
	results := make([]openPort, 0, len(ports))
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, p := range ports {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(port int) {
			defer wg.Done()
			defer func() { <-sem }()
			defer onDone(port)

			if utils.TCPConnectProbe(host, port, s.timeoutMs) {
				banner := ""
				if isHTTPPort(port) {
					banner = utils.GrabBanner(host, port, s.timeoutMs, "GET / HTTP/1.0\r\nHost: "+host+"\r\n\r\n")
				} else {
					banner = utils.GrabBanner(host, port, s.timeoutMs, "")
				}
				mu.Lock()
				results = append(results, openPort{Port: port, Protocol: "tcp", Banner: banner})
				mu.Unlock()
			}
		}(p)
	}
	wg.Wait()
	return results
}

// isHTTPPort 判断端口是否可能是 HTTP 服务（用于决定 Banner 抓取方式）。
func isHTTPPort(port int) bool {
	switch port {
	case 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 443, 8000, 8080, 8081, 8443, 8888, 9000, 7001, 9090, 5601, 9200:
		return true
	}
	return false
}

// _ 确保 time 包在 banner 抓取延迟场景下被引用（占位，保留 import 便于后续扩展）。
var _ = time.Second
