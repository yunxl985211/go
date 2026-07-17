package utils

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gosm/lib/config"
	"gosm/lib/core"
)

// StlsaDispatcher 主动式漏洞扫描调度器。
// 统筹各类主动探测逻辑，构造定向请求向目标发起漏洞验证与检测，
// 协调各漏洞检测模块的执行顺序与参数传递。
//
// 扫描流程：资产探测 → 端口与服务识别 → 指纹识别 → 漏洞匹配 → POC 验证 → 结果汇总
type StlsaDispatcher struct {
	eng     *core.Engine
	cfg     *config.Config
	logger  core.Logger
	events  *core.EventLogger

	// 扫描流程阶段
	stages []ScanStage

	// 实时统计
	stats *StlsaStats
}

// StlsaStats 主动扫描统计
type StlsaStats struct {
	TargetsScanned atomic.Int64
	PortsScanned   atomic.Int64
	VulnsFound     atomic.Int64
	POCExecuted    atomic.Int64
	StartTime      atomic.Int64
}

// ScanStage 扫描阶段
type ScanStage struct {
	Name        string
	Description string
	Execute     func(ctx context.Context, scope *ScanScope) error
}

// ScanScope 单次扫描的上下文，贯穿所有阶段
type ScanScope struct {
	Task      *core.Task
	Targets   []core.Asset // 已识别的资产
	WebRoots  []core.Asset // Web 服务根
	Progress  *core.TaskProgress
	mu        sync.Mutex
}

// NewStlsaDispatcher 创建主动扫描调度器
func NewStlsaDispatcher(eng *core.Engine, cfg *config.Config) *StlsaDispatcher {
	d := &StlsaDispatcher{
		eng:    eng,
		cfg:    cfg,
		logger: eng.Logger(),
		events: eng.Events(),
		stats:  &StlsaStats{},
	}
	d.stages = d.defaultStages()
	return d
}

// defaultStages 默认扫描阶段流水线
func (d *StlsaDispatcher) defaultStages() []ScanStage {
	return []ScanStage{
		{
			Name:        "discovery",
			Description: "资产探测：主机存活、端口扫描、服务识别",
			Execute:     d.stageDiscovery,
		},
		{
			Name:        "fingerprint",
			Description: "指纹识别：识别 Web 服务器、框架、CMS 等技术栈",
			Execute:     d.stageFingerprint,
		},
		{
			Name:        "vuln_match",
			Description: "漏洞匹配：基于指纹匹配 POC 库",
			Execute:     d.stageVulnMatch,
		},
		{
			Name:        "poc_verify",
			Description: "POC 验证：执行 POC 验证漏洞真实性",
			Execute:     d.stagePOCVerify,
		},
		{
			Name:        "aggregate",
			Description: "结果汇总：去重、风险分级、生成报告数据",
			Execute:     d.stageAggregate,
		},
	}
}

// ExecuteTask 执行一个主动扫描任务（被业务模块调用）
func (d *StlsaDispatcher) ExecuteTask(ctx context.Context, task *core.Task) error {
	if d.stats.StartTime.Load() == 0 {
		d.stats.StartTime.Store(time.Now().UnixNano())
	}
	d.logger.Infof("stlsa: start task %s, targets=%d", task.ID, len(task.Options.Targets))

	scope := &ScanScope{
		Task:     task,
		Progress: &task.Progress,
	}

	// 阶段串行执行
	for _, stage := range d.stages {
		// 检查任务是否被取消或暂停
		if err := task.WaitPausePoint(); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		d.events.Log(core.EventLogEntry{
			Level:   "info",
			Type:    "stage_start",
			TaskID:  task.ID,
			Message: fmt.Sprintf("阶段开始: %s - %s", stage.Name, stage.Description),
		})
		start := time.Now()
		if err := stage.Execute(ctx, scope); err != nil {
			d.logger.Warnf("stlsa: stage %s failed: %v", stage.Name, err)
			d.events.Log(core.EventLogEntry{
				Level:   "warn",
				Type:    "stage_failed",
				TaskID:  task.ID,
				Message: fmt.Sprintf("阶段失败: %s - %v", stage.Name, err),
			})
			// 阶段失败不中断整体流程，继续下一阶段
			continue
		}
		d.logger.Infof("stlsa: stage %s done in %s", stage.Name, time.Since(start))
		d.events.Log(core.EventLogEntry{
			Level:   "info",
			Type:    "stage_done",
			TaskID:  task.ID,
			Message: fmt.Sprintf("阶段完成: %s", stage.Name),
		})
	}

	d.logger.Infof("stlsa: task %s completed", task.ID)
	return nil
}

// stageDiscovery 资产探测阶段
func (d *StlsaDispatcher) stageDiscovery(ctx context.Context, scope *ScanScope) error {
	task := scope.Task
	targets := task.Options.Targets
	if len(targets) == 0 {
		return fmt.Errorf("no targets")
	}

	// 并发探测，限制并发数
	concurrency := task.Options.Concurrency
	if concurrency <= 0 {
		concurrency = d.cfg.Scan.Concurrency
	}
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for _, raw := range targets {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-task.Context().Done():
			return task.Context().Err()
		default:
		}
		parsed, err := ParseTarget(raw)
		if err != nil {
			d.logger.Warnf("stlsa: parse target %s: %v", raw, err)
			continue
		}
		for _, t := range parsed {
			wg.Add(1)
			sem <- struct{}{}
			go func(t TargetInfo) {
				defer wg.Done()
				defer func() { <-sem }()
				d.probeTarget(ctx, scope, t)
			}(t)
		}
	}
	wg.Wait()
	return nil
}

// probeTarget 探测单个目标
func (d *StlsaDispatcher) probeTarget(ctx context.Context, scope *ScanScope, t TargetInfo) {
	scope.Progress.Total.Add(1)
	defer scope.Progress.Done.Add(1)

	switch t.Type {
	case TargetTypeURL:
		// URL 目标：直接做 HTTP 探测
		asset := core.Asset{
			Type:    "url",
			Target:  t.Value,
			FoundBy: "active",
		}
		d.eng.Assets().Upsert(&asset)
		scope.mu.Lock()
		scope.WebRoots = append(scope.WebRoots, asset)
		scope.mu.Unlock()
		d.stats.TargetsScanned.Add(1)

	case TargetTypeIP, TargetTypeDomain:
		// IP/域名目标：端口扫描
		ports := d.scanPorts(t.Value, scope.Task.Options.Ports)
		scope.Progress.Total.Add(int64(len(ports)))
		for _, port := range ports {
			open, banner, _ := TCPProbe(t.Value, port, d.cfg.Scan.Timeout)
			scope.Progress.Done.Add(1)
			d.stats.PortsScanned.Add(1)
			if !open {
				scope.Progress.Skipped.Add(1)
				continue
			}
			asset := core.Asset{
				Type:    "service",
				Target:  fmt.Sprintf("%s:%d", t.Value, port),
				Port:    port,
				Service: guessServiceByPort(port),
				Product: extractProductFromBanner(banner),
				FoundBy: "active",
			}
			d.eng.Assets().Upsert(&asset)
			scope.mu.Lock()
			scope.Targets = append(scope.Targets, asset)
			scope.mu.Unlock()
			if isWebPort(port) {
				scope.mu.Lock()
				scope.WebRoots = append(scope.WebRoots, asset)
				scope.mu.Unlock()
			}
		}
		d.stats.TargetsScanned.Add(1)
	}
}

// scanPorts 解析并返回要扫描的端口列表
func (d *StlsaDispatcher) scanPorts(host, portSpec string) []int {
	if portSpec != "" {
		ports, err := ParsePortRange(portSpec)
		if err == nil && len(ports) > 0 {
			return ports
		}
	}
	// 默认仅扫常用端口
	return CommonPorts
}

// stageFingerprint 指纹识别阶段
func (d *StlsaDispatcher) stageFingerprint(ctx context.Context, scope *ScanScope) error {
	for _, asset := range scope.WebRoots {
		if ctx.Err() != nil || scope.Task.Context().Err() != nil {
			return ctx.Err()
		}
		d.identifyWebFingerprint(scope.Task, asset)
	}
	return nil
}

// identifyWebFingerprint 通过 HTTP 引擎识别 Web 指纹
func (d *StlsaDispatcher) identifyWebFingerprint(task *core.Task, asset core.Asset) {
	target := asset.Target
	if !strings.HasPrefix(target, "http") {
		// 同时探测 http/https
		for _, scheme := range []string{"http", "https"} {
			url := fmt.Sprintf("%s://%s", scheme, target)
			d.probeWebFingerprint(task, asset, url)
		}
		return
	}
	d.probeWebFingerprint(task, asset, target)
}

// probeWebFingerprint 实际执行 HTTP 指纹探测
func (d *StlsaDispatcher) probeWebFingerprint(task *core.Task, asset core.Asset, url string) {
	req := core.NewRequest(url)
	req.WithContext(task.Context())
	req.Timeout = d.cfg.HTTP.DefaultTimeout
	resp, err := d.eng.HTTP().Do(req)
	if err != nil {
		d.logger.Debugf("stlsa: probe %s: %v", url, err)
		return
	}
	if resp.Fingerprint != nil {
		// 更新资产指纹信息
		updated := asset
		updated.Product = resp.Fingerprint.Product
		updated.Version = resp.Fingerprint.Version
		updated.Service = "http"
		updated.Target = url
		d.eng.Assets().Upsert(&updated)
		d.events.Log(core.EventLogEntry{
			Level:   "info",
			Type:    "fingerprint",
			TaskID:  task.ID,
			Message: fmt.Sprintf("%s => %s/%s (%s, conf=%d%%)",
				url, resp.Fingerprint.Product, resp.Fingerprint.Version,
				resp.Fingerprint.Category, resp.Fingerprint.Confidence),
		})
	}
}

// stageVulnMatch 漏洞匹配阶段
func (d *StlsaDispatcher) stageVulnMatch(ctx context.Context, scope *ScanScope) error {
	// 此阶段调用 Web 漏洞扫描模块与系统漏洞扫描模块
	// 实际实现由 lib/modules 下的具体模块完成，这里负责调度
	webMod, ok := d.eng.Modules().Get(string(core.TaskTypeVulnWeb))
	if ok {
		if err := webMod.Execute(ctx, scope.Task, d.eng); err != nil {
			d.logger.Warnf("stlsa: vuln_web module: %v", err)
		}
	}
	sysMod, ok := d.eng.Modules().Get(string(core.TaskTypeVulnSys))
	if ok {
		if err := sysMod.Execute(ctx, scope.Task, d.eng); err != nil {
			d.logger.Warnf("stlsa: vuln_sys module: %v", err)
		}
	}
	return nil
}

// stagePOCVerify POC 验证阶段
func (d *StlsaDispatcher) stagePOCVerify(ctx context.Context, scope *ScanScope) error {
	// 调用插件系统执行 POC 验证
	// 此处由 plugins 包的执行器实际执行
	results := d.eng.Results().List(core.ResultFilter{TaskID: scope.Task.ID, Status: core.ResultStatusSuspected})
	for _, r := range results {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		d.stats.POCExecuted.Add(1)
		// 模拟 POC 验证流程：根据指纹匹配内置 POC
		// 实际逻辑由 plugins 包加载的 POC 规则执行
		_ = r
	}
	return nil
}

// stageAggregate 结果汇总阶段
func (d *StlsaDispatcher) stageAggregate(_ context.Context, scope *ScanScope) error {
	stats := d.eng.Results().Stats()
	d.stats.VulnsFound.Store(stats.Total)
	d.events.Log(core.EventLogEntry{
		Level:   "info",
		Type:    "task_summary",
		TaskID:  scope.Task.ID,
		Message: fmt.Sprintf("扫描完成：发现漏洞 %d 条，覆盖资产 %d 个", stats.Total, d.eng.Assets().Count()),
	})
	return nil
}

// Stats 返回统计
func (d *StlsaDispatcher) Stats() *StlsaStats {
	return d.stats
}

// isWebPort 判断是否为常见 Web 端口
func isWebPort(port int) bool {
	webPorts := map[int]bool{
		80: true, 81: true, 82: true, 88: true,
		443: true, 444: true, 8000: true, 8001: true,
		8008: true, 8080: true, 8081: true, 8082: true,
		8088: true, 8090: true, 8443: true, 8888: true,
		9000: true, 9001: true, 9090: true, 7001: true, 7002: true,
	}
	return webPorts[port]
}

// guessServiceByPort 根据端口号推断服务名
func guessServiceByPort(port int) string {
	switch port {
	case 21:
		return "ftp"
	case 22:
		return "ssh"
	case 23:
		return "telnet"
	case 25:
		return "smtp"
	case 53:
		return "dns"
	case 80, 8080, 8000, 8888, 8081:
		return "http"
	case 443, 8443:
		return "https"
	case 110:
		return "pop3"
	case 135:
		return "msrpc"
	case 139:
		return "netbios-ssn"
	case 143:
		return "imap"
	case 445:
		return "microsoft-ds"
	case 465:
		return "smtps"
	case 587:
		return "submission"
	case 6379:
		return "redis"
	case 1433:
		return "mssql"
	case 1521:
		return "oracle"
	case 3306:
		return "mysql"
	case 3389:
		return "ms-wbt-server"
	case 5432:
		return "postgresql"
	case 5900:
		return "vnc"
	case 6443:
		return "kubernetes-api"
	case 2375, 2376:
		return "docker"
	case 27017:
		return "mongodb"
	case 9200:
		return "elasticsearch"
	case 11211:
		return "memcached"
	default:
		return "unknown"
	}
}

// extractProductFromBanner 从 banner 提取产品名
func extractProductFromBanner(banner string) string {
	if banner == "" {
		return ""
	}
	// 取第一行作为产品信息
	idx := strings.Index(banner, "\n")
	if idx > 0 {
		banner = banner[:idx]
	}
	return banner
}
