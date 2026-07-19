// Package backend 提供无影漏洞扫描器的后端业务逻辑,
// 通过 Wails 绑定将扫描、被动监听、WAF 规避、隧道、协议解析、
// 编解码和报告生成等能力暴露给前端。
//
// 当前文件聚合 App 结构体与各子系统的绑定方法,主动扫描相关方法
// 已接入 scanner.Manager 实现;其它子系统方法仍为占位实现,后续任务填充。
package backend

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"shadowless/backend/codec"
	"shadowless/backend/core/reporting"
	"shadowless/backend/core/scanner"
	"shadowless/backend/logger"
	"shadowless/backend/network"
	"shadowless/backend/tunnel"
	"shadowless/backend/types"
	"shadowless/backend/waf_bypass"
)

// App 是无影扫描器的后端应用结构体,持有所有子系统的引用,
// 通过 Wails 绑定暴露方法给前端。
type App struct {
	ctx             context.Context
	logger          *logger.Hub
	scannerManager  *scanner.Manager
	passiveScanner  *scanner.PassiveScanner
	reportBuilder   *reporting.ReportBuilder
	wafDetector     *waf_bypass.WAFDetector
	evasionRegistry *waf_bypass.Pipeline
	tunnelManager   *tunnel.Manager
}

// NewApp 创建新的 App 实例。
func NewApp() *App {
	return &App{
		logger: logger.Default(),
	}
}

// Startup 在 Wails 启动时调用,初始化所有子系统。
func (a *App) Startup(ctx context.Context) {
	a.ctx = ctx
	if a.logger == nil {
		a.logger = logger.Default()
	}
	// 初始化主动扫描管理器: 默认使用直连 dialer 与全局 Registry。
	dialer, err := network.NewDialer(network.DialerConfig{}, a.logger)
	if err != nil {
		a.logger.Error("backend.app", "init dialer failed, scanner will use net.Dialer fallback: "+err.Error())
	}
	pluginLoader := scanner.NewPluginLoader(a.logger)
	a.scannerManager = scanner.NewManager(a.logger, pluginLoader, dialer)
	a.logger.Info("backend.app", "scanner manager initialized")
	// 初始化被动扫描器: 默认内存缓冲 1000 条事务,使用 logger.Default。
	a.passiveScanner = scanner.NewPassiveScanner(a.logger)
	a.logger.Info("backend.app", "passive scanner initialized")
	// 初始化报告生成器: 复用 scannerManager 与 logger,后续 GenerateReport/ExportReport 委托给它。
	a.reportBuilder = reporting.NewReportBuilder(a.scannerManager, a.logger)
	a.logger.Info("backend.app", "report builder initialized")
	// 初始化 WAF 检测器: 复用 dialer 与 logger,加载内嵌 WAF 签名库。
	a.wafDetector = waf_bypass.NewWAFDetector(dialer, a.logger)
	a.logger.Info("backend.app", "waf detector initialized")
	// 初始化 Evasion Pipeline 注册表: 注册所有内置 Evasion 实现。
	a.evasionRegistry = waf_bypass.NewDefaultPipeline(a.logger)
	a.logger.Info("backend.app", "evasion pipeline registry initialized")
	// 初始化隧道管理器: 注册 http/dns/icmp/websocket/ssh 五种内置隧道类型,
	// 后台 goroutine 周期性检查隧道状态并尝试重启 error 状态的隧道。
	a.tunnelManager = tunnel.NewManager(a.logger)
	a.tunnelManager.Start()
	a.logger.Info("backend.app", "tunnel manager initialized")
	// 启动后台 goroutine 将隧道状态变更事件转发到前端(Wails EventsEmit)。
	go a.forwardTunnelEvents()
}

// Shutdown 在 Wails 关闭时调用,清理资源。
func (a *App) Shutdown(ctx context.Context) {
	// 优雅关闭被动扫描器,释放监听端口与后台 goroutine。
	if a.passiveScanner != nil {
		_ = a.passiveScanner.Stop()
	}
	// 停止隧道管理器,销毁所有运行中的隧道实例。
	if a.tunnelManager != nil {
		a.tunnelManager.Stop()
	}
}

// forwardTunnelEvents 在后台 goroutine 中读取 tunnel.Manager 的事件通道,
// 将状态变更事件转发到前端(Wails EventsEmit)。
// App.ctx 关闭或 Manager 停止后通道关闭,goroutine 退出。
func (a *App) forwardTunnelEvents() {
	if a.tunnelManager == nil {
		return
	}
	events := a.tunnelManager.Events()
	for ev := range events {
		if a.ctx == nil {
			continue
		}
		// 通过 logger 记录事件,便于后端排查;前端事件转发由 Wails EventsEmit 完成,
		// 此处仅记录日志,避免直接依赖 wails runtime 形成循环导入。
		if a.logger != nil {
			a.logger.Info("tunnel.event",
				fmt.Sprintf("隧道 %s(%s) 状态变更: %s %s",
					ev.TunnelID, ev.Type, ev.Status, ev.Message))
		}
	}
}

// StartActiveScan 启动主动漏洞扫描,返回扫描任务 ID。
// 调用 scanner.Manager.StartScan 在后台 goroutine 中执行扫描。
func (a *App) StartActiveScan(targets []string, options types.ScanOptions) (string, error) {
	if a.scannerManager == nil {
		return "", errors.New("scanner manager not initialized")
	}
	return a.scannerManager.StartScan(targets, options)
}

// StopScan 停止指定 ID 的扫描任务。
// 调用 scanner.Manager.StopScan 取消后台 goroutine。
func (a *App) StopScan(scanID string) error {
	if a.scannerManager == nil {
		return errors.New("scanner manager not initialized")
	}
	return a.scannerManager.StopScan(scanID)
}

// PauseScan 暂停指定 ID 的扫描任务。
// 调用 scanner.Manager.PauseScan 暂停后台 goroutine。
func (a *App) PauseScan(scanID string) error {
	if a.scannerManager == nil {
		return errors.New("scanner manager not initialized")
	}
	return a.scannerManager.PauseScan(scanID)
}

// ResumeScan 恢复指定 ID 的暂停扫描任务。
// 调用 scanner.Manager.ResumeScan 唤醒暂停的 goroutine。
func (a *App) ResumeScan(scanID string) error {
	if a.scannerManager == nil {
		return errors.New("scanner manager not initialized")
	}
	return a.scannerManager.ResumeScan(scanID)
}

// GetScanStatus 查询指定扫描任务的状态。
// 调用 scanner.Manager.GetStatus 返回状态快照。
func (a *App) GetScanStatus(scanID string) (types.ScanStatus, error) {
	if a.scannerManager == nil {
		return types.ScanStatus{}, errors.New("scanner manager not initialized")
	}
	return a.scannerManager.GetStatus(scanID)
}

// GetScanResults 获取指定扫描任务发现的漏洞列表。
// 调用 scanner.Manager.GetResults 返回结果副本。
func (a *App) GetScanResults(scanID string) ([]types.Vulnerability, error) {
	if a.scannerManager == nil {
		return nil, errors.New("scanner manager not initialized")
	}
	return a.scannerManager.GetResults(scanID)
}

// StartPassiveProxy 启动被动监听代理。
// port 为本地监听端口(0 表示由系统自动选择);upstreamBurp 标记上游是否为 Burp Suite;
// upstreamURL 为可选上游代理地址(形如 http://127.0.0.1:8080),为空表示直连目标。
// 重复启动返回错误。
func (a *App) StartPassiveProxy(port int, upstreamBurp bool, upstreamURL string) error {
	if a.passiveScanner == nil {
		a.passiveScanner = scanner.NewPassiveScanner(a.logger)
	}
	return a.passiveScanner.Start(port, upstreamBurp, upstreamURL)
}

// StopPassiveProxy 停止被动监听代理,释放监听端口并等待后台 goroutine 退出。
// 未启动或已停止时返回 nil。
func (a *App) StopPassiveProxy() error {
	if a.passiveScanner == nil {
		return nil
	}
	return a.passiveScanner.Stop()
}

// GetPassiveTraffic 按过滤条件获取被动监听捕获的流量。
// filter 字段为零值时表示不过滤对应维度;返回值为事务的深拷贝副本。
func (a *App) GetPassiveTraffic(filter types.TrafficFilter) ([]types.HTTPTransaction, error) {
	if a.passiveScanner == nil {
		return []types.HTTPTransaction{}, nil
	}
	return a.passiveScanner.GetTraffic(filter)
}

// ConnectHttpxPipeline 通过 httpx 管道输入读取 URL 并构造 GET 事务送入被动扫描器。
// inputType 支持以下取值:
//   - "stdin": 从标准输入读取 URL 列表(每行一个 URL)
//   - "json":  从标准输入解析 httpx JSON 输出(每行一个 JSON 对象,提取 "url" 字段)
//   - "file":  从用户主动选择的文件读取 URL 列表(每行一个 URL)
//   - "file:<path>": 等价于 file 模式,但路径在调用中显式指定(用户主动选择文件)
//
// file 模式是被动扫描中唯一允许用户主动选择读取本地文件的入口。
func (a *App) ConnectHttpxPipeline(inputType string) error {
	if a.passiveScanner == nil {
		return errors.New("passive scanner not initialized")
	}
	if !a.passiveScanner.IsStarted() {
		return errors.New("passive scanner not started, call StartPassiveProxy first")
	}
	// 支持 "file:<path>" 形式,使用户可在一次调用中显式指定文件路径。
	actualType := inputType
	if strings.HasPrefix(inputType, "file:") {
		path := strings.TrimSpace(strings.TrimPrefix(inputType, "file:"))
		if path == "" {
			return errors.New("invalid inputType: file path is empty")
		}
		a.passiveScanner.SetHttpxFilePath(path)
		actualType = "file"
	}
	return a.passiveScanner.ConnectHttpx(actualType)
}

// SubscribeLogs 订阅实时日志流,返回日志通道。
func (a *App) SubscribeLogs() (<-chan types.LogEntry, error) {
	return nil, errors.New("not implemented: SubscribeLogs")
}

// GetRecentLogs 获取最近的若干条日志。
// count 指定返回的日志条数。
func (a *App) GetRecentLogs(count int) ([]types.LogEntry, error) {
	return nil, errors.New("not implemented: GetRecentLogs")
}

// DetectWAF 检测目标站点是否存在 WAF。
// 调用 WAFDetector.Detect 发送多个探针请求,匹配内嵌 WAF 签名库,
// 返回置信度最高的 WAF 信息。未检测到 WAF 时返回零值 WafInfo 与 nil error。
// wafDetector 未初始化或 target 为空时返回错误。
func (a *App) DetectWAF(target string) (types.WafInfo, error) {
	if a.wafDetector == nil {
		return types.WafInfo{}, errors.New("waf detector not initialized")
	}
	return a.wafDetector.Detect(target)
}

// GenerateEvasionPipeline 针对指定 WAF 生成推荐规避流水线。
// 根据 WAF 类型(cloud/appliance/oss/unknown)选择不同组合的 Evasion 步骤,
// 返回 EvasionPipeline 结构供前端展示与 TestEvasion 调用。
// 未识别 WAF(Name 为空)时返回基于通用编码与大小写变换的保守流水线。
func (a *App) GenerateEvasionPipeline(waf types.WafInfo) (types.EvasionPipeline, error) {
	if a.evasionRegistry == nil {
		return types.EvasionPipeline{}, errors.New("evasion registry not initialized")
	}
	steps := recommendEvasionSteps(waf)
	return types.EvasionPipeline{
		Steps:     steps,
		TargetWaf: waf.Name,
	}, nil
}

// TestEvasion 用给定规避步骤改写请求并测试效果。
// originalReq 应为完整 HTTP 请求文本(包含请求行、Header 与可选请求体)的字节;
// evasionSteps 为 Evasion 流水线步骤序列。
//
// 流程:
//  1. 解析 originalReq 为 http.Request
//  2. 按 evasionSteps 构造 Pipeline,执行变换得到改写后的请求体
//  3. 将改写后的请求体作为新请求的 Body,通过 http.Client 重放
//  4. 返回 EvasionTestResult,Success 表示响应状态码非 403/拦截
func (a *App) TestEvasion(originalReq []byte, evasionSteps []types.EvasionStep) (types.EvasionTestResult, error) {
	if a.evasionRegistry == nil {
		return types.EvasionTestResult{}, errors.New("evasion registry not initialized")
	}
	if len(originalReq) == 0 {
		return types.EvasionTestResult{}, errors.New("original request is empty")
	}
	// 解析原始请求文本为 http.Request。
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(originalReq)))
	if err != nil {
		return types.EvasionTestResult{}, fmt.Errorf("parse original request: %w", err)
	}
	// 提取请求体作为 Pipeline 输入。
	var inputBody []byte
	if req.Body != nil {
		inputBody, err = io.ReadAll(req.Body)
		if err != nil {
			return types.EvasionTestResult{}, fmt.Errorf("read original request body: %w", err)
		}
	}
	// 构造临时 Pipeline 执行变换(复用 evasionRegistry 的已注册 Evasion)。
	pipe := waf_bypass.NewDefaultPipeline(a.logger)
	pipe.SetSteps(evasionSteps)
	transformed, err := pipe.Execute(inputBody)
	if err != nil {
		return types.EvasionTestResult{}, fmt.Errorf("apply evasion pipeline: %w", err)
	}
	transformedNonEmpty := len(transformed) > 0 && !bytes.Equal(transformed, inputBody)

	// 重放请求: 用变换后的 body 替换原请求体,通过 http.Client 发送。
	client := &http.Client{Timeout: 15 * time.Second}
	replayReq, err := http.NewRequest(req.Method, req.URL.String(), bytes.NewReader(transformed))
	if err != nil {
		return types.EvasionTestResult{Success: false, OriginalTransformed: transformedNonEmpty,
			Notes: "build replay request failed: " + err.Error()}, nil
	}
	// 复制原请求 Header。
	for k, vs := range req.Header {
		for _, v := range vs {
			replayReq.Header.Add(k, v)
		}
	}
	if replayReq.Header.Get("User-Agent") == "" {
		replayReq.Header.Set("User-Agent", "Shadowless-Scanner/1.0")
	}
	if len(transformed) > 0 && replayReq.Header.Get("Content-Type") == "" {
		replayReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	replayReq.ContentLength = int64(len(transformed))

	resp, err := client.Do(replayReq)
	if err != nil {
		return types.EvasionTestResult{
			Success:             false,
			Response:            "",
			OriginalTransformed: transformedNonEmpty,
			Notes:               "replay request failed: " + err.Error(),
		}, nil
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	// 简化判定: 响应状态码非 403 且响应体不含常见 WAF 拦截关键词视为绕过成功。
	success := resp.StatusCode != http.StatusForbidden && !looksLikeWafBlock(string(respBody))
	summary := fmt.Sprintf("HTTP %d %s, body=%dB", resp.StatusCode, resp.Status, len(respBody))
	return types.EvasionTestResult{
		Success:             success,
		Response:            summary,
		OriginalTransformed: transformedNonEmpty,
		Notes:               fmt.Sprintf("replayed with %d evasion steps", len(evasionSteps)),
	}, nil
}

// recommendEvasionSteps 根据 WAF 类型返回推荐的 Evasion 步骤序列。
// 不同 WAF 类型对各类绕过技术的敏感度不同,此处给出基于公开资料的推荐组合。
func recommendEvasionSteps(waf types.WafInfo) []types.EvasionStep {
	switch waf.Type {
	case "cloud":
		// 云 WAF 通常对编码与协议混淆敏感。
		return []types.EvasionStep{
			{Type: "encoder", Params: map[string]interface{}{"algorithm": "url", "iterations": 1}},
			{Type: "random_case"},
			{Type: "comment_insertion"},
			{Type: "chunked_transfer", Params: map[string]interface{}{"chunks": 4}},
		}
	case "appliance":
		// 设备型 WAF 对大小写与 HPP 敏感。
		return []types.EvasionStep{
			{Type: "keyword_replace"},
			{Type: "random_case"},
			{Type: "hpp", Params: map[string]interface{}{"count": 2}},
			{Type: "null_byte"},
		}
	case "oss":
		// 开源 WAF(ModSecurity 等)对注释插入与 Unicode 敏感。
		return []types.EvasionStep{
			{Type: "comment_insertion"},
			{Type: "unicode"},
			{Type: "keyword_replace"},
			{Type: "fragment_injection", Params: map[string]interface{}{"chunks": 3}},
		}
	default:
		// 未知 WAF,使用通用组合。
		return []types.EvasionStep{
			{Type: "encoder", Params: map[string]interface{}{"algorithm": "url"}},
			{Type: "random_case"},
			{Type: "comment_insertion"},
		}
	}
}

// looksLikeWafBlock 通过响应体关键词粗略判断是否为 WAF 拦截页面。
// 命中任一关键词返回 true。
func looksLikeWafBlock(body string) bool {
	if body == "" {
		return false
	}
	keywords := []string{
		"blocked", "firewall", "rejected", "request blocked",
		"mod_security", "modsecurity", "cloudflare", "incapsula",
		"akamai", "sucuri", "wordfence", "safedog", "aliyundun",
		"tencentwaf", "safeline", "雷池", "拦截", "禁止访问",
	}
	lower := strings.ToLower(body)
	for _, kw := range keywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

// CreateTunnel 创建隧道,返回隧道 ID。
// tunType 取值 "http"/"dns"/"icmp"/"websocket"/"ssh";config 提供隧道配置。
// 委托给 tunnel.Manager.Create,创建后隧道立即开始运行。
func (a *App) CreateTunnel(tunType string, config types.TunnelConfig) (string, error) {
	if a.tunnelManager == nil {
		return "", errors.New("tunnel manager not initialized")
	}
	return a.tunnelManager.Create(tunType, config)
}

// DestroyTunnel 销毁指定 ID 的隧道,释放监听与连接资源。
// 隧道不存在时返回错误。
func (a *App) DestroyTunnel(tunnelID string) error {
	if a.tunnelManager == nil {
		return errors.New("tunnel manager not initialized")
	}
	return a.tunnelManager.Destroy(tunnelID)
}

// ListTunnels 列出所有隧道实例的运行时信息快照。
func (a *App) ListTunnels() ([]types.TunnelInfo, error) {
	if a.tunnelManager == nil {
		return nil, errors.New("tunnel manager not initialized")
	}
	return a.tunnelManager.List(), nil
}

// ParseProtocolData 解析指定协议的二进制数据。
func (a *App) ParseProtocolData(protoName string, data []byte) (types.ParsedResult, error) {
	return types.ParsedResult{}, errors.New("not implemented: ParseProtocolData")
}

// BuildProtocolPacket 按字段构造指定协议的数据包。
func (a *App) BuildProtocolPacket(protoName string, fields map[string]interface{}) ([]byte, error) {
	return nil, errors.New("not implemented: BuildProtocolPacket")
}

// EncodeData 按编解码链对输入进行编码。
// chain 描述编码步骤序列,每步指定编解码器名称与可选 params;
// 调用 codec.EncodeChain 按 chain 顺序应用每个 CodecStep 的 Encode。
// 空链或链中存在未注册的编解码器返回错误。
func (a *App) EncodeData(chain []types.CodecStep, input []byte) ([]byte, error) {
	return codec.EncodeChain(chain, input)
}

// DecodeData 按编解码链对输入进行解码。
// 调用 codec.DecodeChain 按 chain 逆序应用每个 CodecStep 的 Decode,
// 用于还原 EncodeData 的结果。空链或链中存在未注册的编解码器返回错误。
func (a *App) DecodeData(chain []types.CodecStep, input []byte) ([]byte, error) {
	return codec.DecodeChain(chain, input)
}

// AutoDetectEncoding 自动识别输入数据的编码链。
// 调用 codec.AutoDetect 尝试从常见编码(Base64/Base32/Hex/URL/HTML 实体/
// Quoted-Printable/压缩类)中识别输入使用的编码,返回可能的 CodecStep 链。
// 无法识别时返回错误。
func (a *App) AutoDetectEncoding(data []byte) ([]types.CodecStep, error) {
	return codec.AutoDetect(data)
}

// GenerateReport 生成指定扫描任务的报告数据。
// format 指示报告格式,如 "json"、"html"、"pdf";本方法统一返回 ReportData,
// format 参数仅用于标识调用方后续期望的导出格式,实际格式化在 ExportReport 中完成。
// scanID 不存在或 scannerManager 未初始化时返回错误。
func (a *App) GenerateReport(scanID string, format string) (types.ReportData, error) {
	_ = format // 当前统一返回 ReportData,格式由 ExportReport 处理。
	if a.reportBuilder == nil {
		return types.ReportData{}, errors.New("report builder not initialized")
	}
	return a.reportBuilder.Build(scanID)
}

// ExportReport 将指定扫描任务的报告导出到文件。
// format 取值 "html" / "json" / "pdf" 之一,对应不同导出器;
// savePath 为输出文件路径,由用户主动指定,允许写入。
//
// 注意: ExportReport 是用户主动触发的导出操作,允许写入用户指定路径,
// 不属于"系统自动生成日志"范畴,故不违反日志不落盘约束。
//
// format 为 "pdf" 时后端返回错误,提示用户使用前端导出功能;
// 其他未知 format 返回参数错误。
func (a *App) ExportReport(scanID string, format string, savePath string) error {
	if a.reportBuilder == nil {
		return errors.New("report builder not initialized")
	}
	if savePath == "" {
		return errors.New("export path is empty")
	}
	data, err := a.reportBuilder.Build(scanID)
	if err != nil {
		return err
	}
	var content []byte
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "html":
		content, err = reporting.NewHTMLExporter().Export(data)
	case "json":
		content, err = reporting.NewJSONExporter().Export(data)
	case "pdf":
		// PDF 由前端生成,后端返回明确错误提示用户切换到前端导出。
		return fmt.Errorf("reporting: %w", reporting.ErrPDFGeneratedByFrontend)
	default:
		return fmt.Errorf("reporting: unsupported format %q (supported: html, json, pdf)", format)
	}
	if err != nil {
		return err
	}
	// 写入用户主动指定的导出路径(非日志类,允许写文件)。
	// 使用 0600 权限,仅限当前用户读写,避免报告泄露。
	if werr := os.WriteFile(savePath, content, 0o600); werr != nil {
		return fmt.Errorf("reporting: write report file failed: %w", werr)
	}
	if a.logger != nil {
		a.logger.Info("backend.app",
			fmt.Sprintf("已导出 %s 格式报告到 %s (scanID=%s, %d 字节)",
				format, savePath, scanID, len(content)))
	}
	return nil
}
