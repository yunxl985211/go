// passive_scanner.go 实现无影扫描器的被动扫描调度器 PassiveScanner,
// 作为 App 层与 passive 包之间的桥接层,统一管理 HTTP 正向代理监听器、
// 流量解析器、被动分析规则引擎与 httpx 管道输入连接器。
//
// PassiveScanner 维护内存环形缓冲 trafficStore(默认 1000 条事务),
// 并通过后台 goroutine 从内部 trafficChan 接收 PassiveListener 推送的
// HTTPTransaction,运行 PassiveAnalyzer 检测漏洞并收集到 vulns 列表。
// 所有流量仅存在于内存中,严禁写入本地文件。
//
// 所有导出方法均通过 sync.RWMutex 保护,支持并发安全调用;
// Start/Stop 生命周期由 atomic.Bool 标记,重复启动或停止均返回错误。
package scanner

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"shadowless/backend/core/passive"
	"shadowless/backend/logger"
	"shadowless/backend/types"
)

// defaultTrafficCapacity 是内存环形缓冲默认保留的事务条数。
// 超过此值后新事务会从最旧端覆盖,保证内存占用可控。
const defaultTrafficCapacity = 1000

// trafficChanBuffer 是 PassiveScanner 内部 trafficChan 的缓冲大小。
// 缓冲足以吸收短时流量突发;通道满时 PassiveListener 会丢弃事务并记 WARN。
const trafficChanBuffer = 256

// PassiveScanner 是被动扫描调度器,聚合 PassiveListener、PassiveAnalyzer、
// TrafficParser 与 HttpxConnector,在后台 goroutine 中消费流量并运行规则检测。
//
// PassiveScanner 一次只能 Start 一次,Stop 后不可重启;
// 同一实例在运行期间可被多个 App 绑定方法并发调用。
type PassiveScanner struct {
	// logger 统一日志中心,严禁使用 log.Printf。
	logger *logger.Hub
	// listener HTTP 正向代理监听器,捕获浏览器/上游代理流量。
	listener *passive.PassiveListener
	// analyzer 被动分析规则引擎,对每条事务运行规则集。
	analyzer *passive.PassiveAnalyzer
	// parser 流量规范化解析器,与 analyzer 共享。
	parser *passive.TrafficParser
	// httpxConnector httpx 管道输入连接器,从 stdin/json/file 读取 URL。
	httpxConnector *passive.HttpxConnector
	// trafficChan 内部流量通道,PassiveListener 与 HttpxConnector 向其推送事务。
	trafficChan chan *types.HTTPTransaction
	// trafficStore 内存环形缓冲,保存最近 capacity 条事务。
	trafficStore []*types.HTTPTransaction
	// trafficIndex 下一条事务写入 trafficStore 的位置(取模覆盖)。
	trafficIndex int
	// trafficCount 已累计写入的事务总数(用于判断缓冲是否填满)。
	trafficCount int
	// trafficCap trafficStore 的容量(默认 defaultTrafficCapacity)。
	trafficCap int
	// vulns 被动分析累计发现的漏洞列表。
	vulns []types.Vulnerability
	// capacity 配置的内存环形缓冲容量,允许构造时覆盖默认值。
	capacity int
	// started 标记是否已启动(atomic 访问)。
	started atomic.Bool
	// stopped 标记是否已停止(atomic 访问)。
	stopped atomic.Bool
	// done 用于通知后台 goroutine 退出的通道。
	done chan struct{}
	// wg 跟踪后台消费 goroutine。
	wg sync.WaitGroup
	// mu 保护 trafficStore/trafficIndex/trafficCount/vulns 字段。
	mu sync.RWMutex
}

// NewPassiveScanner 创建一个新的 PassiveScanner 实例。
// log 为 nil 时使用 logger.Default()。
// 内部默认使用 NewTrafficParser 与 NewPassiveAnalyzer,内存缓冲容量为 defaultTrafficCapacity。
func NewPassiveScanner(log *logger.Hub) *PassiveScanner {
	if log == nil {
		log = logger.Default()
	}
	return &PassiveScanner{
		logger:    log,
		parser:    passive.NewTrafficParser(),
		capacity:  defaultTrafficCapacity,
		trafficCap: defaultTrafficCapacity,
	}
}

// NewPassiveScannerWithCapacity 创建一个使用自定义内存缓冲容量的 PassiveScanner。
// capacity <= 0 时使用 defaultTrafficCapacity。log 为 nil 时使用 logger.Default()。
func NewPassiveScannerWithCapacity(capacity int, log *logger.Hub) *PassiveScanner {
	if log == nil {
		log = logger.Default()
	}
	if capacity <= 0 {
		capacity = defaultTrafficCapacity
	}
	return &PassiveScanner{
		logger:    log,
		parser:    passive.NewTrafficParser(),
		capacity:  capacity,
		trafficCap: capacity,
	}
}

// IsStarted 返回 PassiveScanner 是否已启动。
func (s *PassiveScanner) IsStarted() bool {
	return s.started.Load()
}

// IsStopped 返回 PassiveScanner 是否已停止。
func (s *PassiveScanner) IsStopped() bool {
	return s.stopped.Load()
}

// Port 返回当前监听端口,未启动时返回 0。
func (s *PassiveScanner) Port() int {
	if s.listener == nil {
		return 0
	}
	return s.listener.Port()
}

// Analyzer 返回内部 PassiveAnalyzer 引用,调用方可在此基础上追加自定义规则。
// 未启动时 analyzer 可能为 nil,调用前应先 Start 或自行 NewPassiveAnalyzer。
func (s *PassiveScanner) Analyzer() *passive.PassiveAnalyzer {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.analyzer
}

// SetHttpxFilePath 设置 httpx 管道输入的 file 模式路径。
// 应在 ConnectHttpx("file") 之前调用。
// 此方法是被动扫描中唯一允许用户主动选择读取本地文件的入口。
func (s *PassiveScanner) SetHttpxFilePath(path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.httpxConnector == nil {
		s.httpxConnector = passive.NewHttpxConnector(s.trafficChan, s.logger)
	}
	s.httpxConnector.SetFilePath(path)
}

// Start 启动被动扫描:初始化流量通道、监听器、分析器与后台消费 goroutine。
// port 为本地监听端口(0 表示由系统自动选择);upstreamBurp 标记上游是否为 Burp;
// upstreamURL 为可选上游代理地址(形如 http://127.0.0.1:8080)。
// 重复启动或已停止的实例再次启动均返回错误。
func (s *PassiveScanner) Start(port int, upstreamBurp bool, upstreamURL string) error {
	if s.started.Load() {
		return errors.New("passive scanner: already started")
	}
	if s.stopped.Load() {
		return errors.New("passive scanner: already stopped, create a new one")
	}

	s.mu.Lock()
	// 初始化内部通道与缓冲。
	s.trafficChan = make(chan *types.HTTPTransaction, trafficChanBuffer)
	s.trafficStore = make([]*types.HTTPTransaction, s.capacity)
	s.trafficIndex = 0
	s.trafficCount = 0
	s.vulns = nil
	s.trafficCap = s.capacity
	s.analyzer = passive.NewPassiveAnalyzer(s.parser)
	s.httpxConnector = passive.NewHttpxConnector(s.trafficChan, s.logger)
	trafficChan := s.trafficChan
	s.mu.Unlock()

	// 创建监听器并启动。
	listener := passive.NewPassiveListener(trafficChan, s.logger)
	if err := listener.Start(port, upstreamBurp, upstreamURL); err != nil {
		// 启动失败时回滚已分配的通道。
		s.mu.Lock()
		s.trafficChan = nil
		s.trafficStore = nil
		s.analyzer = nil
		s.httpxConnector = nil
		s.mu.Unlock()
		return fmt.Errorf("passive scanner: start listener: %w", err)
	}

	s.mu.Lock()
	s.listener = listener
	s.done = make(chan struct{})
	s.mu.Unlock()

	s.started.Store(true)

	// 启动后台消费 goroutine。
	s.wg.Add(1)
	go s.consumeLoop(trafficChan)

	s.logger.Info("passive.scanner",
		fmt.Sprintf("started on port=%d upstreamBurp=%v upstreamURL=%s capacity=%d",
			listener.Port(), upstreamBurp, upstreamURL, s.capacity))
	return nil
}

// Stop 优雅停止被动扫描:关闭监听器并等待后台 goroutine 退出。
// 重复调用返回 nil。
func (s *PassiveScanner) Stop() error {
	if !s.started.Load() {
		return nil
	}
	s.stopped.Store(true)

	s.mu.Lock()
	listener := s.listener
	done := s.done
	s.mu.Unlock()

	// 先关闭监听器,阻断新流量进入。
	if listener != nil {
		_ = listener.Stop()
	}
	// 关闭 done 通道通知后台 goroutine 退出。
	if done != nil {
		close(done)
	}
	// 等待后台 goroutine 退出。
	s.wg.Wait()

	s.started.Store(false)
	s.logger.Info("passive.scanner", "stopped")
	return nil
}

// GetTraffic 按筛选条件返回被动监听捕获的流量。
// filter 字段为零值时表示不过滤对应维度;返回值为事务的深拷贝副本,
// 调用方可安全修改而不影响内部缓冲。
// 未启动时返回空列表与 nil 错误。
func (s *PassiveScanner) GetTraffic(filter types.TrafficFilter) ([]types.HTTPTransaction, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.trafficStore == nil || s.trafficCount == 0 {
		return []types.HTTPTransaction{}, nil
	}

	method := strings.ToUpper(strings.TrimSpace(filter.Method))
	keyword := strings.ToLower(strings.TrimSpace(filter.Keyword))
	wantStatus := filter.StatusCode

	out := make([]types.HTTPTransaction, 0, s.trafficCount)
	// 按写入顺序遍历:若缓冲未满,从 0..trafficIndex;若已满,从 trafficIndex..end 再 0..trafficIndex。
	iter := s.iterOrder()
	for _, i := range iter {
		tx := s.trafficStore[i]
		if tx == nil {
			continue
		}
		if method != "" && !strings.EqualFold(tx.Method, method) {
			continue
		}
		if wantStatus != 0 && tx.StatusCode != wantStatus {
			continue
		}
		if keyword != "" && !s.matchesKeyword(tx, keyword) {
			continue
		}
		out = append(out, *tx)
	}
	return out, nil
}

// GetVulnerabilities 返回被动分析累计发现的漏洞列表的副本。
// 未启动或未发现漏洞时返回空列表。
func (s *PassiveScanner) GetVulnerabilities() []types.Vulnerability {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.vulns) == 0 {
		return []types.Vulnerability{}
	}
	out := make([]types.Vulnerability, len(s.vulns))
	copy(out, s.vulns)
	return out
}

// TrafficCount 返回已累计捕获的事务总数(含已被环形缓冲覆盖的)。
func (s *PassiveScanner) TrafficCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.trafficCount
}

// ConnectHttpx 通过 httpx 管道输入读取 URL 并构造 GET 事务推送到内部 trafficChan。
// inputType 取值: "stdin"、"json"、"file"(需先调用 SetHttpxFilePath 设置路径)。
// 调用方需注意 stdin/json 模式会阻塞读取标准输入,建议在独立 goroutine 中调用。
// 未启动 PassiveScanner 时返回错误。
func (s *PassiveScanner) ConnectHttpx(inputType string) error {
	if !s.started.Load() {
		return errors.New("passive scanner: not started")
	}
	s.mu.RLock()
	connector := s.httpxConnector
	s.mu.RUnlock()
	if connector == nil {
		return errors.New("passive scanner: httpx connector not initialized")
	}
	if err := connector.Connect(inputType); err != nil {
		return fmt.Errorf("passive scanner: connect httpx: %w", err)
	}
	return nil
}

// consumeLoop 是后台消费 goroutine 的主循环,从 trafficChan 读取事务并:
//  1. 写入内存环形缓冲
//  2. 运行 PassiveAnalyzer 检测漏洞,命中追加到 vulns
//
// 通道关闭或收到 done 信号时退出。
func (s *PassiveScanner) consumeLoop(trafficChan <-chan *types.HTTPTransaction) {
	defer s.wg.Done()
	for {
		select {
		case <-s.doneSig():
			return
		case tx, ok := <-trafficChan:
			if !ok {
				return
			}
			if tx == nil {
				continue
			}
			s.handleTransaction(tx)
		}
	}
}

// doneSig 返回 done 通道的只读视图,若 done 为 nil 返回 nil 通道(永久阻塞)。
func (s *PassiveScanner) doneSig() <-chan struct{} {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.done == nil {
		// 返回一个永久阻塞的 nil 通道,使 select 走 trafficChan 分支。
		return nil
	}
	return s.done
}

// handleTransaction 处理单条事务:写入缓冲并运行分析。
func (s *PassiveScanner) handleTransaction(tx *types.HTTPTransaction) {
	s.mu.Lock()
	// 写入环形缓冲。
	if s.trafficCap <= 0 {
		s.trafficCap = cap(s.trafficStore)
	}
	if s.trafficCap > 0 {
		s.trafficStore[s.trafficIndex] = tx
		s.trafficIndex = (s.trafficIndex + 1) % s.trafficCap
		s.trafficCount++
	}
	analyzer := s.analyzer
	s.mu.Unlock()

	if analyzer == nil {
		return
	}
	// 运行被动规则分析。
	vulns := analyzer.Analyze(tx)
	if len(vulns) == 0 {
		return
	}
	// 标记事务关联漏洞。
	s.mu.Lock()
	tx.HasVuln = true
	s.vulns = append(s.vulns, vulns...)
	s.mu.Unlock()
	s.logger.Info("passive.scanner",
		fmt.Sprintf("detected %d vulnerabilities on %s %s", len(vulns), tx.Method, tx.URL))
}

// iterOrder 返回环形缓冲的遍历顺序,使调用方按时间顺序读取事务。
// 缓冲未满时返回 [0..trafficIndex);缓冲已满时返回 [trafficIndex..end, 0..trafficIndex)。
func (s *PassiveScanner) iterOrder() []int {
	cap := s.trafficCap
	if cap <= 0 || s.trafficCount == 0 {
		return nil
	}
	if s.trafficCount < cap {
		// 缓冲未满,有效数据为 [0..trafficIndex)。
		out := make([]int, s.trafficCount)
		for i := 0; i < s.trafficCount; i++ {
			out[i] = i
		}
		return out
	}
	// 缓冲已满,按写入时间顺序遍历:从 trafficIndex(最旧)开始环形覆盖。
	out := make([]int, cap)
	for i := 0; i < cap; i++ {
		out[i] = (s.trafficIndex + i) % cap
	}
	return out
}

// matchesKeyword 检查事务是否包含关键词(不区分大小写)。
// 搜索范围: URL、请求 body、响应 body、响应状态文本。
func (s *PassiveScanner) matchesKeyword(tx *types.HTTPTransaction, keyword string) bool {
	if strings.Contains(strings.ToLower(tx.URL), keyword) {
		return true
	}
	if len(tx.Body) > 0 && strings.Contains(strings.ToLower(string(tx.Body)), keyword) {
		return true
	}
	if len(tx.ResponseBody) > 0 && strings.Contains(strings.ToLower(string(tx.ResponseBody)), keyword) {
		return true
	}
	if strings.Contains(strings.ToLower(tx.Response), keyword) {
		return true
	}
	return false
}
