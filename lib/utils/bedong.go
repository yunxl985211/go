// Package utils 中的 bedong.go 文件实现被动式漏洞扫描引擎。
// 通过流量镜像、代理转发等方式被动解析 HTTP 流量，
// 提取请求参数与响应内容中的漏洞特征与风险点，
// 全程不主动向目标发送任何探测包，实现无感扫描。
package utils

import (
	"context"
	"time"
)

// TrafficSource 表示流量来源类型。
type TrafficSource int

const (
	// TrafficMirror 表示流量镜像来源。
	TrafficMirror TrafficSource = iota
	// TrafficProxy 表示代理转发来源。
	TrafficProxy
	// TrafficPCAP 表示 PCAP 离线文件来源。
	TrafficPCAP
)

// TrafficSession 表示一次被动捕获的 HTTP 会话。
type TrafficSession struct {
	Source      TrafficSource        // 流量来源
	ClientIP    string               // 客户端 IP
	ServerIP    string               // 服务端 IP
	Method      string               // 请求方法
	URL         string               // 请求 URL
	Headers     map[string]string    // 请求头
	Body        []byte               // 请求体
	RespStatus  int                  // 响应状态码
	RespHeaders map[string]string    // 响应头
	RespBody    []byte               // 响应体
	CapturedAt  time.Time            // 捕获时间
}

// PassiveRule 表示一条被动检测规则。
type PassiveRule struct {
	ID       string // 规则 ID
	Name     string // 规则名称
	Type     string // 漏洞类型
	Severity string // 风险等级
	Pattern  string // 匹配正则或关键词
	Location string // 匹配位置：request/response/header/url/body
}

// PassiveFinding 表示被动检测发现的风险点。
type PassiveFinding struct {
	Rule       PassiveRule       // 命中的规则
	Session    *TrafficSession   // 关联的会话
	Match      string            // 命中的具体内容
	Context    string            // 命中上下文
	DetectedAt time.Time         // 检测时间
}

// PassiveEngine 被动式漏洞扫描引擎。
type PassiveEngine struct {
	rules     []PassiveRule        // 已加载规则
	findings  []PassiveFinding     // 累积发现
	sessionCh chan *TrafficSession // 会话输入通道
	ctx       context.Context      // 引擎上下文
	cancel    context.CancelFunc   // 取消函数
}

// NewPassiveEngine 创建被动式扫描引擎实例。
func NewPassiveEngine() *PassiveEngine {
	// TODO: 初始化引擎，加载默认规则集，创建会话通道
	return nil
}

// LoadRules 加载被动检测规则集。
func (e *PassiveEngine) LoadRules(rules []PassiveRule) {
	// TODO: 将规则追加到 rules 列表
}

// Start 启动被动扫描引擎，开始消费会话通道。
func (e *PassiveEngine) Start(ctx context.Context) error {
	// TODO: 启动后台 goroutine 消费 sessionCh，
	//  对每个会话应用所有规则进行匹配
	return nil
}

// Stop 停止被动扫描引擎。
func (e *PassiveEngine) Stop() {
	// TODO: 调用 cancel 终止后台 goroutine，关闭 sessionCh
}

// FeedSession 投递一次捕获到的 HTTP 会话到引擎。
func (e *PassiveEngine) FeedSession(session *TrafficSession) {
	// TODO: 将 session 写入 sessionCh 供后台消费
}

// FeedFromMirror 从流量镜像源投递会话。
func (e *PassiveEngine) FeedFromMirror(ctx context.Context, iface string) error {
	// TODO: 使用 gopacket 监听指定网络接口，
	//  重组 HTTP 会话后投递到 sessionCh
	return nil
}

// FeedFromProxy 从本地代理转发投递会话。
func (e *PassiveEngine) FeedFromProxy(ctx context.Context, addr string) error {
	// TODO: 启动 HTTP/HTTPS 代理服务器，
	//  拦截请求响应并投递到 sessionCh
	return nil
}

// FeedFromPCAP 从 PCAP 离线文件投递会话。
func (e *PassiveEngine) FeedFromPCAP(path string) error {
	// TODO: 使用 gopacket/pcap 打开离线文件，
	//  读取数据包并重组会话投递
	return nil
}

// ApplyRule 对指定会话应用单条规则进行匹配。
func (e *PassiveEngine) ApplyRule(session *TrafficSession, rule PassiveRule) (*PassiveFinding, error) {
	// TODO: 根据 rule.Location 提取会话对应部分，
	//  使用正则或关键词匹配，命中则返回 PassiveFinding
	return nil, nil
}

// Findings 返回当前累积的全部被动发现。
func (e *PassiveEngine) Findings() []PassiveFinding {
	// TODO: 返回 findings 副本
	return nil
}

// extractRequestParams 从请求中提取参数（URL Query / Body / Cookie）。
func extractRequestParams(session *TrafficSession) map[string]string {
	// TODO: 解析 URL Query、表单 Body、Cookie，
	//  统一返回参数 map
	return nil
}

// extractResponseFeatures 从响应中提取特征（状态码、Server、X-Powered-By 等）。
func extractResponseFeatures(session *TrafficSession) map[string]string {
	// TODO: 提取响应头与正文中的特征字段
	return nil
}
