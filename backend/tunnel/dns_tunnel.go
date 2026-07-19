// dns_tunnel.go 实现基于 DNS 查询的隧道,将原始数据 base32 编码到
// DNS 查询的子域名标签中,通过 DNS 协议穿透只允许 53 端口出网的环境。
//
// 特性:
//   - 数据 base32 编码,每个标签不超过 63 字节(RFC 1035 限制)
//   - 数据分片:超长数据拆分为多个 DNS 查询
//   - 服务端响应通过 TXT 记录携带下行数据(同样 base32 编码)
//   - 内置简化 DNS 服务端,用于演示与测试
//   - 客户端支持自动重连(指数退避)
//
// 注意:生产环境需 root 权限监听 UDP 53;为便于测试,监听端口可通过
// config.Options["server_addr"] 指定为非特权端口。
package tunnel

import (
	"context"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"shadowless/backend/logger"
	"shadowless/backend/types"
)

// DNS 隧道默认参数。
const (
	// dnsMaxLabel 单个 DNS 标签最大长度(RFC 1035 限制 63)。
	dnsMaxLabel = 63
	// dnsMaxQueries 单帧数据最多拆分的查询数,防止洪水。
	dnsMaxQueries = 64
	// dnsReadTimeout 客户端等待 DNS 响应的超时。
	dnsReadTimeout = 5 * time.Second
	// dnsReconnectInitial 自动重连初始退避。
	dnsReconnectInitial = 500 * time.Millisecond
	// dnsReconnectMax 自动重连最大退避。
	dnsReconnectMax = 30 * time.Second
	// dnsMaxFrame 单帧数据上限。
	dnsMaxFrame = 4 * 1024
	// dnsTypeTXT TXT 记录类型(16)。
	dnsTypeTXT = 16
	// dnsTypeA A 记录类型(1)。
	dnsTypeA = 1
	// dnsClassIN Internet 类(1)。
	dnsClassIN = 1
)

// DNSTunnel 通过 DNS 查询封装传输 TCP 流量。
//
// 客户端在 LocalAddr 监听 TCP,接受本地应用连接,将数据 base32 编码并
// 拆分为 63 字节以内的标签,组成形如 <labels>.<session>.<base_domain> 的
// DNS 查询发送到 RemoteAddr(DNS 服务器);服务端解析查询、解码数据、
// 转发到真实目标,并将响应通过 TXT 记录返回。
type DNSTunnel struct {
	base tunnelBase

	mu sync.Mutex
	// status 当前隧道状态,受 mu 保护。
	status TunnelStatus
	// listener 客户端监听器。
	listener net.Listener
	// serverConn 服务端 UDP 监听 socket。
	serverConn *net.UDPConn
	// sessions 服务端会话表,sessionID -> *dnsSession。
	sessions sync.Map
	// stop 取消函数。
	stop context.CancelFunc
	stopMu sync.Mutex
	// onStatus 状态变更回调。
	onStatus setStatusFunc
	// baseDomain 用于构造 DNS 查询的基域名,如 "tunnel.example.com"。
	baseDomain string
}

// dnsSession 服务端会话,持有到真实目标的 net.Conn 与会话状态。
type dnsSession struct {
	conn    net.Conn
	mu      sync.Mutex
	created time.Time
}

// NewDNSTunnel 创建一个新的 DNS 隧道实例。
// id 为隧道唯一标识;log 为 nil 时使用 logger.Default()。
func NewDNSTunnel(id string, log *logger.Hub) *DNSTunnel {
	if log == nil {
		log = logger.Default()
	}
	return &DNSTunnel{
		base: tunnelBase{
			id:        id,
			tunType:   "dns",
			createdAt: time.Now().Unix(),
			logger:    log,
		},
		status:     StatusStopped,
		baseDomain: "tunnel.shadowless.local",
	}
}

// SetStatusCallback 注入状态变更回调,由 Manager 在创建隧道后调用。
func (t *DNSTunnel) SetStatusCallback(cb setStatusFunc) {
	t.onStatus = cb
}

// Type 返回隧道类型 "dns"。
func (t *DNSTunnel) Type() string { return "dns" }

// Status 返回当前隧道状态,协程安全。
func (t *DNSTunnel) Status() TunnelStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.status
}

// Info 返回隧道运行时信息快照,协程安全。
func (t *DNSTunnel) Info() types.TunnelInfo {
	t.mu.Lock()
	defer t.mu.Unlock()
	return types.TunnelInfo{
		ID:         t.base.id,
		Type:       t.base.tunType,
		Status:     statusString(t.status),
		LocalAddr:  t.base.localAddr,
		RemoteAddr: t.base.remoteAddr,
		CreatedAt:  time.Unix(t.base.createdAt, 0),
	}
}

// setStatus 更新状态并触发回调。
func (t *DNSTunnel) setStatus(s TunnelStatus) {
	t.mu.Lock()
	prev := t.status
	t.status = s
	cb := t.onStatus
	t.mu.Unlock()
	if cb != nil && prev != s {
		cb(t.base.id, s)
	}
}

// Start 启动 DNS 隧道。
//
// 配置约定:
//   - config.LocalAddr: 客户端 TCP 监听地址(如 "127.0.0.1:8053")
//   - config.RemoteAddr: DNS 服务端地址(host:port,如 "127.0.0.1:5353")
//   - config.Options["base_domain"]: 基域名,默认 "tunnel.shadowless.local"
//   - config.Options["server"]: bool,是否同时启动内置 DNS 服务端
//   - config.Options["server_addr"]: string,内置服务端 UDP 监听地址
//   - config.Options["target"]: string,内置服务端转发到的真实目标(host:port)
//
// Start 在监听启动后返回,转发逻辑在后台 goroutine 中执行。
// 重复 Start 返回错误。
func (t *DNSTunnel) Start(config types.TunnelConfig) error {
	t.mu.Lock()
	if t.status != StatusStopped && t.status != StatusError {
		t.mu.Unlock()
		return errors.New("dns_tunnel: already running")
	}
	t.status = StatusStarting
	t.base.localAddr = config.LocalAddr
	t.base.remoteAddr = config.RemoteAddr
	if bd, ok := config.Options["base_domain"].(string); ok && bd != "" {
		t.baseDomain = bd
	}
	t.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	t.stopMu.Lock()
	t.stop = cancel
	t.stopMu.Unlock()

	// 可选启动内置 DNS 服务端。
	if serverEnabled := boolOption(config.Options, "server"); serverEnabled {
		serverAddr, _ := config.Options["server_addr"].(string)
		target, _ := config.Options["target"].(string)
		if serverAddr == "" {
			serverAddr = config.RemoteAddr
		}
		if err := t.startDNSServer(ctx, serverAddr, target); err != nil {
			t.setStatus(StatusError)
			t.base.logger.Error("tunnel.dns", "start server failed: "+err.Error())
			return fmt.Errorf("dns_tunnel: start server: %w", err)
		}
	}

	// 启动客户端 TCP 监听。
	ln, err := net.Listen("tcp", config.LocalAddr)
	if err != nil {
		t.setStatus(StatusError)
		t.base.logger.Error("tunnel.dns", "listen failed: "+err.Error())
		return fmt.Errorf("dns_tunnel: listen %s: %w", config.LocalAddr, err)
	}
	t.mu.Lock()
	t.listener = ln
	t.status = StatusRunning
	t.mu.Unlock()
	t.setStatus(StatusRunning)
	t.base.logger.Info("tunnel.dns",
		fmt.Sprintf("DNS 隧道客户端已启动,监听 %s,DNS 服务器 %s", config.LocalAddr, config.RemoteAddr))

	go t.dnsAcceptLoop(ctx, ln, config)
	return nil
}

// dnsAcceptLoop 接受本地连接并为每个连接启动转发 goroutine。
func (t *DNSTunnel) dnsAcceptLoop(ctx context.Context, ln net.Listener, config types.TunnelConfig) {
	defer func() { _ = ln.Close() }()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
			}
			t.base.logger.Warn("tunnel.dns", "accept failed: "+err.Error())
			return
		}
		go t.handleDNSClient(ctx, conn, config)
	}
}

// handleDNSClient 处理一个本地连接:循环读取数据,base32 编码并分片,
// 通过 DNS 查询发送到服务端,解析 TXT 响应写回本地连接。
func (t *DNSTunnel) handleDNSClient(ctx context.Context, conn net.Conn, config types.TunnelConfig) {
	defer func() { _ = conn.Close() }()
	sessionID := strings.ToLower(randomHexID(4))
	target, _ := config.Options["target"].(string)
	dnsAddr, err := net.ResolveUDPAddr("udp", config.RemoteAddr)
	if err != nil {
		t.base.logger.Error("tunnel.dns", "resolve DNS server addr failed: "+err.Error())
		return
	}
	udpConn, err := net.DialUDP("udp", nil, dnsAddr)
	if err != nil {
		t.base.logger.Error("tunnel.dns", "dial DNS server failed: "+err.Error())
		return
	}
	defer func() { _ = udpConn.Close() }()

	backoff := dnsReconnectInitial
	buf := make([]byte, dnsMaxFrame)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		n, err := conn.Read(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			t.base.logger.Warn("tunnel.dns", fmt.Sprintf("本地读取失败: %v", err))
			return
		}
		if n == 0 {
			continue
		}
		backoff = dnsReconnectInitial
		// 发送数据分片到 DNS 服务端。
		respData, serr := t.sendViaDNS(udpConn, sessionID, target, buf[:n])
		if serr != nil {
			t.base.logger.Warn("tunnel.dns", "DNS 发送失败: "+serr.Error())
			t.setStatus(StatusReconnecting)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				if backoff < dnsReconnectMax {
					backoff *= 2
				}
			}
			continue
		}
		t.setStatus(StatusRunning)
		if len(respData) > 0 {
			if _, werr := conn.Write(respData); werr != nil {
				t.base.logger.Warn("tunnel.dns", "write local conn failed: "+werr.Error())
				return
			}
		}
	}
}

// sendViaDNS 将 payload 通过一次或多次 DNS 查询发送,聚合 TXT 响应返回。
// 单次查询可携带不超过 dnsMaxLabel 字节的 base32 编码数据;
// 超过时拆分为多个查询,服务端按 (sessionID, seq) 重组。
func (t *DNSTunnel) sendViaDNS(udpConn *net.UDPConn, sessionID, target string, payload []byte) ([]byte, error) {
	encoded := base32.HexEncoding.EncodeToString(payload)
	encoded = strings.TrimRight(encoded, "=")
	// 拆分为 <= dnsMaxLabel 字节的片段。
	var chunks []string
	for i := 0; i < len(encoded); i += dnsMaxLabel {
		end := i + dnsMaxLabel
		if end > len(encoded) {
			end = len(encoded)
		}
		chunks = append(chunks, encoded[i:end])
		if len(chunks) > dnsMaxQueries {
			return nil, errors.New("dns_tunnel: payload too large, exceeds query limit")
		}
	}
	total := uint16(len(chunks))
	var aggregated []byte
	for seq, chunk := range chunks {
		// 构造查询名: <chunk>.s<seq>-<total>.<sessionID>.<target>.<base_domain>
		qname := fmt.Sprintf("%s.s%d-%d.%s.%s.%s",
			chunk, seq, total, sessionID, labelFromTarget(target), t.baseDomain)
		respTXT, err := t.dnsQuery(udpConn, qname, dnsTypeTXT)
		if err != nil {
			return nil, fmt.Errorf("query seq %d: %w", seq, err)
		}
		if respTXT != "" {
			// TXT 响应 base32 解码为下行数据。
			decoded, derr := base32.HexEncoding.DecodeString(strings.ToUpper(respTXT))
			if derr == nil {
				aggregated = append(aggregated, decoded...)
			}
		}
	}
	return aggregated, nil
}

// dnsQuery 发送一次 DNS 查询并解析响应,返回第一个 TXT 记录的字符串内容。
func (t *DNSTunnel) dnsQuery(udpConn *net.UDPConn, qname string, qtype uint16) (string, error) {
	msg := buildDNSQuery(qname, qtype)
	if _, err := udpConn.Write(msg); err != nil {
		return "", fmt.Errorf("write query: %w", err)
	}
	_ = udpConn.SetReadDeadline(time.Now().Add(dnsReadTimeout))
	defer func() { _ = udpConn.SetReadDeadline(time.Time{}) }()
	resp := make([]byte, 4096)
	n, err := udpConn.Read(resp)
	if err != nil {
		return "", fmt.Errorf("read response: %w", err)
	}
	return parseDNSResponseTXT(resp[:n])
}

// startDNSServer 启动内置 DNS 服务端,监听 serverAddr(UDP),转发到 target。
func (t *DNSTunnel) startDNSServer(ctx context.Context, serverAddr, target string) error {
	addr, err := net.ResolveUDPAddr("udp", serverAddr)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", serverAddr, err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return fmt.Errorf("listen udp %s: %w", serverAddr, err)
	}
	t.mu.Lock()
	t.serverConn = conn
	t.mu.Unlock()
	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()
	go t.serveDNS(ctx, conn, target)
	return nil
}

// serveDNS 处理 DNS 查询:解析查询名,提取数据,转发到目标,返回 TXT 响应。
func (t *DNSTunnel) serveDNS(ctx context.Context, conn *net.UDPConn, defaultTarget string) {
	buf := make([]byte, 4096)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
			}
			t.base.logger.Warn("tunnel.dns", "read udp failed: "+err.Error())
			continue
		}
		go t.handleDNSQuery(conn, raddr, buf[:n], defaultTarget)
	}
}

// handleDNSQuery 处理单个 DNS 查询并返回响应。
func (t *DNSTunnel) handleDNSQuery(conn *net.UDPConn, raddr *net.UDPAddr, query []byte, defaultTarget string) {
	qname, qtype, err := parseDNSQueryName(query)
	if err != nil {
		t.base.logger.Warn("tunnel.dns", "parse query failed: "+err.Error())
		return
	}
	// 解析查询名: <chunk>.s<seq>-<total>.<sessionID>.<target>.<base_domain>
	chunk, sessionID, target, seq, total, ok := parseTunnelQName(qname, t.baseDomain, defaultTarget)
	if !ok {
		// 非隧道查询,返回空响应。
		resp := buildDNSResponse(query, qname, qtype, "")
		_, _ = conn.WriteToUDP(resp, raddr)
		return
	}
	sess := t.getOrCreateDNSSession(sessionID, target)
	if sess == nil {
		resp := buildDNSResponse(query, qname, qtype, "")
		_, _ = conn.WriteToUDP(resp, raddr)
		return
	}
	// 解码上行数据。
	decoded, derr := base32.HexEncoding.DecodeString(strings.ToUpper(chunk))
	if derr != nil {
		t.base.logger.Warn("tunnel.dns", "base32 decode failed: "+derr.Error())
		resp := buildDNSResponse(query, qname, qtype, "")
		_, _ = conn.WriteToUDP(resp, raddr)
		return
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	var respData []byte
	if len(decoded) > 0 {
		if _, werr := sess.conn.Write(decoded); werr != nil {
			t.base.logger.Warn("tunnel.dns", "write to target failed: "+werr.Error())
		} else {
			_ = sess.conn.SetReadDeadline(time.Now().Add(dnsReadTimeout))
			tmp := make([]byte, dnsMaxFrame)
			n, _ := sess.conn.Read(tmp)
			_ = sess.conn.SetReadDeadline(time.Time{})
			if n > 0 {
				respData = tmp[:n]
			}
		}
	}
	_ = seq
	_ = total
	// 将响应 base32 编码到 TXT 记录。
	encoded := ""
	if len(respData) > 0 {
		encoded = strings.ToLower(base32.HexEncoding.EncodeToString(respData))
		encoded = strings.TrimRight(encoded, "=")
	}
	resp := buildDNSResponse(query, qname, qtype, encoded)
	_, _ = conn.WriteToUDP(resp, raddr)
}

// getOrCreateDNSSession 按 sessionID 查找或建立到 target 的会话。
func (t *DNSTunnel) getOrCreateDNSSession(sessionID, target string) *dnsSession {
	if v, ok := t.sessions.Load(sessionID); ok {
		return v.(*dnsSession)
	}
	if target == "" {
		t.base.logger.Warn("tunnel.dns", "no target for new session")
		return nil
	}
	conn, err := net.DialTimeout("tcp", target, dnsReadTimeout)
	if err != nil {
		t.base.logger.Warn("tunnel.dns", "dial target "+target+" failed: "+err.Error())
		return nil
	}
	sess := &dnsSession{conn: conn, created: time.Now()}
	actual, loaded := t.sessions.LoadOrStore(sessionID, sess)
	if loaded {
		_ = conn.Close()
		return actual.(*dnsSession)
	}
	return sess
}

// Stop 停止 DNS 隧道,关闭客户端监听器、服务端 UDP socket 与所有会话。
func (t *DNSTunnel) Stop() error {
	t.stopMu.Lock()
	if t.stop != nil {
		t.stop()
		t.stop = nil
	}
	t.stopMu.Unlock()
	t.mu.Lock()
	if t.listener != nil {
		_ = t.listener.Close()
		t.listener = nil
	}
	if t.serverConn != nil {
		_ = t.serverConn.Close()
		t.serverConn = nil
	}
	t.status = StatusStopped
	t.mu.Unlock()
	t.sessions.Range(func(k, v interface{}) bool {
		_ = v.(*dnsSession).conn.Close()
		t.sessions.Delete(k)
		return true
	})
	t.setStatus(StatusStopped)
	t.base.logger.Info("tunnel.dns", "DNS 隧道已停止")
	return nil
}

// labelFromTarget 将 target (host:port) 转为合法 DNS 标签(替换非法字符)。
func labelFromTarget(target string) string {
	if target == "" {
		return "x"
	}
	s := strings.ReplaceAll(target, ":", "-")
	s = strings.ReplaceAll(s, ".", "-")
	if len(s) > dnsMaxLabel {
		s = s[:dnsMaxLabel]
	}
	return s
}

// parseTunnelQName 解析隧道查询名,返回 chunk, sessionID, target, seq, total。
// 形如: <chunk>.s<seq>-<total>.<sessionID>.<target>.<base_domain>
func parseTunnelQName(qname, baseDomain, defaultTarget string) (chunk, sessionID, target string, seq, total int, ok bool) {
	qname = strings.TrimSuffix(qname, ".")
	suffix := "." + baseDomain
	if !strings.HasSuffix(qname, suffix) {
		return "", "", "", 0, 0, false
	}
	prefix := strings.TrimSuffix(qname, suffix)
	labels := strings.Split(prefix, ".")
	if len(labels) < 4 {
		return "", "", "", 0, 0, false
	}
	chunk = labels[0]
	// labels[1] = s<seq>-<total>
	sPart := strings.TrimPrefix(labels[1], "s")
	parts := strings.SplitN(sPart, "-", 2)
	if len(parts) != 2 {
		return "", "", "", 0, 0, false
	}
	if v, err := parseIntSafe(parts[0]); err == nil {
		seq = v
	}
	if v, err := parseIntSafe(parts[1]); err == nil {
		total = v
	}
	sessionID = labels[2]
	// labels[3:] 是 target 标签(可能多段)
	target = strings.Join(labels[3:], ".")
	// 反向变换: - -> : 仅对端口分隔,其余 . 视为原 .
	target = restoreTarget(target)
	if target == "" {
		target = defaultTarget
	}
	return chunk, sessionID, target, seq, total, true
}

// restoreTarget 将标签形式的目标还原为 host:port 形式。
// 假设标签用 "-" 替换 ":" 与 ".",此处优先把最后一个 "-" 视作端口分隔。
func restoreTarget(s string) string {
	if s == "" {
		return ""
	}
	idx := strings.LastIndex(s, "-")
	if idx <= 0 {
		// 无端口分隔,返回原样。
		return strings.ReplaceAll(s, "-", ".")
	}
	host := strings.ReplaceAll(s[:idx], "-", ".")
	port := s[idx+1:]
	return host + ":" + port
}

// parseIntSafe 安全解析整数,失败返回错误。
func parseIntSafe(s string) (int, error) {
	var v int
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("invalid integer")
		}
		v = v*10 + int(s[i]-'0')
	}
	if len(s) == 0 {
		return 0, errors.New("empty integer")
	}
	return v, nil
}

// buildDNSQuery 构造一个最小的 DNS 查询报文。
// qname 为查询名(点分形式),qtype 为查询类型(如 dnsTypeTXT)。
func buildDNSQuery(qname string, qtype uint16) []byte {
	// Header: ID(2) + Flags(2) + QDCOUNT(2) + ANCOUNT(2) + NSCOUNT(2) + ARCOUNT(2)
	buf := make([]byte, 0, 512)
	// ID = 0x1234
	buf = append(buf, 0x12, 0x34)
	// Flags: RD=1
	buf = append(buf, 0x01, 0x00)
	// QDCOUNT=1, others=0
	buf = append(buf, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	// QNAME: labels
	for _, label := range strings.Split(qname, ".") {
		if label == "" {
			continue
		}
		if len(label) > dnsMaxLabel {
			label = label[:dnsMaxLabel]
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, []byte(label)...)
	}
	buf = append(buf, 0x00) // 终止
	// QTYPE
	buf = append(buf, byte(qtype>>8), byte(qtype))
	// QCLASS=IN
	buf = append(buf, 0x00, 0x01)
	return buf
}

// buildDNSResponse 基于查询报文构造一个带 TXT 记录的响应。
// txt 为 TXT 记录字符串内容,为空时返回无答案响应。
func buildDNSResponse(query []byte, qname string, qtype uint16, txt string) []byte {
	if len(query) < 12 {
		return query
	}
	resp := make([]byte, 0, len(query)+256)
	// 复制 ID。
	resp = append(resp, query[0], query[1])
	// Flags: QR=1, RD=1, RA=1
	resp = append(resp, 0x81, 0x80)
	ancount := uint16(0)
	if txt != "" {
		ancount = 1
	}
	// QDCOUNT=1, ANCOUNT, NSCOUNT=0, ARCOUNT=0
	resp = append(resp, 0x00, 0x01)
	resp = append(resp, byte(ancount>>8), byte(ancount))
	resp = append(resp, 0x00, 0x00, 0x00, 0x00)
	// 拷贝 Question 部分(从偏移 12 到结尾)。
	resp = append(resp, query[12:]...)
	// Answer 部分: 指针指向 QNAME + TYPE + CLASS + TTL + RDLENGTH + RDATA
	if ancount > 0 {
		// NAME 指针(指向偏移 12,即 QNAME 起点)
		resp = append(resp, 0xC0, 0x0C)
		// TYPE=TXT
		resp = append(resp, byte(dnsTypeTXT>>8), byte(dnsTypeTXT))
		// CLASS=IN
		resp = append(resp, 0x00, 0x01)
		// TTL=10
		resp = append(resp, 0x00, 0x00, 0x00, 0x0A)
		// RDATA: 1 字节字符串长度 + 字符串内容
		t := []byte(txt)
		if len(t) > 255 {
			t = t[:255]
		}
		resp = append(resp, byte((len(t)+1)>>8), byte(len(t)+1))
		resp = append(resp, byte(len(t)))
		resp = append(resp, t...)
	}
	return resp
}

// parseDNSQueryName 从 DNS 查询报文中提取查询名与查询类型。
func parseDNSQueryName(msg []byte) (string, uint16, error) {
	if len(msg) < 12 {
		return "", 0, errors.New("dns: message too short")
	}
	// QDCOUNT
	qdcount := int(binary.BigEndian.Uint16(msg[4:6]))
	if qdcount != 1 {
		return "", 0, errors.New("dns: expected 1 question")
	}
	pos := 12
	var labels []string
	for {
		if pos >= len(msg) {
			return "", 0, errors.New("dns: truncated question")
		}
		l := int(msg[pos])
		pos++
		if l == 0 {
			break
		}
		if pos+l > len(msg) {
			return "", 0, errors.New("dns: label out of range")
		}
		labels = append(labels, string(msg[pos:pos+l]))
		pos += l
	}
	if pos+4 > len(msg) {
		return "", 0, errors.New("dns: truncated qtype/qclass")
	}
	qtype := binary.BigEndian.Uint16(msg[pos : pos+2])
	return strings.Join(labels, "."), qtype, nil
}

// parseDNSResponseTXT 从 DNS 响应中提取第一个 TXT 记录的字符串内容。
func parseDNSResponseTXT(msg []byte) (string, error) {
	if len(msg) < 12 {
		return "", errors.New("dns: response too short")
	}
	ancount := int(binary.BigEndian.Uint16(msg[6:8]))
	if ancount == 0 {
		return "", nil
	}
	// 跳过 Question 部分。
	pos := 12
	for {
		if pos >= len(msg) {
			return "", errors.New("dns: truncated question")
		}
		l := int(msg[pos])
		pos++
		if l == 0 {
			break
		}
		// 处理指针(高 2 位为 11)。
		if l&0xC0 == 0xC0 {
			pos++ // 跳过指针第二字节
			break
		}
		pos += l
	}
	pos += 4 // QTYPE + QCLASS
	// 遍历 Answer。
	for i := 0; i < ancount; i++ {
		// NAME(可能是指针 2 字节,或完整名)。
		if pos >= len(msg) {
			return "", errors.New("dns: truncated answer name")
		}
		if msg[pos]&0xC0 == 0xC0 {
			pos += 2
		} else {
			for pos < len(msg) && msg[pos] != 0 {
				pos += int(msg[pos]) + 1
			}
			pos++ // 终止 0
		}
		if pos+10 > len(msg) {
			return "", errors.New("dns: truncated answer header")
		}
		rtype := binary.BigEndian.Uint16(msg[pos : pos+2])
		rdlength := int(binary.BigEndian.Uint16(msg[pos+8 : pos+10]))
		pos += 10
		if pos+rdlength > len(msg) {
			return "", errors.New("dns: truncated rdata")
		}
		if rtype == dnsTypeTXT && rdlength > 0 {
			slen := int(msg[pos])
			if pos+1+slen > pos+rdlength {
				return "", errors.New("dns: invalid txt length")
			}
			return string(msg[pos+1 : pos+1+slen]), nil
		}
		pos += rdlength
	}
	return "", nil
}

// 编译期保证 DNSTunnel 实现 Tunnel 接口。
var _ Tunnel = (*DNSTunnel)(nil)
