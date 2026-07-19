// Package network 提供无影漏洞扫描器的网络基础库,包括高级拨号器、
// SOCKS5/HTTP 代理客户端、自定义 DNS 解析器与连接复用池。
//
// 所有日志均通过 logger 包输出,严禁使用 log.Printf 或写文件。
// 所有导出类型与函数均带有文档注释,便于团队协作与 IDE 提示。
package network

import (
	"fmt"
	"math/rand"
	"net"
	"strings"
	"sync"
	"time"

	"shadowless/backend/logger"
)

// 默认 DNS 服务器列表,Google/Cloudflare/114DNS 各一,
// 在 Resolver 未显式指定 DNS 服务器时使用。
var defaultDNSServers = []string{"8.8.8.8", "1.1.1.1", "114.114.114.114"}

// DNS 默认超时时间,UDP 查询通常远小于此值。
const defaultResolverTimeout = 5 * time.Second

// DNS UDP 端口。
const dnsPort = 53

// DNS 资源记录类型常量,仅声明本包用到的子集。
const (
	dnsTypeA     = 1  // A 记录,IPv4 地址
	dnsTypeCNAME = 5  // CNAME 记录,规范名别名
	dnsTypePTR   = 12 // PTR 记录,反向解析
	dnsTypeAAAA  = 28 // AAAA 记录,IPv6 地址
	dnsClassIN   = 1  // IN 类,互联网
)

// Resolver 是无影扫描器的自定义 DNS 解析器,直接构造并发送 DNS 协议报文,
// 不走系统 resolver,可用于绕过本地 hosts 污染或在隔离网络中指定上游 DNS。
//
// Resolver 内部维护一个 *rand.Rand 用于生成 DNS 事务 ID,
// 通过 sync.Mutex 保护,可被并发安全调用。
type Resolver struct {
	// dnsServers 是上游 DNS 服务器列表(IP 形式),按顺序尝试。
	dnsServers []string
	// timeout 单次 DNS 查询超时时间。
	timeout time.Duration
	// logger 用于输出调试/警告/错误日志,为 nil 时使用 logger.Default()。
	log *logger.Hub
	// mu 保护 idSrc 与查询序列。
	mu    sync.Mutex
	idSrc *rand.Rand
}

// NewResolver 创建一个新的 Resolver。
// dnsServers 为空时使用默认列表(8.8.8.8/1.1.1.1/114.114.114.114);
// timeout <= 0 时使用默认 5 秒超时;
// log 为 nil 时使用 logger.Default()。
func NewResolver(dnsServers []string, timeout time.Duration, log *logger.Hub) *Resolver {
	if len(dnsServers) == 0 {
		dnsServers = append([]string(nil), defaultDNSServers...)
	} else {
		// 拷贝,避免外部修改影响内部状态。
		dnsServers = append([]string(nil), dnsServers...)
	}
	if timeout <= 0 {
		timeout = defaultResolverTimeout
	}
	if log == nil {
		log = logger.Default()
	}
	return &Resolver{
		dnsServers: dnsServers,
		timeout:    timeout,
		log:        log,
		idSrc:      rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

// DNSServers 返回当前 Resolver 使用的 DNS 服务器列表拷贝。
func (r *Resolver) DNSServers() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.dnsServers...)
}

// Timeout 返回当前 Resolver 的查询超时时间。
func (r *Resolver) Timeout() time.Duration {
	return r.timeout
}

// Lookup 解析主机名,返回其 IPv4/IPv6 地址列表。
// 内部按 A 与 AAAA 类型分别查询,任一返回非空结果即视为成功。
// 所有上游 DNS 服务器按顺序尝试,任一服务器成功即返回。
// 主机名本身已是 IP 时直接返回该 IP。
func (r *Resolver) Lookup(host string) ([]net.IP, error) {
	// 若 host 本身是 IP,直接返回。
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}

	var result []net.IP
	// 优先 A 记录,再 AAAA;任一有结果即返回。
	for _, qtype := range []uint16{dnsTypeA, dnsTypeAAAA} {
		ips, err := r.query(host, qtype)
		if err != nil {
			r.log.Debug("network.resolver", fmt.Sprintf("lookup %s type=%d err=%v", host, qtype, err))
			continue
		}
		result = append(result, ips...)
	}
	if len(result) > 0 {
		return result, nil
	}
	return nil, fmt.Errorf("dns lookup failed for %q: no records", host)
}

// LookupCNAME 查询主机名的规范名(CNAME)。
// 若主机名本身没有 CNAME 而是直接解析到 A/AAAA,返回空字符串与 nil 错误。
// 查询失败(所有上游均失败)时返回空字符串与错误。
func (r *Resolver) LookupCNAME(host string) (string, error) {
	cname, err := r.queryCNAME(host)
	if err != nil {
		return "", err
	}
	return cname, nil
}

// ReverseLookup 对指定 IP 执行反向 DNS 查询(PTR 记录)。
// 返回首个 PTR 记录的目标域名;若无 PTR 记录返回空字符串与错误。
func (r *Resolver) ReverseLookup(ip net.IP) (string, error) {
	name, err := r.queryPTR(ip)
	if err != nil {
		return "", err
	}
	return name, nil
}

// nextID 生成下一个 DNS 事务 ID(0-65535)。
func (r *Resolver) nextID() uint16 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return uint16(r.idSrc.Intn(65536))
}

// query 是统一的 DNS 查询入口,返回解析得到的 IP 列表。
// qtype 取 dnsTypeA / dnsTypeAAAA。
func (r *Resolver) query(host string, qtype uint16) ([]net.IP, error) {
	host = strings.TrimSuffix(host, ".")
	msg, err := buildDNSQuery(r.nextID(), host, qtype)
	if err != nil {
		return nil, err
	}
	resp, err := r.sendQuery(msg)
	if err != nil {
		return nil, err
	}
	ips, _, err := parseDNSAnswer(resp, host, qtype)
	if err != nil {
		return nil, err
	}
	return ips, nil
}

// queryCNAME 单独查询 CNAME 记录,返回第一个 CNAME 目标。
func (r *Resolver) queryCNAME(host string) (string, error) {
	host = strings.TrimSuffix(host, ".")
	msg, err := buildDNSQuery(r.nextID(), host, dnsTypeCNAME)
	if err != nil {
		return "", err
	}
	resp, err := r.sendQuery(msg)
	if err != nil {
		return "", err
	}
	// 复用 parseDNSAnswer 解析,它内部会收集 CNAME 链路。
	_, cnames, err := parseDNSAnswer(resp, host, dnsTypeCNAME)
	if err != nil {
		return "", err
	}
	if len(cnames) == 0 {
		return "", nil
	}
	return cnames[0], nil
}

// queryPTR 执行 PTR 反向查询。arpa 名按 in-addr.arpa / ip6.arpa 规则构造。
func (r *Resolver) queryPTR(ip net.IP) (string, error) {
	arpa, err := reverseARPA(ip)
	if err != nil {
		return "", err
	}
	msg, err := buildDNSQuery(r.nextID(), arpa, dnsTypePTR)
	if err != nil {
		return "", err
	}
	resp, err := r.sendQuery(msg)
	if err != nil {
		return "", err
	}
	_, ptrs, err := parseDNSAnswer(resp, arpa, dnsTypePTR)
	if err != nil {
		return "", err
	}
	if len(ptrs) == 0 {
		return "", fmt.Errorf("no PTR record for %s", ip)
	}
	return ptrs[0], nil
}

// sendQuery 按 dnsServers 顺序尝试发送 UDP DNS 查询,首个成功响应即返回。
func (r *Resolver) sendQuery(msg []byte) ([]byte, error) {
	var lastErr error
	for _, srv := range r.dnsServers {
		addr := net.JoinHostPort(srv, fmt.Sprintf("%d", dnsPort))
		resp, err := r.sendOnce(addr, msg)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		r.log.Debug("network.resolver", fmt.Sprintf("server %s failed: %v", addr, err))
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no dns servers configured")
	}
	return nil, lastErr
}

// sendOnce 向单个 DNS 服务器发送一次 UDP 查询并读取响应。
func (r *Resolver) sendOnce(addr string, msg []byte) ([]byte, error) {
	conn, err := net.DialTimeout("udp", addr, r.timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(r.timeout))
	if _, err := conn.Write(msg); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// buildDNSQuery 构造一条 DNS 查询报文。
// 报文仅含 header(12 字节)与一个 question 条目。
func buildDNSQuery(id uint16, name string, qtype uint16) ([]byte, error) {
	labels, err := encodeName(name)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 0, 12+len(labels)+4)
	// Header
	buf = appendU16(buf, id)     // ID
	buf = appendU16(buf, 0x0100) // Flags: RD=1 (递归查询)
	buf = appendU16(buf, 1)      // QDCOUNT
	buf = appendU16(buf, 0)      // ANCOUNT
	buf = appendU16(buf, 0)      // NSCOUNT
	buf = appendU16(buf, 0)      // ARCOUNT
	// Question
	buf = append(buf, labels...)     // QNAME
	buf = appendU16(buf, qtype)      // QTYPE
	buf = appendU16(buf, dnsClassIN) // QCLASS
	return buf, nil
}

// encodeName 将域名编码为 DNS QNAME 格式(长度前缀标签 + 终止 0)。
// 例如 "example.com" -> [7]example[3]com[0]。
func encodeName(name string) ([]byte, error) {
	if name == "" || name == "." {
		return []byte{0}, nil
	}
	name = strings.TrimSuffix(name, ".")
	parts := strings.Split(name, ".")
	buf := make([]byte, 0, len(name)+2)
	for _, p := range parts {
		if p == "" {
			return nil, fmt.Errorf("invalid dns name: empty label in %q", name)
		}
		if len(p) > 63 {
			return nil, fmt.Errorf("invalid dns name: label too long in %q", name)
		}
		buf = append(buf, byte(len(p)))
		buf = append(buf, p...)
	}
	buf = append(buf, 0)
	return buf, nil
}

// parseDNSAnswer 解析 DNS 响应报文,根据 qtype 提取 IP / 域名列表。
// 返回 (ips, names, err):ips 用于 A/AAAA,names 用于 CNAME/PTR。
// qname 与 qtype 仅用于日志上下文,实际不参与过滤(响应中所有匹配类型记录均返回)。
func parseDNSAnswer(resp []byte, qname string, qtype uint16) ([]net.IP, []string, error) {
	if len(resp) < 12 {
		return nil, nil, fmt.Errorf("dns response too short: %d bytes", len(resp))
	}
	flags := readU16(resp, 2)
	qd := readU16(resp, 4)
	an := readU16(resp, 6)
	rcode := flags & 0x000F
	if rcode != 0 {
		return nil, nil, fmt.Errorf("dns response rcode=%d (query=%q type=%d)", rcode, qname, qtype)
	}

	off := 12
	// 跳过 question 段。
	for i := 0; i < int(qd); i++ {
		_, n, err := decodeName(resp, off)
		if err != nil {
			return nil, nil, fmt.Errorf("decode question name: %w", err)
		}
		off = n + 4 // QTYPE(2) + QCLASS(2)
		if off > len(resp) {
			return nil, nil, fmt.Errorf("question truncated")
		}
	}

	var ips []net.IP
	var names []string
	for i := 0; i < int(an); i++ {
		_, n, err := decodeName(resp, off)
		if err != nil {
			return nil, nil, fmt.Errorf("decode answer name: %w", err)
		}
		off = n
		if off+10 > len(resp) {
			return nil, nil, fmt.Errorf("answer header truncated")
		}
		rrType := readU16(resp, off)
		// rrClass := readU16(resp, off+2)
		// ttl := readU32(resp, off+4)
		rdLen := int(readU16(resp, off+8))
		off += 10
		if off+rdLen > len(resp) {
			return nil, nil, fmt.Errorf("rdata truncated")
		}
		rdata := resp[off : off+rdLen]
		switch rrType {
		case dnsTypeA:
			if rdLen == 4 {
				ips = append(ips, net.IPv4(rdata[0], rdata[1], rdata[2], rdata[3]))
			}
		case dnsTypeAAAA:
			if rdLen == 16 {
				ip := make(net.IP, 16)
				copy(ip, rdata)
				ips = append(ips, ip)
			}
		case dnsTypeCNAME, dnsTypePTR:
			nm, _, err := decodeName(resp, off)
			if err == nil && nm != "" {
				names = append(names, nm)
			}
		}
		off += rdLen
	}
	return ips, names, nil
}

// decodeName 解析 DNS 报文中的域名(支持指针压缩)。
// 返回 (name, newOffset, err),newOffset 指向 rdata 之后的下一字节。
func decodeName(msg []byte, off int) (string, int, error) {
	var labels []string
	jumped := false
	jumpOff := off
	const maxJumps = 100
	jumps := 0
	for {
		if off >= len(msg) {
			return "", 0, fmt.Errorf("name decode out of range")
		}
		l := int(msg[off])
		if l == 0 {
			off++
			if !jumped {
				jumpOff = off
			}
			break
		}
		if l&0xC0 == 0xC0 {
			// 指针压缩,2 字节。
			if off+1 >= len(msg) {
				return "", 0, fmt.Errorf("pointer truncated")
			}
			ptr := int(msg[off]&0x3F)<<8 | int(msg[off+1])
			if !jumped {
				jumpOff = off + 2
			}
			jumped = true
			off = ptr
			jumps++
			if jumps > maxJumps {
				return "", 0, fmt.Errorf("too many name compression jumps")
			}
			continue
		}
		off++
		if off+l > len(msg) {
			return "", 0, fmt.Errorf("label out of range")
		}
		labels = append(labels, string(msg[off:off+l]))
		off += l
	}
	name := strings.Join(labels, ".")
	if !jumped {
		jumpOff = off
	}
	return name, jumpOff, nil
}

// reverseARPA 将 IP 转换为反向解析的 arpa 域名。
// IPv4 -> x.x.x.x.in-addr.arpa;IPv6 -> x.x.x....x.ip6.arpa(nibble 反转)。
func reverseARPA(ip net.IP) (string, error) {
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", v4[3], v4[2], v4[1], v4[0]), nil
	}
	v6 := ip.To16()
	if v6 == nil {
		return "", fmt.Errorf("invalid ip: %s", ip)
	}
	// IPv6 nibble 反转。
	const hex = "0123456789abcdef"
	buf := make([]byte, 0, 73)
	for i := len(v6) - 1; i >= 0; i-- {
		b := v6[i]
		buf = append(buf, hex[b&0x0F], '.', hex[b>>4], '.')
	}
	buf = append(buf, []byte("ip6.arpa")...)
	return string(buf), nil
}

// appendU16 以大端序追加 uint16。
func appendU16(buf []byte, v uint16) []byte {
	return append(buf, byte(v>>8), byte(v))
}

// readU16 以大端序读取 uint16。
func readU16(buf []byte, off int) uint16 {
	return uint16(buf[off])<<8 | uint16(buf[off+1])
}
