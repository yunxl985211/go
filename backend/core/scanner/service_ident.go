// service_ident.go 提供服务识别器 ServiceIdentifier,基于内嵌指纹库
// (embed.Fingerprint)对开放端口进行协议/服务识别。
//
// 识别流程:
//  1. 抓取 TCP banner(部分服务如 SSH/FTP/SMTP 主动发送 banner);
//  2. 对 HTTP/HTTPS 端口(80/443/8080/8443 等)主动发送 GET / 探测;
//  3. 将 banner/响应头/响应体与指纹库正则匹配,选取得分最高的指纹;
//  4. 结合端口默认服务推断,综合给出 ServiceInfo。
//
// 所有方法对网络错误零 panic: 失败时返回最佳推测结果,不阻断扫描流程。
package scanner

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"shadowless/backend/embed"
	"shadowless/backend/logger"
	"shadowless/backend/network"
)

// 默认服务识别相关常量。
const (
	// identTimeout 单次主动探测(HTTP/Banner)超时时间。
	identTimeout = 4 * time.Second
	// identBannerMaxBytes 抓取 banner 的最大字节数。
	identBannerMaxBytes = 512
	// identHTTPMaxBytes 读取 HTTP 响应体的最大字节数,用于指纹匹配。
	identHTTPMaxBytes = 8 * 1024
	// minConfidence 是指纹匹配的最低置信度阈值。
	minConfidence = 0.3
)

// ServiceInfo 描述识别出的服务信息。
type ServiceInfo struct {
	// Name 服务名称,如 "HTTP"、"SSH"、"MySQL"。无匹配指纹时按端口推断。
	Name string
	// Version 服务版本号,无法识别时为空。
	Version string
	// Banner 抓取到的原始 banner,未抓取到时为空。
	Banner string
	// Protocol 协议分类,如 "tcp"、"udp"、"http"、"tls"。
	Protocol string
	// Confidence 置信度 0-1,基于匹配指纹的命中数与正则质量给出。
	Confidence float64
}

// compiledFingerprint 是预编译过的指纹,避免每次识别都重新编译正则。
type compiledFingerprint struct {
	// original 原始指纹定义。
	original embed.Fingerprint
	// regex 编译后的正则表达式,编译失败时为 nil(匹配时跳过)。
	regex *regexp.Regexp
}

// ServiceIdentifier 是无影扫描器的服务识别器,基于内嵌指纹库对开放端口
// 进行协议/服务识别。在构造时一次性加载并编译所有指纹正则,
// 后续识别调用均为只读、并发安全。
type ServiceIdentifier struct {
	// fingerprints 已编译的指纹列表(只读)。
	fingerprints []compiledFingerprint
	// logger 统一日志中心,严禁使用 log.Printf。
	logger *logger.Hub
	// dialer 共享拨号器,用于主动 HTTP/Banner 探测。
	dialer *network.Dialer
	// httpClient 用于主动 HTTP 探测的客户端。
	httpClient *http.Client
}

// NewServiceIdentifier 创建一个新的 ServiceIdentifier。
// 自动从 embed.Resources 加载指纹并编译正则;指纹加载失败时使用空列表,
// 识别将退化为端口推断模式,不报错。
// log 为 nil 时使用 logger.Default();dialer 可为 nil。
func NewServiceIdentifier(dialer *network.Dialer, log *logger.Hub) *ServiceIdentifier {
	if log == nil {
		log = logger.Default()
	}
	sid := &ServiceIdentifier{
		logger: log,
		dialer: dialer,
	}
	rawFps := embed.Resources.Fingerprints()
	if len(rawFps) == 0 {
		log.Warn("scanner.service_ident", "no fingerprints loaded, fallback to port-based inference only")
	}
	sid.fingerprints = make([]compiledFingerprint, 0, len(rawFps))
	for _, fp := range rawFps {
		cf := compiledFingerprint{original: fp}
		if fp.Regex != "" {
			re, err := regexp.Compile(fp.Regex)
			if err != nil {
				log.Debug("scanner.service_ident",
					fmt.Sprintf("fingerprint %q regex compile failed: %v", fp.Name, err))
			} else {
				cf.regex = re
			}
		}
		sid.fingerprints = append(sid.fingerprints, cf)
	}
	if dialer != nil {
		base := dialer.HTTPClient()
		bc := *base
		bc.Timeout = identTimeout
		sid.httpClient = &bc
	} else {
		sid.httpClient = &http.Client{
			Timeout: identTimeout,
			Transport: &http.Transport{
				DialContext: (&net.Dialer{Timeout: identTimeout}).DialContext,
			},
		}
	}
	return sid
}

// Identify 综合识别 host:port 上的服务,基于指纹库匹配与端口推断。
// protocol 为 "tcp" 或 "udp",决定主动探测方式。
// 任何错误均不 panic,失败时返回基于端口的最佳推测。
func (id *ServiceIdentifier) Identify(host string, port int, protocol string) (*ServiceInfo, error) {
	svc := &ServiceInfo{
		Name:      guessServiceByPort(port),
		Protocol:  protocol,
		Confidence: minConfidence,
	}
	if protocol == "" {
		protocol = "tcp"
		svc.Protocol = "tcp"
	}

	// TCP 服务: 尝试抓取 banner。
	if protocol == "tcp" {
		banner := id.GrabBanner(host, port)
		svc.Banner = banner
		if matched := id.matchFingerprint(banner, port, protocol); matched != nil {
			svc.Name = matched.original.Name
			svc.Protocol = matched.original.Protocol
			svc.Confidence = 0.85
			svc.Version = extractVersion(matched, banner)
			return svc, nil
		}
	}

	// HTTP/HTTPS 端口: 主动发送 GET / 探测。
	if isHTTPPort(port) || strings.EqualFold(svc.Name, "http") || strings.EqualFold(svc.Name, "https") {
		if httpInfo := id.ProbeHTTP(host, port); httpInfo != nil {
			// HTTP 探测覆盖 banner 推测(置信度更高)。
			if httpInfo.Confidence > svc.Confidence {
				return httpInfo, nil
			}
		}
	}
	return svc, nil
}

// GrabBanner 抓取 host:port 的服务 banner。
// 建立 TCP 连接后等待服务主动发送 banner(如 SSH/FTP/SMTP);
// 若服务无主动响应,发送 HTTP HEAD 探针触发响应。
// 任何错误返回空字符串,不 panic。
func (id *ServiceIdentifier) GrabBanner(host string, port int) string {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	var conn net.Conn
	var err error
	if id.dialer != nil {
		conn, err = id.dialer.Dial("tcp", addr)
	} else {
		var d net.Dialer
		d.Timeout = identTimeout
		conn, err = d.Dial("tcp", addr)
	}
	if err != nil {
		if id.logger != nil {
			id.logger.Debug("scanner.service_ident",
				fmt.Sprintf("GrabBanner connect %s failed: %v", addr, err))
		}
		return ""
	}
	defer func() { _ = conn.Close() }()
	// 设置读超时。
	_ = conn.SetReadDeadline(time.Now().Add(identTimeout))
	buf := make([]byte, identBannerMaxBytes)
	n, _ := conn.Read(buf)
	if n <= 0 {
		// 部分服务(如 HTTP)需主动发送请求。
		_ = conn.SetWriteDeadline(time.Now().Add(identTimeout))
		_, _ = conn.Write([]byte("HEAD / HTTP/1.0\r\nUser-Agent: Shadowless-Scanner/1.0\r\n\r\n"))
		_ = conn.SetReadDeadline(time.Now().Add(identTimeout))
		n, _ = conn.Read(buf)
	}
	if n <= 0 {
		return ""
	}
	banner := string(buf[:n])
	// 去除首尾空白与 CR/LF 控制字符。
	banner = strings.TrimRight(strings.TrimLeft(strings.TrimRight(strings.TrimSpace(banner), "\r\n"), " \t"), " \t")
	if len(banner) > identBannerMaxBytes {
		banner = banner[:identBannerMaxBytes]
	}
	return banner
}

// ProbeHTTP 主动向 host:port 发送 HTTP GET / 请求,基于响应识别服务。
// 适用于 80/443/8080 等端口;失败时返回 nil。
func (id *ServiceIdentifier) ProbeHTTP(host string, port int) *ServiceInfo {
	scheme := "http"
	if port == 443 || port == 8443 {
		scheme = "https"
	}
	urlStr := fmt.Sprintf("%s://%s:%d/", scheme, host, port)
	ctx, cancel := context.WithTimeout(context.Background(), identTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Shadowless-Scanner/1.0")
	resp, err := id.httpClient.Do(req)
	if err != nil {
		if id.logger != nil {
			id.logger.Debug("scanner.service_ident",
				fmt.Sprintf("ProbeHTTP %s failed: %v", urlStr, err))
		}
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, identHTTPMaxBytes))
	bodyStr := string(body)
	// 拼接状态行 + 响应头 + 响应体片段用于指纹匹配。
	var headerBuf strings.Builder
	headerBuf.WriteString(resp.Proto)
	headerBuf.WriteByte(' ')
	headerBuf.WriteString(resp.Status)
	headerBuf.WriteString("\r\n")
	for k, vs := range resp.Header {
		for _, v := range vs {
			headerBuf.WriteString(k)
			headerBuf.WriteString(": ")
			headerBuf.WriteString(v)
			headerBuf.WriteString("\r\n")
		}
	}
	headerBuf.WriteString("\r\n")
	headerBuf.WriteString(bodyStr)
	combined := headerBuf.String()

	svc := &ServiceInfo{
		Name:       "HTTP",
		Protocol:   "http",
		Confidence: 0.7,
	}
	if scheme == "https" {
		svc.Name = "HTTPS"
		svc.Protocol = "http"
	}
	// 用指纹库匹配响应。
	if matched := id.matchFingerprint(combined, port, "http"); matched != nil {
		svc.Name = matched.original.Name
		svc.Protocol = matched.original.Protocol
		svc.Confidence = 0.9
		svc.Version = extractVersion(matched, combined)
	}
	// 从 Server 头提取版本。
	if server := resp.Header.Get("Server"); server != "" {
		svc.Version = server
	}
	return svc
}

// matchFingerprint 在数据中查找首个匹配的指纹。
// 同时考虑端口与协议匹配优先;返回 nil 表示无匹配。
func (id *ServiceIdentifier) matchFingerprint(data string, port int, protocol string) *compiledFingerprint {
	if len(data) == 0 || len(id.fingerprints) == 0 {
		return nil
	}
	// 优先匹配端口 + 协议双命中的指纹,其次仅协议命中,最后仅端口命中。
	var portAndProto, protoOnly, portOnly *compiledFingerprint
	for i := range id.fingerprints {
		cf := &id.fingerprints[i]
		if cf.regex == nil {
			continue
		}
		if !cf.regex.MatchString(data) {
			continue
		}
		portMatch := cf.original.Port == 0 || cf.original.Port == port
		protoMatch := cf.original.Protocol == "" || cf.original.Protocol == protocol
		switch {
		case portMatch && protoMatch:
			portAndProto = cf
			return portAndProto
		case protoMatch:
			if protoOnly == nil {
				protoOnly = cf
			}
		case portMatch:
			if portOnly == nil {
				portOnly = cf
			}
		}
	}
	if protoOnly != nil {
		return protoOnly
	}
	return portOnly
}

// extractVersion 从匹配的数据中尝试提取版本号。
// 当前实现: 查找 "version/x.y.z" 或 "Server: x.y.z" 等模式;失败返回空字符串。
func extractVersion(fp *compiledFingerprint, data string) string {
	if fp == nil || data == "" {
		return ""
	}
	// 简化: 查找形如 version/1.2.3 或 v1.2.3 的子串。
	re := regexp.MustCompile(`(?i)(?:version|v)[/]?\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
	if m := re.FindStringSubmatch(data); len(m) >= 2 {
		return m[1]
	}
	return ""
}

// isHTTPPort 判断端口是否为常见 HTTP/HTTPS 端口。
func isHTTPPort(port int) bool {
	switch port {
	case 80, 443, 8080, 8443, 8000, 8008, 8888, 9000, 9090, 3000, 5000:
		return true
	}
	return false
}
