// Package discovery: service_fingerprint.go 服务指纹识别。
// 通过 banner 抓取和正则匹配识别服务与版本。
package discovery

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"sync"
	"time"
)

// ServiceInfo 服务指纹信息
type ServiceInfo struct {
	IP       string
	Port     int
	Name     string   // 服务名
	Version  string   // 版本
	Product  string   // 产品名
	Banner   string   // 原始 banner
	Extra    []string // 额外信息
}

// ServiceSignature 服务签名
type ServiceSignature struct {
	Name    string
	Pattern string // 正则
	VersionGroup int // 版本捕获组
}

// CommonServiceSignatures 常见服务签名库
var CommonServiceSignatures = []ServiceSignature{
	{"SSH", `SSH-2\.0-OpenSSH_(\d+\.\d+)`, 1},
	{"SSH", `SSH-2\.0-libssh2_(\d+\.\d+)`, 1},
	{"FTP", `vsFTPd (\d+\.\d+\.\d+)`, 1},
	{"FTP", `ProFTPD (\d+\.\d+[a-z]?)`, 1},
	{"FTP", `FileZilla Server`, 0},
	{"SMTP", `Postfix`, 0},
	{"SMTP", `Sendmail (\d+\.\d+\.\d+)`, 1},
	{"SMTP", `Exim (\d+\.\d+)`, 1},
	{"HTTP", `Apache/(\d+\.\d+\.\d+)`, 1},
	{"HTTP", `nginx/(\d+\.\d+\.\d+)`, 1},
	{"HTTP", `Microsoft-IIS/(\d+\.\d+)`, 1},
	{"HTTP", `Apache-Coyote/(\d+\.\d+)`, 1},
	{"MySQL", `(\d+\.\d+\.\d+)-MariaDB`, 1},
	{"MySQL", `(\d+\.\d+\.\d+)-MySQL`, 1},
	{"PostgreSQL", `PostgreSQL (\d+\.\d+\.\d+)`, 1},
	{"Redis", `redis_version:(\d+\.\d+\.\d+)`, 1},
	{"Redis", `\+(\w+)\r\n`, 0},
	{"Memcached", `STAT pid \d+`, 0},
	{"MongoDB", `version.: .(\d+\.\d+\.\d+).`, 1},
	{"RDP", `\x03\x00\x00`, 0},
	{"VNC", `RFB (\d+\.\d+)`, 1},
	{"SMB", `\x00\x00\x00.\xffSMB`, 0},
	{"Telnet", `\xff\xfb`, 0},
	{"Elasticsearch", `cluster_name`, 0},
	{"Docker", `Docker`, 0},
}

// compiledSignatures 编译后的签名
var compiledSignatures []compiledSig

type compiledSig struct {
	sig         ServiceSignature
	re          *regexp.Regexp
}

func init() {
	for _, sig := range CommonServiceSignatures {
		re, err := regexp.Compile(sig.Pattern)
		if err == nil {
			compiledSignatures = append(compiledSignatures, compiledSig{sig: sig, re: re})
		}
	}
}

// FingerprintService 抓取 banner 并识别服务
func FingerprintService(ip string, port int, timeout time.Duration) *ServiceInfo {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	info := &ServiceInfo{
		IP:   ip,
		Port: port,
	}

	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		info.Name = guessService(port, "")
		return info
	}
	defer conn.Close()

	// 设置读取超时
	_ = conn.SetReadDeadline(time.Now().Add(timeout))

	// 尝试读取欢迎 banner
	buf := make([]byte, 4096)
	n, _ := conn.Read(buf)
	if n == 0 {
		// 服务需要先发送数据，发个 HTTP 请求
		_, _ = conn.Write([]byte("GET / HTTP/1.0\r\nHost: " + ip + "\r\n\r\n"))
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		n, _ = conn.Read(buf)
	}
	info.Banner = string(buf[:n])

	// 匹配签名
	for _, cs := range compiledSignatures {
		match := cs.re.FindStringSubmatch(info.Banner)
		if match != nil {
			info.Name = cs.sig.Name
			if cs.sig.VersionGroup > 0 && len(match) > cs.sig.VersionGroup {
				info.Version = match[cs.sig.VersionGroup]
			}
			info.Product = cs.sig.Name
			return info
		}
	}

	// 回退到端口猜测
	info.Name = guessService(port, info.Banner)
	return info
}

// FingerprintBatch 批量服务指纹识别
func FingerprintBatch(ctx context.Context, targets []struct{ IP string; Port int }, timeout time.Duration, concurrency int) []*ServiceInfo {
	if concurrency <= 0 {
		concurrency = 20
	}
	results := make([]*ServiceInfo, len(targets))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for i, t := range targets {
		select {
		case <-ctx.Done():
			break
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(idx int, ip string, port int) {
			defer wg.Done()
			defer func() { <-sem }()
			results[idx] = FingerprintService(ip, port, timeout)
		}(i, t.IP, t.Port)
	}
	wg.Wait()
	return results
}

// MatchBanner 用自定义正则匹配 banner
func MatchBanner(banner, pattern string) (string, bool) {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return "", false
	}
	match := re.FindStringSubmatch(banner)
	if match == nil {
		return "", false
	}
	if len(match) > 1 {
		return match[1], true
	}
	return match[0], true
}

// String 返回服务信息字符串表示
func (s *ServiceInfo) String() string {
	if s.Version != "" {
		return fmt.Sprintf("%s/%s", s.Name, s.Version)
	}
	return s.Name
}
