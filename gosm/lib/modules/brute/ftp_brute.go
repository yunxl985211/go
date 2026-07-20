// Package brute: ftp_brute.go FTP 弱口令爆破。
// 通过 net 包发送 USER/PASS 命令实现纯协议层爆破，无第三方依赖。
package brute

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"gosm/lib/core"
)

// FTPBruteResult FTP 爆破结果
type FTPBruteResult struct {
	Host     string
	Port     int
	Username string
	Password string
	Success  bool
	Banner   string
	Error    string
}

// FTPBruter FTP 爆破器
type FTPBruter struct {
	concurrency int
	timeout     time.Duration
	logger      *core.MemoryLogger
}

// NewFTPBruter 创建 FTP 爆破器
func NewFTPBruter(concurrency int, timeout time.Duration, logger *core.MemoryLogger) *FTPBruter {
	if concurrency <= 0 {
		concurrency = 10
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &FTPBruter{
		concurrency: concurrency,
		timeout:     timeout,
		logger:      logger,
	}
}

// Brute 对目标主机执行 FTP 爆破
func (b *FTPBruter) Brute(host string, port int, users, passwords []string) ([]FTPBruteResult, error) {
	if port == 0 {
		port = 21
	}
	addr := fmt.Sprintf("%s:%d", host, port)
	var (
		results   []FTPBruteResult
		resultsMu sync.Mutex
		wg        sync.WaitGroup
	)
	type task struct {
		user string
		pwd  string
	}
	tasks := make(chan task, b.concurrency)
	stop := make(chan struct{})

	for i := 0; i < b.concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range tasks {
				select {
				case <-stop:
					return
				default:
				}
				res := b.tryFTP(addr, t.user, t.pwd)
				resultsMu.Lock()
				results = append(results, res)
				resultsMu.Unlock()
				if res.Success {
					if b.logger != nil {
						b.logger.Infof("FTP brute success: %s %s/%s", addr, t.user, t.pwd)
					}
					close(stop)
					return
				}
			}
		}()
	}

	go func() {
		for _, u := range users {
			for _, p := range passwords {
				select {
				case <-stop:
					close(tasks)
					return
				case tasks <- task{user: u, pwd: p}:
				}
			}
		}
		close(tasks)
	}()

	wg.Wait()
	return results, nil
}

// tryFTP 尝试单次 FTP 登录
func (b *FTPBruter) tryFTP(addr, user, pwd string) FTPBruteResult {
	conn, err := net.DialTimeout("tcp", addr, b.timeout)
	if err != nil {
		return FTPBruteResult{Username: user, Password: pwd, Error: err.Error()}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(b.timeout))

	reader := bufio.NewReader(conn)
	// 读取 banner
	banner, err := reader.ReadString('\n')
	if err != nil {
		return FTPBruteResult{Username: user, Password: pwd, Error: "read banner: " + err.Error()}
	}
	banner = strings.TrimSpace(banner)
	if !strings.HasPrefix(banner, "220") {
		return FTPBruteResult{Username: user, Password: pwd, Banner: banner, Error: "unexpected banner"}
	}

	// 发送 USER
	if _, err := fmt.Fprintf(conn, "USER %s\r\n", user); err != nil {
		return FTPBruteResult{Username: user, Password: pwd, Banner: banner, Error: err.Error()}
	}
	userResp, err := reader.ReadString('\n')
	if err != nil {
		return FTPBruteResult{Username: user, Password: pwd, Banner: banner, Error: err.Error()}
	}
	userResp = strings.TrimSpace(userResp)
	// 331 表示需要密码
	if !strings.HasPrefix(userResp, "331") {
		// 部分服务器直接返回 230 表示无密码登录成功
		if strings.HasPrefix(userResp, "230") {
			return FTPBruteResult{Username: user, Password: pwd, Success: true, Banner: banner}
		}
		return FTPBruteResult{Username: user, Password: pwd, Banner: banner, Error: "USER: " + userResp}
	}

	// 发送 PASS
	if _, err := fmt.Fprintf(conn, "PASS %s\r\n", pwd); err != nil {
		return FTPBruteResult{Username: user, Password: pwd, Banner: banner, Error: err.Error()}
	}
	passResp, err := reader.ReadString('\n')
	if err != nil {
		return FTPBruteResult{Username: user, Password: pwd, Banner: banner, Error: err.Error()}
	}
	passResp = strings.TrimSpace(passResp)
	// 230 表示登录成功
	if strings.HasPrefix(passResp, "230") {
		return FTPBruteResult{Username: user, Password: pwd, Success: true, Banner: banner}
	}
	return FTPBruteResult{Username: user, Password: pwd, Banner: banner, Error: "PASS: " + passResp}
}

// ToVulnerability 将爆破成功结果转为漏洞
func (r *FTPBruteResult) ToVulnerability() *core.Vulnerability {
	if !r.Success {
		return nil
	}
	return &core.Vulnerability{
		Name:        "FTP 弱口令",
		Severity:    "high",
		Category:    "WeakCredential",
		Target:      fmt.Sprintf("%s:%d", r.Host, r.Port),
		Evidence:    fmt.Sprintf("user=%s password=%s banner=%s", r.Username, r.Password, r.Banner),
		Description: fmt.Sprintf("FTP 服务 %s:%d 接受弱口令 %s/%s，可被远程登录与文件读写", r.Host, r.Port, r.Username, r.Password),
		Remediation: "禁用匿名登录；使用强密码；限制 FTP 仅内网；优先使用 SFTP/FTPS。",
		References:  []string{"https://owasp.org/www-community/attacks/Brute_force_attack"},
		Discovered:  time.Now().Unix(),
	}
}
