// Package brute 暴力破解模块。
//
// ssh_brute.go SSH 弱口令爆破：使用协程池并发尝试用户名/密码组合。
package brute

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"gosm/lib/core"
	"gosm/lib/utils"

	"golang.org/x/crypto/ssh"
)

// SSHBruteResult SSH 爆破结果
type SSHBruteResult struct {
	Host     string
	Port     int
	Username string
	Password string
	Success  bool
	Banner   string
	Error    string
}

// SSHBruter SSH 爆破器
type SSHBruter struct {
	concurrency int
	timeout     time.Duration
	logger      *core.MemoryLogger
}

// NewSSHBruter 创建 SSH 爆破器
func NewSSHBruter(concurrency int, timeout time.Duration, logger *core.MemoryLogger) *SSHBruter {
	if concurrency <= 0 {
		concurrency = 10
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &SSHBruter{
		concurrency: concurrency,
		timeout:     timeout,
		logger:      logger,
	}
}

// Brute 对目标主机执行 SSH 爆破
// users/passwords 为字典切片；找到首个成功凭据后立即返回
func (b *SSHBruter) Brute(host string, port int, users, passwords []string) ([]SSHBruteResult, error) {
	if port == 0 {
		port = 22
	}
	addr := fmt.Sprintf("%s:%d", host, port)
	var (
		results   []SSHBruteResult
		resultsMu sync.Mutex
		wg        sync.WaitGroup
	)
	// 任务队列
	type task struct {
		user string
		pwd  string
	}
	tasks := make(chan task, b.concurrency)
	stop := make(chan struct{})

	// 启动 worker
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
				res := b.trySSH(addr, t.user, t.pwd)
				resultsMu.Lock()
				results = append(results, res)
				resultsMu.Unlock()
				if res.Success {
					if b.logger != nil {
						b.logger.Infof("SSH brute success: %s %s/%s", addr, t.user, t.pwd)
					}
					close(stop)
					return
				}
			}
		}()
	}

	// 投递任务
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

// trySSH 尝试单次 SSH 登录
func (b *SSHBruter) trySSH(addr, user, pwd string) SSHBruteResult {
	config := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password(pwd)},
		Timeout:         b.timeout,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}
	client, err := ssh.Dial("tcp", addr, config)
	if err != nil {
		return SSHBruteResult{
			Username: user,
			Password: pwd,
			Success:  false,
			Error:    err.Error(),
		}
	}
	defer client.Close()
	// 获取 SSH 会话以采集 banner
	session, err := client.NewSession()
	if err != nil {
		return SSHBruteResult{
			Username: user,
			Password: pwd,
			Success:  true,
			Error:    err.Error(),
		}
	}
	defer session.Close()
	banner := ""
	if out, err := session.Output("uname -a"); err == nil {
		banner = strings.TrimSpace(string(out))
	}
	return SSHBruteResult{
		Username: user,
		Password: pwd,
		Success:  true,
		Banner:   banner,
	}
}

// ToVulnerability 将爆破成功结果转为漏洞
func (r *SSHBruteResult) ToVulnerability() *core.Vulnerability {
	if !r.Success {
		return nil
	}
	return &core.Vulnerability{
		Name:        "SSH 弱口令",
		Severity:    "high",
		Category:    "WeakCredential",
		Target:      fmt.Sprintf("%s:%d", r.Host, r.Port),
		Evidence:    fmt.Sprintf("user=%s password=%s", r.Username, r.Password),
		Description: fmt.Sprintf("SSH 服务 %s:%d 接受弱口令 %s/%s，可被远程登录", r.Host, r.Port, r.Username, r.Password),
		Remediation: "使用强密码（≥12 位含大小写数字符号）；启用公钥认证并禁用密码登录；限制 SSH 仅内网访问；部署 fail2ban。",
		References:  []string{"https://owasp.org/www-community/attacks/Brute_force_attack"},
		Discovered:  time.Now().Unix(),
	}
}

// LoadDefaultDict 加载默认用户名/密码字典（从内嵌资源）
func LoadDefaultDict() (users, passwords []string, err error) {
	res := utils.GetResources()
	if res == nil {
		return nil, nil, fmt.Errorf("resources not loaded")
	}
	users = res.DefaultUsers
	passwords = res.DefaultPasswords
	if len(users) == 0 {
		users = []string{"root", "admin", "ubuntu", "centos", "debian"}
	}
	if len(passwords) == 0 {
		passwords = []string{"123456", "password", "root", "admin", "toor"}
	}
	return users, passwords, nil
}
