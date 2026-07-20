// Package brute: rdp_brute.go RDP 弱口令爆破。
// 通过 net 包发送 RDP X.224 Connection Request 探测服务可达性。
// 完整 NLA/CredSSP 登录复杂，本实现仅做基础协议探测。
package brute

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"time"

	"gosm/lib/core"
)

// RDPBruteResult RDP 爆破结果
type RDPBruteResult struct {
	Host     string
	Port     int
	Username string
	Password string
	Success  bool
	Protocol string
	Error    string
}

// RDPBruter RDP 爆破器
type RDPBruter struct {
	concurrency int
	timeout     time.Duration
	logger      *core.MemoryLogger
}

// NewRDPBruter 创建 RDP 爆破器
func NewRDPBruter(concurrency int, timeout time.Duration, logger *core.MemoryLogger) *RDPBruter {
	if concurrency <= 0 {
		concurrency = 5
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &RDPBruter{
		concurrency: concurrency,
		timeout:     timeout,
		logger:      logger,
	}
}

// Brute 对目标主机执行 RDP 爆破
func (b *RDPBruter) Brute(host string, port int, users, passwords []string) ([]RDPBruteResult, error) {
	if port == 0 {
		port = 3389
	}
	addr := fmt.Sprintf("%s:%d", host, port)
	var (
		results   []RDPBruteResult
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
				res := b.tryRDP(addr, t.user, t.pwd)
				resultsMu.Lock()
				results = append(results, res)
				resultsMu.Unlock()
				if res.Success {
					if b.logger != nil {
						b.logger.Infof("RDP brute success: %s %s/%s", addr, t.user, t.pwd)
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

// tryRDP 尝试单次 RDP 探测
// 简化实现：发送 X.224 Connection Request，检查服务是否响应
// 完整 RDP 登录需实现 NLA/CredSSP/CredSSP+NTLM/Kerberos
func (b *RDPBruter) tryRDP(addr, user, pwd string) RDPBruteResult {
	conn, err := net.DialTimeout("tcp", addr, b.timeout)
	if err != nil {
		return RDPBruteResult{Username: user, Password: pwd, Error: err.Error()}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(b.timeout))

	// 构造 X.224 Class 0 Connection Request
	// TPKT Header (4 bytes) + X.224 CR
	tpkt := make([]byte, 4)
	binary.BigEndian.PutUint16(tpkt[0:2], 3) // version 3
	// 长度后续填充
	x224 := []byte{
		0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 header: len=8, CR code=0xE0
		0xE0,                                   // Connection Request
		0x00, 0x00,                             // dst-ref
		0x00, 0x00,                             // src-ref
		0x00,                                   // class 0
		// Cookie: mstshash=test
	}
	cookie := []byte("Cookie: mstshash=" + user + "\r\n")
	// RDP Negotiation Request (TYPE_RDP_NEG_REQ)
	negReq := []byte{
		0x01,             // Type: RDP_NEG_REQ
		0x00,             // Flags
		0x08, 0x00,       // Length: 8
		0x00, 0x00, 0x00, 0x00, // Requested protocols: Standard RDP Security
	}

	pkt := append(x224, cookie...)
	pkt = append(pkt, negReq...)

	// TPKT 总长度
	totalLen := len(pkt) + 4
	binary.BigEndian.PutUint16(tpkt[2:4], uint16(totalLen))
	pkt = append(tpkt, pkt...)

	if _, err := conn.Write(pkt); err != nil {
		return RDPBruteResult{Username: user, Password: pwd, Error: "write: " + err.Error()}
	}

	resp := make([]byte, 32)
	n, err := conn.Read(resp)
	if err != nil || n < 4 {
		return RDPBruteResult{Username: user, Password: pwd, Error: "read failed"}
	}
	// 检查 TPKT 响应
	if resp[0] == 0x03 {
		// RDP 服务响应，但完整登录需 NLA/CredSSP
		return RDPBruteResult{
			Username: user,
			Password: pwd,
			Success:  false,
			Protocol: "RDP",
			Error:    "RDP service detected; NLA/CredSSP auth not implemented",
		}
	}
	return RDPBruteResult{Username: user, Password: pwd, Error: "no RDP response"}
}

// ToVulnerability 将爆破成功结果转为漏洞
func (r *RDPBruteResult) ToVulnerability() *core.Vulnerability {
	if !r.Success {
		return nil
	}
	return &core.Vulnerability{
		Name:        "RDP 弱口令",
		Severity:    "critical",
		Category:    "WeakCredential",
		Target:      fmt.Sprintf("%s:%d", r.Host, r.Port),
		Evidence:    fmt.Sprintf("user=%s password=%s protocol=%s", r.Username, r.Password, r.Protocol),
		Description: fmt.Sprintf("RDP 服务 %s:%d 接受弱口令 %s/%s，可被远程桌面登录", r.Host, r.Port, r.Username, r.Password),
		Remediation: "启用 NLA；使用强密码；限制 3389 端口仅跳板机访问；启用账户锁定策略。",
		References:  []string{"https://owasp.org/www-community/attacks/Brute_force_attack"},
		Discovered:  time.Now().Unix(),
	}
}
