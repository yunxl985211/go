// Package brute: smb_brute.go SMB 弱口令爆破。
// 通过 net 包发送 SMB 协议握手包实现纯协议层爆破。
// 注意：完整 SMB 协议复杂，本实现仅做基础 SMB1 Negotiate + Session Setup 探测。
package brute

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"time"

	"gosm/lib/core"
)

// SMBBruteResult SMB 爆破结果
type SMBBruteResult struct {
	Host     string
	Port     int
	Username string
	Password string
	Success  bool
	OS       string
	Error    string
}

// SMBBruter SMB 爆破器
type SMBBruter struct {
	concurrency int
	timeout     time.Duration
	logger      *core.MemoryLogger
}

// NewSMBBruter 创建 SMB 爆破器
func NewSMBBruter(concurrency int, timeout time.Duration, logger *core.MemoryLogger) *SMBBruter {
	if concurrency <= 0 {
		concurrency = 5
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &SMBBruter{
		concurrency: concurrency,
		timeout:     timeout,
		logger:      logger,
	}
}

// Brute 对目标主机执行 SMB 爆破
func (b *SMBBruter) Brute(host string, port int, users, passwords []string) ([]SMBBruteResult, error) {
	if port == 0 {
		port = 445
	}
	addr := fmt.Sprintf("%s:%d", host, port)
	var (
		results   []SMBBruteResult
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
				res := b.trySMB(addr, t.user, t.pwd)
				resultsMu.Lock()
				results = append(results, res)
				resultsMu.Unlock()
				if res.Success {
					if b.logger != nil {
						b.logger.Infof("SMB brute success: %s %s/%s", addr, t.user, t.pwd)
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

// trySMB 尝试单次 SMB 登录
// 简化实现：仅检测 SMB 端口可达性与基础协议响应
// 完整 SMB 登录需实现 NTLM/SPNEGO，此处仅做连接探测与基础协商
func (b *SMBBruter) trySMB(addr, user, pwd string) SMBBruteResult {
	conn, err := net.DialTimeout("tcp", addr, b.timeout)
	if err != nil {
		return SMBBruteResult{Username: user, Password: pwd, Error: err.Error()}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(b.timeout))

	// 构造 SMB1 Negotiate Request
	// SMB Header (32 bytes) + Negotiate Request
	header := make([]byte, 32)
	header[0] = 0xFF // protocol identifier
	header[1] = 'S'
	header[2] = 'M'
	header[3] = 'B'
	// Command: Negotiate (0x72)
	header[4] = 0x72
	// Status: 0
	// Flags: 0x18 (case sensitive + canonicalized)
	header[9] = 0x18
	// Flags2: 0xC843 (NT STATUS + UNICODE + EXT SEC)
	binary.LittleEndian.PutUint16(header[10:12], 0xC843)
	// PID/UID/TID/MID: 0
	// 后续 Negotiate 协议字节
	negData := []byte{0x00, 0x00, 0x00, 0x01} // word count + byte count
	// PC_NETWORK_PROGRAM_1.0
	dialect := []byte("\x02PC NETWORK PROGRAM 1.0\x00")
	negData = append(negData, dialect...)

	pkt := append(header, negData...)
	if _, err := conn.Write(pkt); err != nil {
		return SMBBruteResult{Username: user, Password: pwd, Error: "write: " + err.Error()}
	}

	resp := make([]byte, 64)
	n, err := conn.Read(resp)
	if err != nil || n < 4 {
		return SMBBruteResult{Username: user, Password: pwd, Error: "read response failed"}
	}
	// 检查 SMB 响应标记
	if resp[0] == 0xFF && resp[1] == 'S' && resp[2] == 'M' && resp[3] == 'B' {
		// SMB 服务可达，但完整登录需 NTLM 协商（此处标记为检测到服务）
		// 真实登录测试需实现 NTLM Challenge/Response
		return SMBBruteResult{
			Username: user,
			Password: pwd,
			Success:  false,
			Error:    "SMB service detected; NTLM auth not implemented in minimal probe",
		}
	}
	return SMBBruteResult{Username: user, Password: pwd, Error: "no SMB response"}
}

// ToVulnerability 将爆破成功结果转为漏洞
func (r *SMBBruteResult) ToVulnerability() *core.Vulnerability {
	if !r.Success {
		return nil
	}
	return &core.Vulnerability{
		Name:        "SMB 弱口令",
		Severity:    "high",
		Category:    "WeakCredential",
		Target:      fmt.Sprintf("%s:%d", r.Host, r.Port),
		Evidence:    fmt.Sprintf("user=%s password=%s os=%s", r.Username, r.Password, r.OS),
		Description: fmt.Sprintf("SMB 服务 %s:%d 接受弱口令 %s/%s，可被远程访问共享文件", r.Host, r.Port, r.Username, r.Password),
		Remediation: "禁用 SMBv1；使用强密码；启用 SMB 签名；限制 445 端口仅内网访问。",
		References:  []string{"https://owasp.org/www-community/attacks/Brute_force_attack"},
		Discovered:  time.Now().Unix(),
	}
}
