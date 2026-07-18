// Package brute 实现 GOSM 暴力破解模块。
//
// ssh_brute.go 实现 SSH 服务爆破，并定义本包统一的 Bruter 接口与共享类型。
package brute

import (
	"context"
	"time"
)

// BruteResult 表示一次爆破尝试的结果。
type BruteResult struct {
	// Service 命中的服务类型（ssh/ftp/smb/rdp/web）。
	Service string
	// Target 目标主机:端口。
	Target string
	// Username 命中的用户名（成功时填充）。
	Username string
	// Password 命中的密码（成功时填充）。
	Password string
	// Success 是否爆破成功。
	Success bool
	// Elapsed 爆破总耗时。
	Elapsed time.Duration
	// TriedCount 尝试的账号密码对数。
	TriedCount int
	// Error 爆破过程中的错误（如连接失败）。
	Error error
}

// Credential 表示一组用户名/密码凭据对。
type Credential struct {
	// Username 用户名。
	Username string
	// Password 密码。
	Password string
}

// Bruter 是暴力破解器的统一接口。
// 本包所有具体服务爆破器（SSH/FTP/SMB/RDP/Web）均实现该接口。
type Bruter interface {
	// Brute 执行暴力破解，返回结果。
	Brute(ctx context.Context) (BruteResult, error)
	// Name 返回爆破器名称。
	Name() string
}

// SSHBruter SSH 服务爆破器，实现 Bruter 接口。
type SSHBruter struct {
	// Target 目标主机 IP 或域名。
	Target string
	// Port SSH 端口（默认 22）。
	Port int
	// Credentials 待尝试的凭据列表。
	Credentials []Credential
	// UsernameDict 用户名字典（与 PasswordDict 笛卡尔积组合）。
	UsernameDict []string
	// PasswordDict 密码字典。
	PasswordDict []string
	// Timeout 单次登录尝试超时。
	Timeout time.Duration
	// Concurrency 并发尝试数。
	Concurrency int
	// MaxRetries 单次登录失败后的重试次数（处理网络抖动）。
	MaxRetries int
	// ctx 用于取消与超时控制。
	ctx context.Context
}

// NewSSHBruter 创建 SSH 爆破器实例。
func NewSSHBruter(target string, port int) *SSHBruter {
	// TODO: 初始化 SSHBruter，设置默认 Port/Timeout/Concurrency
	if port == 0 {
		port = 22
	}
	return &SSHBruter{
		Target:      target,
		Port:        port,
		Timeout:     5 * time.Second,
		Concurrency: 10,
		MaxRetries:  1,
		ctx:         context.Background(),
	}
}

// Name 返回爆破器名称 "ssh_brute"。
func (b *SSHBruter) Name() string { return "ssh_brute" }

// Brute 执行 SSH 暴力破解，返回结果。
// 实现 brute.Bruter 接口。
func (b *SSHBruter) Brute(ctx context.Context) (BruteResult, error) {
	// TODO: 笛卡尔积展开 UsernameDict × PasswordDict 生成 Credentials
	// TODO: 使用 ants 协程池并发调用 trySSHLogin
	// TODO: 命中后立即取消其他任务并返回结果
	_ = ctx
	return BruteResult{Service: "ssh", Target: b.Target}, nil
}

// trySSHLogin 尝试一次 SSH 登录。
func (b *SSHBruter) trySSHLogin(cred Credential) (bool, error) {
	// TODO: 调用 golang.org/x/crypto/ssh 建立 SSH 客户端连接
	// TODO: 根据 MaxRetries 重试网络错误
	// TODO: 区分认证失败（密码错误）与连接错误
	_ = cred
	return false, nil
}

// WithCredentials 设置凭据列表（替代字典）。
func (b *SSHBruter) WithCredentials(creds []Credential) *SSHBruter {
	// TODO: 替换 b.Credentials
	b.Credentials = creds
	return b
}

// WithContext 注入 context 用于取消与超时控制。
func (b *SSHBruter) WithContext(ctx context.Context) *SSHBruter {
	// TODO: 替换内部 ctx 并返回 b
	if ctx == nil {
		return b
	}
	b.ctx = ctx
	return b
}

