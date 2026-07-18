// Package brute 实现 GOSM 暴力破解模块。
//
// ftp_brute.go 实现 FTP 服务爆破。
package brute

import (
	"context"
	"time"
)

// FTPBruter FTP 服务爆破器，实现 Bruter 接口。
type FTPBruter struct {
	// Target 目标主机 IP 或域名。
	Target string
	// Port FTP 端口（默认 21）。
	Port int
	// Credentials 待尝试的凭据列表。
	Credentials []Credential
	// UsernameDict 用户名字典。
	UsernameDict []string
	// PasswordDict 密码字典。
	PasswordDict []string
	// Timeout 单次登录尝试超时。
	Timeout time.Duration
	// Concurrency 并发尝试数。
	Concurrency int
	// AnonymousCheck 是否先测试匿名登录（anonymous/任意邮箱）。
	AnonymousCheck bool
	// ctx 用于取消与超时控制。
	ctx context.Context
}

// NewFTPBruter 创建 FTP 爆破器实例。
func NewFTPBruter(target string, port int) *FTPBruter {
	// TODO: 初始化 FTPBruter，设置默认 Port/Timeout/Concurrency
	if port == 0 {
		port = 21
	}
	return &FTPBruter{
		Target:         target,
		Port:          port,
		Timeout:        5 * time.Second,
		Concurrency:    10,
		AnonymousCheck: true,
		ctx:            context.Background(),
	}
}

// Name 返回爆破器名称 "ftp_brute"。
func (b *FTPBruter) Name() string { return "ftp_brute" }

// Brute 执行 FTP 暴力破解，返回结果。
// 实现 brute.Bruter 接口。
func (b *FTPBruter) Brute(ctx context.Context) (BruteResult, error) {
	// TODO: 若 AnonymousCheck 则先尝试匿名登录
	// TODO: 笛卡尔积展开字典生成 Credentials
	// TODO: 使用 ants 协程池并发调用 tryFTPLogin
	_ = ctx
	return BruteResult{Service: "ftp", Target: b.Target}, nil
}

// tryFTPLogin 尝试一次 FTP 登录。
func (b *FTPBruter) tryFTPLogin(cred Credential) (bool, error) {
	// TODO: net.DialTimeout 建立 TCP 连接
	// TODO: 调用 ftp USER / PASS 命令完成登录
	// TODO: 检查响应码（230 表示登录成功）
	_ = cred
	return false, nil
}

// tryAnonymous 尝试匿名登录（USER anonymous, PASS 任意邮箱）。
func (b *FTPBruter) tryAnonymous() (bool, error) {
	// TODO: 使用 USER anonymous + PASS gosm@scanner.local 尝试登录
	// TODO: 部分服务器允许任意密码，部分要求邮箱格式
	return false, nil
}

// WithContext 注入 context 用于取消与超时控制。
func (b *FTPBruter) WithContext(ctx context.Context) *FTPBruter {
	// TODO: 替换内部 ctx 并返回 b
	if ctx == nil {
		return b
	}
	b.ctx = ctx
	return b
}

