// Package database 实现 GOSM 数据库安全检测模块。
//
// mssql_check.go 实现 SQL Server 安全检测：弱口令、未授权访问、版本漏洞、配置风险。
package database

import (
	"context"
	"time"
)

// MSSQLChecker SQL Server 安全检测器，实现 DBChecker 接口。
type MSSQLChecker struct {
	// Target 目标主机 IP 或域名。
	Target string
	// Port SQL Server 端口（默认 1433）。
	Port int
	// Username 登录用户名（如 sa）。
	Username string
	// Password 登录密码。
	Password string
	// WeakPassDict 弱口令字典。
	WeakPassDict []string
	// CheckXPShell 是否检查危险的 xp_cmdshell 扩展存储过程。
	CheckXPShell bool
	// Timeout 单次检测超时。
	Timeout time.Duration
	// ctx 用于取消与超时控制。
	ctx context.Context
}

// NewMSSQLChecker 创建 SQL Server 检测器实例。
func NewMSSQLChecker(target string, port int) *MSSQLChecker {
	// TODO: 初始化 MSSQLChecker，设置默认 Port/Timeout
	if port == 0 {
		port = 1433
	}
	return &MSSQLChecker{
		Target:       target,
		Port:         port,
		CheckXPShell: true,
		Timeout:      5 * time.Second,
		ctx:          context.Background(),
	}
}

// Name 返回检测器名称 "mssql_check"。
func (c *MSSQLChecker) Name() string { return "mssql_check" }

// Check 执行 SQL Server 安全检测，返回检查项列表。
// 实现 database.DBChecker 接口。
func (c *MSSQLChecker) Check(ctx context.Context) ([]DBCheckItem, error) {
	// TODO: 调用 checkAuth / checkConfig / checkVersion / checkXPShell
	_ = ctx
	return nil, nil
}

// checkAuth 检测弱口令（sa/sa、sa/123456 等典型组合）。
func (c *MSSQLChecker) checkAuth() ([]DBCheckItem, error) {
	// TODO: 使用 TDS 协议登录
	// TODO: 遍历弱口令字典尝试 sa 账号
	return nil, nil
}

// checkConfig 检测配置风险（身份验证模式、SQL Server Agent 等）。
func (c *MSSQLChecker) checkConfig() ([]DBCheckItem, error) {
	// TODO: 查询 SERVERPROPERTY('IsIntegratedSecurityOnly')
	// TODO: 检查身份验证模式（混合模式 vs Windows 认证）
	return nil, nil
}

// checkVersion 检测 SQL Server 版本漏洞。
func (c *MSSQLChecker) checkVersion() ([]DBCheckItem, error) {
	// TODO: SELECT @@VERSION 获取版本
	// TODO: 比对 CVE 库
	return nil, nil
}

// checkXPShell 检测 xp_cmdshell 是否启用（高危 RCE 风险）。
func (c *MSSQLChecker) checkXPShell() ([]DBCheckItem, error) {
	// TODO: EXEC sp_configure 'xp_cmdshell' 查询状态
	// TODO: 若启用则记录为高危项
	return nil, nil
}

// WithContext 注入 context 用于取消与超时控制。
func (c *MSSQLChecker) WithContext(ctx context.Context) *MSSQLChecker {
	// TODO: 替换内部 ctx 并返回 c
	if ctx == nil {
		return c
	}
	c.ctx = ctx
	return c
}

