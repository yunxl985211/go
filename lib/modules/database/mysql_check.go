// Package database 实现 GOSM 数据库安全检测模块。
//
// mysql_check.go 实现 MySQL 安全检测：弱口令、未授权访问、版本漏洞、配置风险。
// 同时定义本包统一的 DBChecker 接口与共享类型。
package database

import (
	"context"
	"time"
)

// DBCheckSeverity 表示数据库安全检查项的严重程度。
type DBCheckSeverity int

const (
	// DBSeverityInfo 表示信息级。
	DBSeverityInfo DBCheckSeverity = iota
	// DBSeverityLow 表示低危。
	DBSeverityLow
	// DBSeverityMedium 表示中危。
	DBSeverityMedium
	// DBSeverityHigh 表示高危。
	DBSeverityHigh
	// DBSeverityCritical 表示严重。
	DBSeverityCritical
)

// DBCheckItem 表示单个数据库安全检查项与结果。
type DBCheckItem struct {
	// ID 检查项编号。
	ID string
	// Category 检查分类（auth/config/version/permission）。
	Category string
	// Severity 严重程度。
	Severity DBCheckSeverity
	// Title 检查项标题。
	Title string
	// Description 详细描述与风险说明。
	Description string
	// Remedy 修复建议。
	Remedy string
	// Passed 是否通过检查。
	Passed bool
	// Evidence 检查证据（SQL 查询结果、配置值等）。
	Evidence string
}

// DBChecker 是数据库安全检测器的统一接口。
// 本包所有具体数据库检测器（MySQL/MSSQL/Redis）均实现该接口。
type DBChecker interface {
	// Check 执行数据库安全检测，返回检查项列表。
	Check(ctx context.Context) ([]DBCheckItem, error)
	// Name 返回检测器名称。
	Name() string
}

// MySQLChecker MySQL 安全检测器，实现 DBChecker 接口。
type MySQLChecker struct {
	// Target 目标主机 IP 或域名。
	Target string
	// Port MySQL 端口（默认 3306）。
	Port int
	// Username 登录用户名（用于版本检测与配置查询）。
	Username string
	// Password 登录密码。
	Password string
	// AnonymousTry 是否先尝试匿名/空口令登录。
	AnonymousTry bool
	// WeakPassDict 弱口令字典（弱口令检测使用）。
	WeakPassDict []string
	// Timeout 单次检测超时。
	Timeout time.Duration
	// ctx 用于取消与超时控制。
	ctx context.Context
}

// NewMySQLChecker 创建 MySQL 检测器实例。
func NewMySQLChecker(target string, port int) *MySQLChecker {
	// TODO: 初始化 MySQLChecker，设置默认 Port/Timeout/WeakPassDict
	if port == 0 {
		port = 3306
	}
	return &MySQLChecker{
		Target:       target,
		Port:         port,
		AnonymousTry: true,
		Timeout:      5 * time.Second,
		ctx:          context.Background(),
	}
}

// Name 返回检测器名称 "mysql_check"。
func (c *MySQLChecker) Name() string { return "mysql_check" }

// Check 执行 MySQL 安全检测，返回检查项列表。
// 实现 database.DBChecker 接口。
func (c *MySQLChecker) Check(ctx context.Context) ([]DBCheckItem, error) {
	// TODO: 调用 checkAuth / checkConfig / checkVersion / checkPermission
	// TODO: 汇总全部检查项返回
	_ = ctx
	return nil, nil
}

// checkAuth 检测弱口令与未授权访问。
func (c *MySQLChecker) checkAuth() ([]DBCheckItem, error) {
	// TODO: 尝试 root/空密码、root/root、admin/admin 等弱口令
	// TODO: 尝试无密码直接登录（host='%'）
	return nil, nil
}

// checkConfig 检测配置风险（bind-address、skip-grant-tables、log_bin 等）。
func (c *MySQLChecker) checkConfig() ([]DBCheckItem, error) {
	// TODO: SHOW VARIABLES 查询关键配置项
	// TODO: 检查 bind-address 是否为 0.0.0.0
	// TODO: 检查是否启用 SSL、日志等
	return nil, nil
}

// checkVersion 检测 MySQL 版本是否存在已知 CVE 漏洞。
func (c *MySQLChecker) checkVersion() ([]DBCheckItem, error) {
	// TODO: SELECT VERSION() 获取版本
	// TODO: 比对 CVE 库判断是否存在版本漏洞
	return nil, nil
}

// checkPermission 检测当前账号是否存在过度授权。
func (c *MySQLChecker) checkPermission() ([]DBCheckItem, error) {
	// TODO: 查询 mysql.user 表权限
	// TODO: 检查 FILE/PROCESS/SUPER 等高危权限
	return nil, nil
}

// WithContext 注入 context 用于取消与超时控制。
func (c *MySQLChecker) WithContext(ctx context.Context) *MySQLChecker {
	// TODO: 替换内部 ctx 并返回 c
	if ctx == nil {
		return c
	}
	c.ctx = ctx
	return c
}

