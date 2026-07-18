// Package database 实现各类数据库服务的安全检测功能。
//
// 本文件 mysql_check.go 提供 MySQL 安全检测，覆盖弱口令、未授权访问、
// 版本漏洞与配置风险四类检查项。
package database

// DBFinding 表示单条数据库安全检测结果。
type DBFinding struct {
	// DBType 表示数据库类型（mysql/mssql/redis）。
	DBType string
	// Category 表示检测分类（weak_password/unauthorized/version_vuln/config_risk）。
	Category string
	// Severity 表示风险等级（critical/high/medium/low）。
	Severity string
	// Item 表示检测项名称。
	Item string
	// Detail 表示检测结果详情。
	Detail string
	// Remediation 表示修复建议。
	Remediation string
}

// MySQLChecker 是 MySQL 安全检测器，对目标 MySQL 服务进行多维度安全检测。
type MySQLChecker struct {
	// timeout 表示单次连接超时时间（毫秒）。
	timeout int
	// commonPasswords 表示内置的常见弱口令列表。
	commonPasswords []string
}

// NewMySQLChecker 创建并返回一个新的 MySQL 安全检测器实例。
func NewMySQLChecker() *MySQLChecker {
	return &MySQLChecker{
		timeout: 5000,
	}
}

// Check 对指定主机的 MySQL 服务进行安全检测，返回检测结果列表。
func (c *MySQLChecker) Check(host string, port int) ([]DBFinding, error) {
	// 骨架实现：返回空结果。
	_ = host
	_ = port
	return nil, nil
}
