// Package database 中的 mssql_check.go 实现 SQL Server 安全检测。
//
// 主要职责：
//   - 检测 SQL Server 服务的弱口令与未授权访问
//   - 识别版本相关的已知漏洞
//   - 检查 xp_cmdshell 等危险配置项
package database

// MSSQLChecker 是 SQL Server 安全检测器，对目标 SQL Server 服务进行多维度安全检测。
type MSSQLChecker struct {
	// timeout 表示单次连接超时时间（毫秒）。
	timeout int
	// commonPasswords 表示内置的常见弱口令列表。
	commonPasswords []string
}

// NewMSSQLChecker 创建并返回一个新的 SQL Server 安全检测器实例。
func NewMSSQLChecker() *MSSQLChecker {
	return &MSSQLChecker{
		timeout: 5000,
	}
}

// Check 对指定主机的 SQL Server 服务进行安全检测，返回检测结果列表。
func (c *MSSQLChecker) Check(host string, port int) ([]DBFinding, error) {
	// 骨架实现：返回空结果。
	_ = host
	_ = port
	return nil, nil
}
