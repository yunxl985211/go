// Package config: password.go 默认密码策略与弱口令列表。
package config

// WeakPasswords 常见弱口令
var WeakPasswords = []string{
	"password", "123456", "12345678", "123456789", "1234567890",
	"qwerty", "abc123", "111111", "123123", "admin", "letmein",
	"password1", "welcome", "monkey", "dragon", "master",
	"login", "princess", "qwerty123", "000000", "passw0rd",
	"P@ssw0rd", "Password1", "Admin123", "root", "toor",
	"changeme", "default", "test", "guest", "user",
}

// DefaultCredentials 常见默认凭证（产品/服务 → 用户名密码）
var DefaultCredentials = []struct {
	Product string
	User    string
	Pass    string
}{
	{"Tomcat Manager", "tomcat", "tomcat"},
	{"Tomcat Manager", "admin", "admin"},
	{"Tomcat Manager", "tomcat", "s3cret"},
	{"WebLogic", "weblogic", "weblogic"},
	{"WebLogic", "weblogic", "welcome1"},
	{"JBoss", "admin", "admin"},
	{"Jenkins", "admin", "admin"},
	{"Jenkins", "jenkins", "jenkins"},
	{"WordPress", "admin", "admin"},
	{"phpMyAdmin", "root", "root"},
	{"phpMyAdmin", "root", ""},
	{"MySQL", "root", "root"},
	{"MySQL", "root", ""},
	{"MySQL", "root", "mysql"},
	{"MySQL", "root", "password"},
	{"Redis", "redis", "redis"},
	{"Redis", "", ""},
	{"MongoDB", "admin", "admin"},
	{"MongoDB", "", ""},
	{"PostgreSQL", "postgres", "postgres"},
	{"MSSQL", "sa", "sa"},
	{"MSSQL", "sa", "password"},
	{"SSH", "root", "root"},
	{"SSH", "root", "123456"},
	{"FTP", "anonymous", "anonymous"},
	{"FTP", "ftp", "ftp"},
	{"RDP", "administrator", "123456"},
	{"SMB", "guest", ""},
	{"Elasticsearch", "elastic", "elastic"},
	{"Docker", "root", "root"},
}

// PasswordPolicy 密码策略
type PasswordPolicy struct {
	MinLength      int
	RequireUpper   bool
	RequireLower   bool
	RequireDigit   bool
	RequireSpecial bool
	MaxLength      int
}

// DefaultPasswordPolicy 默认密码策略
var DefaultPasswordPolicy = PasswordPolicy{
	MinLength:      8,
	RequireUpper:   true,
	RequireLower:   true,
	RequireDigit:   true,
	RequireSpecial: false,
	MaxLength:      64,
}

// CommonPasswordSuffixes 常见密码后缀（用于密码变异）
var CommonPasswordSuffixes = []string{
	"1", "123", "1234", "12345", "123456",
	"!", "@", "#", "$", "%",
	"2024", "2025", "2026",
	"01", "12", "111",
}

// CommonPasswordPrefixes 常见密码前缀（用于密码变异）
var CommonPasswordPrefixes = []string{
	"!", "@", "#",
	"123", "abc",
	"my", "the",
}
