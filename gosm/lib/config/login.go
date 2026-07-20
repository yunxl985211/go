// Package config: login.go 登录爆破默认参数与表单字段名。
package config

// LoginFormFieldNames 常见登录表单字段名
var LoginFormFieldNames = struct {
	Username []string
	Password []string
	Captcha  []string
	Token    []string
}{
	Username: []string{
		"username", "user", "login", "account", "email", "mail",
		"userid", "user_id", "loginname", "login_name", "uname",
		"loginid", "login_id", "name", "uid", "j_username",
	},
	Password: []string{
		"password", "passwd", "pass", "pwd", "passcode",
		"j_password", "userpass",
	},
	Captcha: []string{
		"captcha", "verify", "code", "vcode", "imgcode",
		"seccode", "seccodeverify", "authcode",
	},
	Token: []string{
		"csrf_token", "token", "_token", "authenticity_token",
		"__RequestVerificationToken",
	},
}

// LoginSuccessIndicators 登录成功指示特征
var LoginSuccessIndicators = []string{
	"logout",
	"sign out",
	"signout",
	"登出",
	"退出",
	"welcome",
	"dashboard",
	"控制台",
	"我的账户",
	"profile",
	"setting",
	"set-cookie: session",
	"set-cookie: token",
	"location: /home",
	"location: /dashboard",
}

// LoginFailureIndicators 登录失败指示特征
var LoginFailureIndicators = []string{
	"incorrect",
	"invalid",
	"wrong",
	"failed",
	"error",
	"denied",
	"mismatch",
	"错误",
	"失败",
	"无效",
	"不正确",
	"密码错误",
	"用户名或密码",
	"登录失败",
}

// LoginCommonPaths 常见登录路径
var LoginCommonPaths = []string{
	"/login",
	"/admin/login",
	"/user/login",
	"/account/login",
	"/signin",
	"/admin",
	"/admin.php",
	"/login.php",
	"/wp-login.php",
	"/manager/html",
	"/console/login",
	"/api/login",
	"/api/v1/login",
	"/oauth/authorize",
}

// LoginBruteDefaultUsers 爆破默认用户名
var LoginBruteDefaultUsers = []string{
	"admin", "administrator", "root", "test", "guest",
	"user", "manager", "operator", "super", "system",
}

// LoginBruneDefaultPasswords 爆破默认密码
var LoginBruneDefaultPasswords = []string{
	"admin", "admin123", "password", "123456", "12345678",
	"root", "toor", "qwerty", "welcome", "letmein",
}
