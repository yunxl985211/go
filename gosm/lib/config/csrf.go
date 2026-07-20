// Package config: csrf.go CSRF 检测规则。
package config

// CSRFAntiCSRFTokenNames 常见 CSRF Token 字段名
var CSRFAntiCSRFTokenNames = []string{
	"csrf_token",
	"csrfmiddlewaretoken",
	"authenticity_token",
	"_csrf",
	"__RequestVerificationToken",
	"anticsrf",
	"__csrf_token__",
	"csrf",
	"token",
	"_token",
}

// CSRFRefererCheckHeaders 检查 Referer 相关
var CSRFRefererCheckHeaders = []string{
	"Referer",
	"Origin",
	"X-Requested-With",
}

// CSRFCheckHeaders 检查响应头中是否设置 CSRF 相关防护
var CSRFCheckHeaders = []string{
	"X-Frame-Options",
	"Content-Security-Policy",
	"X-CSRF-Token",
	"Set-Cookie",
}

// CSRFCSRFCookiePatterns CSRF Cookie 模式
var CSRFCSRFCookiePatterns = []string{
	"csrf",
	"xsrf",
	"token",
}

// CSRFUnsafeMethods 不安全的 HTTP 方法（可能引发 CSRF）
var CSRFUnsafeMethods = []string{
	"POST",
	"PUT",
	"DELETE",
	"PATCH",
}

// CSRFStateChangingOperations 状态变更操作关键字
var CSRFStateChangingOperations = []string{
	"password",
	"email",
	"delete",
	"update",
	"transfer",
	"withdraw",
	"admin",
	"settings",
	"profile",
	"account",
}

// CSRFIndicatorPatterns CSRF 漏洞指示特征
var CSRFIndicatorPatterns = []string{
	"<form",
	"method=\"post\"",
	"method='post'",
}
