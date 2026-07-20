// Package config: waf.go WAF 识别特征库与检测探针。
package config

// WAFSignatures WAF 识别特征
var WAFSignatures = []struct {
	Name     string
	Headers  map[string]string
	Patterns []string
}{
	{
		Name: "Cloudflare",
		Headers: map[string]string{
			"Server":                       "cloudflare",
			"CF-RAY":                       "",
			"Set-Cookie":                   "__cfduid",
			"X-Frame-Options":              "SAMEORIGIN",
		},
		Patterns: []string{
			"cloudflare",
			"cf-ray",
			"__cfduid",
			"Attention Required! | Cloudflare",
			"Sorry, you have been blocked",
		},
	},
	{
		Name: "ModSecurity",
		Headers: map[string]string{
			"Server": "ModSecurity",
		},
		Patterns: []string{
			"Mod_Security",
			"ModSecurity",
			"NOYB",
			"Not Acceptable!",
			"ModSecurity Action",
		},
	},
	{
		Name: "AWS WAF",
		Headers: map[string]string{
			"Server": "AWS",
			"X-Amzn-Waf-Action": "",
		},
		Patterns: []string{
			"AWS WAF",
			"awselb",
			"X-Amzn-Waf",
			"Request blocked",
		},
	},
	{
		Name: "Akamai",
		Headers: map[string]string{
			"Server": "AkamaiGHost",
			"X-Akamai-Transformed": "",
		},
		Patterns: []string{
			"AkamaiGHost",
			"Reference.*#\\d+.*Akamai",
			"You don't have permission to access",
		},
	},
	{
		Name: "阿里云WAF",
		Headers: map[string]string{
			"Server":                       "Tengine",
			"Set-Cookie":                   "aliyungf_tc",
		},
		Patterns: []string{
			"aliyungf_tc",
			"aliyun",
			"waf",
			"您的请求带有不合法参数",
			"您的请求被拦截",
		},
	},
	{
		Name: "腾讯云WAF",
		Headers: map[string]string{
			"Server": "Tencent",
		},
		Patterns: []string{
			"tencent-waf",
			"腾讯云",
			"您的请求有安全风险",
		},
	},
	{
		Name: "F5 BIG-IP ASM",
		Headers: map[string]string{
			"Server": "BigIP",
			"X-WA-Info": "",
		},
		Patterns: []string{
			"BigIP",
			"The requested URL was rejected",
			"Please consult with your administrator",
		},
	},
	{
		Name: "Imperva Incapsula",
		Headers: map[string]string{
			"Server": "Incapsula",
			"X-Iinfo": "",
		},
		Patterns: []string{
			"Incapsula",
			"incap_ses",
			"visid_incap",
			"Incident ID",
		},
	},
	{
		Name: "Sucuri",
		Headers: map[string]string{
			"Server": "Sucuri",
			"X-Sucuri-ID": "",
		},
		Patterns: []string{
			"Sucuri",
			"Access Denied - Sucuri",
		},
	},
	{
		Name: "360WAF",
		Headers: map[string]string{
			"Server": "360WAF",
		},
		Patterns: []string{
			"360waf",
			"360网站卫士",
		},
	},
}

// WAFDetectProbes WAF 检测探针 Payload
var WAFDetectProbes = []string{
	"1 OR 1=1",
	"1' OR '1'='1",
	"1 UNION SELECT NULL",
	"<script>alert(1)</script>",
	"../../../etc/passwd",
	"; cat /etc/passwd",
	"%27%20OR%20%271%27%3D%271",
}

// WAFBlockedStatusCodes WAF 拦截响应状态码
var WAFBlockedStatusCodes = []int{
	403, 406, 429, 493, 494, 495, 496, 497, 503,
}

// WAFBypassStrategies WAF 绕过策略
var WAFBypassStrategies = []string{
	"encoding",
	"fragmentation",
	"smuggling",
	"tunnel",
	"case",
	"comment",
	"whitespace",
	"hpp",
	"unicode",
	"parameter_pollution",
}
