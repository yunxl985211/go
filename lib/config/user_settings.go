package config

// UserSettings 管理用户个性化配置的内存存储。
// Gosm 遵循零本地日志设计，所有用户偏好仅存于内存，进程退出即销毁。
type UserSettings struct {
	Theme           string `json:"theme"`             // light | dark
	Language        string `json:"language"`          // zh-CN | en-US
	DefaultTemplate string `json:"default_template"`  // quick | full | web-deep
	AutoExport      bool   `json:"auto_export"`       // 任务结束自动弹出导出
	NotifyOnFinish  bool   `json:"notify_on_finish"`  // 任务完成桌面通知
	ReportFormat    string `json:"report_format"`     // html | pdf | excel | word
	MaxHistoryItems int    `json:"max_history_items"` // 内存中保留的最近任务数
}

// defaultUserSettings 返回用户配置的出厂默认值。
func defaultUserSettings() UserSettings {
	return UserSettings{
		Theme:           "dark",
		Language:        "zh-CN",
		DefaultTemplate: "quick",
		AutoExport:      false,
		NotifyOnFinish:  true,
		ReportFormat:    "html",
		MaxHistoryItems: 100,
	}
}
