package controller

import (
	"log"

	"gosm/lib/config"
	"gosm/lib/core"
)

// AppController 应用全局控制器。
// 管理程序启动、退出、全局状态、配置热加载，处理应用级别的操作请求。
type AppController struct {
	cfg    *config.Config
	engine *core.Engine
	logger *log.Logger
}

// NewAppController 构造应用控制器。
func NewAppController(cfg *config.Config, engine *core.Engine, logger *log.Logger) *AppController {
	return &AppController{cfg: cfg, engine: engine, logger: logger}
}

// Config 返回当前配置快照。
func (a *AppController) Config() config.Config {
	return a.cfg.Snapshot()
}

// UpdateUserSettings 热更新用户个性化配置。
func (a *AppController) UpdateUserSettings(theme, language, defaultTemplate, reportFormat string, notifyOnFinish bool) {
	a.cfg.Update(func(c *config.Config) {
		if theme != "" {
			c.User.Theme = theme
		}
		if language != "" {
			c.User.Language = language
		}
		if defaultTemplate != "" {
			c.User.DefaultTemplate = defaultTemplate
		}
		if reportFormat != "" {
			c.User.ReportFormat = reportFormat
		}
		c.User.NotifyOnFinish = notifyOnFinish
	})
}

// Stats 返回仪表盘概览统计。
func (a *AppController) Stats() map[string]any {
	tasks := a.engine.Tasks()
	stats := map[string]any{
		"total_tasks":   len(tasks),
		"running_tasks": 0,
		"finished_tasks": 0,
		"total_results": 0,
		"by_state":      map[string]int{},
		"by_risk":       map[string]int{},
	}
	byState := stats["by_state"].(map[string]int)
	byRisk := stats["by_risk"].(map[string]int)
	totalResults := 0
	for _, t := range tasks {
		byState[string(t.State)]++
		if t.IsFinished() {
			stats["finished_tasks"] = stats["finished_tasks"].(int) + 1
		}
		if t.State == core.StateRunning {
			stats["running_tasks"] = stats["running_tasks"].(int) + 1
		}
		// 汇总风险分布
		taskStats := a.engine.Store().Stats(t.ID)
		for risk, n := range taskStats {
			byRisk[string(risk)] += n
			totalResults += n
		}
	}
	stats["total_results"] = totalResults
	return stats
}
