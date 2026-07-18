// Package controller 是 GOSM 业务控制层。
//
// 主要职责：
//   - 编排程序启动、退出、全局状态与配置热加载（AppController）
//   - 编排扫描任务的创建、调度、进度查询（ScanController）
//   - 生成与导出多格式扫描报告（ReportController）
//   - 资产的增删改查、分组标签、批量导入导出（AssetController）
//
// 依赖方向：本包单向依赖 config（配置）、core（扫描引擎）、utils（日志工具），
// 不向这些包反向暴露，避免循环依赖。
package controller

import (
	"context"

	"gosm/lib/config"
	"gosm/lib/core"
	"gosm/lib/utils"
)

// AppController 是应用全局控制器，管理程序启动、退出、全局状态、配置热加载与系统级事件。
type AppController struct {
	engine *core.Engine
	cfg    *config.Config
	logger *utils.MemoryLogger
}

// NewAppController 创建应用全局控制器实例。
func NewAppController(engine *core.Engine, cfg *config.Config, logger *utils.MemoryLogger) *AppController {
	return &AppController{
		engine: engine,
		cfg:    cfg,
		logger: logger,
	}
}

// RunCLIScan 以 CLI 模式对指定目标执行扫描模板。
func (a *AppController) RunCLIScan(ctx context.Context, target, template string) error {
	// 骨架实现：后续接入 ScanController 编排具体扫描流程
	return nil
}

// RunServiceMode 以后台服务模式启动本地 API 与被动监听。
func (a *AppController) RunServiceMode(ctx context.Context) error {
	// 骨架实现：后续启动本地 API 服务与被动监听
	return nil
}

// RunGUIMode 以 GUI 模式启动 Electron 桌面界面、本地 API 服务与 IPC 通信通道。
func (a *AppController) RunGUIMode(ctx context.Context) error {
	// 骨架实现：后续启动 Electron 桌面 GUI 与 IPC 通道
	return nil
}

// ReloadConfig 触发配置热加载，重新应用最新配置。
func (a *AppController) ReloadConfig() error {
	// 骨架实现：后续重新加载配置文件并通知子控制器
	return nil
}

// Shutdown 优雅关闭控制器并释放资源。
func (a *AppController) Shutdown() {
	if a.engine != nil {
		a.engine.Shutdown()
	}
}
