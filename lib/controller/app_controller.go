// Package controller 中的 app_controller.go 文件实现应用全局控制器。
// AppController 负责管理程序启动、退出、全局状态与配置热加载，
// 协调扫描、报告、资产等子控制器，处理系统级事件。
package controller

import (
	"context"
	"net/http"
	"sync"

	"gosm/lib/config"
	"gosm/lib/core"
)

// AppController 应用全局控制器，统筹所有子控制器与全局状态。
type AppController struct {
	engine     *core.Engine       // 核心扫描引擎
	cfg        *config.Config     // 全局配置
	scanCtrl   *ScanController    // 扫描业务控制器
	reportCtrl *ReportController  // 报告控制器
	assetCtrl  *AssetController   // 资产管理控制器
	apiServer  *http.Server       // 本地 API 服务
	ctx        context.Context    // 全局上下文
	cancel     context.CancelFunc // 取消函数
	mu         sync.RWMutex       // 读写锁，保护全局状态
	started    bool               // 是否已启动
}

// NewAppController 创建应用全局控制器实例。
// 由 main 包在程序启动时调用，传入已初始化的核心引擎与全局配置。
func NewAppController(engine *core.Engine, cfg *config.Config) *AppController {
	// TODO: 初始化 AppController，构造各子控制器，
	//  创建可取消的全局上下文，返回实例
	return nil
}

// StartLocalAPI 启动本地 HTTP API 服务，供前端或 CLI 调用。
func (a *AppController) StartLocalAPI() error {
	// TODO: 注册路由，绑定监听地址（来自 cfg），
	//  在后台 goroutine 中启动 http.Server.ListenAndServe
	return nil
}

// Shutdown 优雅关闭应用，释放所有资源。
func (a *AppController) Shutdown() {
	// TODO: 调用 cancel 终止全局上下文，
	//  依次关闭 API 服务、子控制器、核心引擎
}

// ReloadConfig 触发配置热加载，重新应用全局配置。
func (a *AppController) ReloadConfig() error {
	// TODO: 重新读取配置文件，更新 cfg，
	//  通知子控制器应用新配置
	return nil
}

// ScanController 返回扫描业务控制器实例。
func (a *AppController) ScanController() *ScanController {
	// TODO: 返回内部 scanCtrl
	return nil
}

// ReportController 返回报告控制器实例。
func (a *AppController) ReportController() *ReportController {
	// TODO: 返回内部 reportCtrl
	return nil
}

// AssetController 返回资产管理控制器实例。
func (a *AppController) AssetController() *AssetController {
	// TODO: 返回内部 assetCtrl
	return nil
}

// Engine 返回核心扫描引擎实例。
func (a *AppController) Engine() *core.Engine {
	// TODO: 返回内部 engine
	return nil
}

// Config 返回当前全局配置。
func (a *AppController) Config() *config.Config {
	// TODO: 返回内部 cfg
	return nil
}

// IsStarted 返回应用是否已启动。
func (a *AppController) IsStarted() bool {
	// TODO: 加读锁返回 started
	return false
}
