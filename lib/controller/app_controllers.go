// Package controller 是 UI 与核心逻辑的中间层，
// 封装业务场景的统一调用接口，隔离视图与业务逻辑。
// 包含应用全局控制、扫描业务控制、报告管理、资产管理四大控制器。
package controller

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"gosm/lib/config"
	"gosm/lib/core"
	"gosm/lib/utils"
)

// AppControllers 聚合所有业务控制器，对外提供统一入口
type AppControllers struct {
	App    *AppController
	Scan   *ScanController
	Report *ReportController
	Asset  *AssetController

	eng     *core.Engine
	cfg     *config.Config
	stlsa   *utils.StlsaDispatcher
	bedong  *utils.BedongEngine
	server  *http.Server
	wsHub   *WSHub
	started atomic.Bool
	mu      sync.Mutex
}

// NewAppControllers 创建业务控制器集合
func NewAppControllers(eng *core.Engine, stlsa *utils.StlsaDispatcher, bedong *utils.BedongEngine, cfg *config.Config) *AppControllers {
	c := &AppControllers{
		eng:    eng,
		cfg:    cfg,
		stlsa:  stlsa,
		bedong: bedong,
		wsHub:  NewWSHub(),
	}
	c.App = NewAppController(eng, cfg)
	c.Scan = NewScanController(eng, stlsa, cfg, c.wsHub)
	c.Report = NewReportController(eng, cfg)
	c.Asset = NewAssetController(eng)
	return c
}

// Start 启动所有控制器与 HTTP 服务
func (c *AppControllers) Start(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.started.Load() {
		return nil
	}

	// 注册事件监听器，将事件推送到 WebSocket
	c.eng.Events().OnEvent(func(e core.EventLogEntry) {
		c.wsHub.Broadcast(WSMessage{Type: "event", Data: e})
	})
	c.eng.Results().OnResult(func(r *core.Result) {
		c.wsHub.Broadcast(WSMessage{Type: "result", Data: r})
	})
	c.eng.Scheduler().OnEvent(func(e core.SchedulerEvent) {
		c.wsHub.Broadcast(WSMessage{Type: "task", Data: e})
	})

	// 启动 WebSocket hub
	c.wsHub.Start(ctx)

	// 启动 HTTP 服务
	mux := c.buildHTTPMux()
	c.server = &http.Server{
		Addr:    c.cfg.HTTP.ListenAddr,
		Handler: mux,
		// 零日志原则：不写访问日志到磁盘
		ErrorLog: nil,
	}

	go func() {
		c.eng.Logger().Infof("http server starting on %s", c.cfg.HTTP.ListenAddr)
		if err := c.server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			c.eng.Logger().Errorf("http server: %v", err)
		}
	}()

	c.started.Store(true)
	return nil
}

// Stop 停止所有控制器
func (c *AppControllers) Stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.started.Swap(false) {
		return
	}
	if c.server != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = c.server.Shutdown(ctx)
	}
	if c.wsHub != nil {
		c.wsHub.Stop()
	}
}

// buildHTTPMux 构建路由
func (c *AppControllers) buildHTTPMux() *http.ServeMux {
	mux := http.NewServeMux()

	// 应用级
	mux.HandleFunc("/api/app/status", c.App.HandleStatus)
	mux.HandleFunc("/api/app/config", c.App.HandleConfig)
	mux.HandleFunc("/api/app/version", c.App.HandleVersion)

	// 扫描任务
	mux.HandleFunc("/api/scan/create", c.Scan.HandleCreate)
	mux.HandleFunc("/api/scan/list", c.Scan.HandleList)
	mux.HandleFunc("/api/scan/get", c.Scan.HandleGet)
	mux.HandleFunc("/api/scan/pause", c.Scan.HandlePause)
	mux.HandleFunc("/api/scan/resume", c.Scan.HandleResume)
	mux.HandleFunc("/api/scan/terminate", c.Scan.HandleTerminate)
	mux.HandleFunc("/api/scan/stats", c.Scan.HandleStats)

	// 漏洞结果
	mux.HandleFunc("/api/results/list", c.Report.HandleListResults)
	mux.HandleFunc("/api/results/get", c.Report.HandleGetResult)
	mux.HandleFunc("/api/results/stats", c.Report.HandleResultStats)
	mux.HandleFunc("/api/results/export", c.Report.HandleExport)

	// 资产管理
	mux.HandleFunc("/api/asset/list", c.Asset.HandleList)
	mux.HandleFunc("/api/asset/get", c.Asset.HandleGet)
	mux.HandleFunc("/api/asset/upsert", c.Asset.HandleUpsert)
	mux.HandleFunc("/api/asset/delete", c.Asset.HandleDelete)
	mux.HandleFunc("/api/asset/import", c.Asset.HandleImport)
	mux.HandleFunc("/api/asset/export", c.Asset.HandleExport)

	// WebSocket
	mux.HandleFunc("/ws", c.wsHub.HandleWS)

	// 健康检查
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	return mux
}
