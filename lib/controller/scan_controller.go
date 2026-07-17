package controller

import (
	"fmt"
	"log"

	"gosm/lib/core"
)

// ScanController 扫描业务控制器。
// 封装扫描任务创建、启动、暂停、终止、进度查询的业务逻辑，
// 校验任务参数，调用引擎层执行任务。
type ScanController struct {
	engine *core.Engine
	logger *log.Logger
}

// NewScanController 构造扫描控制器。
func NewScanController(engine *core.Engine, logger *log.Logger) *ScanController {
	return &ScanController{engine: engine, logger: logger}
}

// CreateScanRequest 创建扫描任务的请求体。
type CreateScanRequest struct {
	Name      string         `json:"name"`
	Kind      string         `json:"kind"`       // discovery | vuln_web | ...
	Targets   []string       `json:"targets"`
	Options   core.TaskOptions `json:"options"`
	Priority  int            `json:"priority"`
}

// CreateScan 校验参数并提交任务到引擎。
func (s *ScanController) CreateScan(req *CreateScanRequest) (string, error) {
	if req == nil || len(req.Targets) == 0 {
		return "", fmt.Errorf("目标列表为空")
	}
	kind := core.TaskKind(req.Kind)
	if kind == "" {
		kind = core.KindDiscovery
	}
	if _, ok := s.engine.Module(kind); !ok {
		return "", fmt.Errorf("未启用的扫描类型: %s", req.Kind)
	}
	name := req.Name
	if name == "" {
		name = fmt.Sprintf("%s 任务", req.Kind)
	}
	task := core.NewTask(kind, name, req.Targets, req.Options)
	task.Priority = req.Priority
	if err := s.engine.Submit(task); err != nil {
		return "", err
	}
	s.logger.Printf("已创建扫描任务: id=%s kind=%s 目标数=%d", task.ID, kind, len(req.Targets))
	return task.ID, nil
}

// ListTasks 返回所有任务快照。
func (s *ScanController) ListTasks() []*core.Task {
	return s.engine.Tasks()
}

// GetTask 返回指定任务详情。
func (s *ScanController) GetTask(id string) (*core.Task, bool) {
	return s.engine.Task(id)
}

// GetResults 返回指定任务的结果列表。
func (s *ScanController) GetResults(id string) []*core.Result {
	return s.engine.Store().Get(id)
}

// GetStats 返回指定任务的风险统计。
func (s *ScanController) GetStats(id string) map[core.RiskLevel]int {
	return s.engine.Store().Stats(id)
}

// Pause 暂停任务。
func (s *ScanController) Pause(id string) error { return s.engine.Pause(id) }

// Resume 恢复任务。
func (s *ScanController) Resume(id string) error { return s.engine.Resume(id) }

// Terminate 终止任务。
func (s *ScanController) Terminate(id string) error { return s.engine.Terminate(id) }
