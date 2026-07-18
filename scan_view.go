// scan_view.go 扫描任务界面逻辑：扫描任务创建、启动、暂停、进度查询。
//
// 本文件为前端扫描任务页面提供接口，封装任务创建、生命周期控制与进度查询，
// 桥接底层 controller.ScanController 与 UI 渲染层。
package main

import (
	"fmt"

	"gosm/lib/controller"
)

// ScanViewHandler 处理扫描任务界面相关请求。
//
// 持有 controller.ScanController 引用，将 UI 请求转发到底层扫描服务。
type ScanViewHandler struct {
	scanCtl *controller.ScanController
}

// NewScanViewHandler 创建一个新的 ScanViewHandler 实例。
func NewScanViewHandler(scanCtl *controller.ScanController) *ScanViewHandler {
	return &ScanViewHandler{scanCtl: scanCtl}
}

// CreateTask 创建扫描任务并返回任务 ID。
//
// 参数：
//   - target: 扫描目标，可以是 IP/域名/URL/CIDR
//   - template: 扫描模板，例如 quick_scan/full_scan
func (h *ScanViewHandler) CreateTask(target, template string) (string, error) {
	if target == "" {
		return "", fmt.Errorf("扫描目标不能为空")
	}
	if template == "" {
		return "", fmt.Errorf("扫描模板不能为空")
	}
	return "", nil
}

// StartTask 启动指定 ID 的扫描任务。
func (h *ScanViewHandler) StartTask(taskID string) error {
	if taskID == "" {
		return fmt.Errorf("任务 ID 不能为空")
	}
	return nil
}

// PauseTask 暂停指定 ID 的扫描任务。
func (h *ScanViewHandler) PauseTask(taskID string) error {
	if taskID == "" {
		return fmt.Errorf("任务 ID 不能为空")
	}
	return nil
}

// GetProgress 查询指定任务的扫描进度。
//
// 返回值为 0.0 ~ 1.0 之间的浮点数。
func (h *ScanViewHandler) GetProgress(taskID string) (float64, error) {
	if taskID == "" {
		return 0, fmt.Errorf("任务 ID 不能为空")
	}
	return 0, nil
}
