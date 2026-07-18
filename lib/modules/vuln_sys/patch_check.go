// Package vuln_sys 中的 patch_check.go 实现补丁检测功能。
//
// 主要职责：
//   - 通过服务版本与系统信息比对，识别目标缺失的安全补丁
//   - 对外暴露 Check 接口，依赖 discovery 包提供的 ServiceInfo
//   - 输出缺失补丁列表，包含补丁编号、影响范围、修复建议
package vulnsys

import "gosm/lib/modules/discovery"

// PatchInfo 表示单个缺失补丁的信息。
type PatchInfo struct {
	// PatchID 表示补丁编号（如 KB500xxxx、RHSA-2021:xxxx）。
	PatchID string
	// Product 表示受影响的产品。
	Product string
	// AffectedVersion 表示受影响的版本范围。
	AffectedVersion string
	// Severity 表示补丁对应的风险等级。
	Severity string
	// Description 表示补丁描述。
	Description string
	// Remediation 表示修复建议。
	Remediation string
}

// PatchChecker 是补丁检测器，基于服务与系统信息识别缺失的安全补丁。
type PatchChecker struct {
	// patchDB 表示内置的补丁数据库。
	patchDB []PatchInfo
}

// NewPatchChecker 创建并返回一个新的补丁检测器实例。
func NewPatchChecker() *PatchChecker {
	return &PatchChecker{}
}

// Check 基于给定服务信息对指定主机进行缺失补丁检测，返回缺失补丁列表。
func (p *PatchChecker) Check(host string, serviceInfo discovery.ServiceInfo) ([]PatchInfo, error) {
	// 骨架实现：返回空结果。
	_ = host
	_ = serviceInfo
	return nil, nil
}
