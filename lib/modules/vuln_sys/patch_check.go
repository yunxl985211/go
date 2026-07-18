// Package vuln_sys 实现 GOSM 系统级漏洞扫描模块。
//
// patch_check.go 实现补丁检测：通过服务版本与系统信息比对，
// 识别目标系统缺失的安全补丁。
package vuln_sys

import (
	"context"
	"time"
)

// PatchStatus 表示补丁安装状态。
type PatchStatus int

const (
	// PatchStatusInstalled 表示补丁已安装。
	PatchStatusInstalled PatchStatus = iota
	// PatchStatusMissing 表示补丁未安装。
	PatchStatusMissing
	// PatchStatusNotApplicable 表示补丁不适用于当前版本。
	PatchStatusNotApplicable
	// PatchStatusUnknown 表示无法判断。
	PatchStatusUnknown
)

// PatchInfo 表示单个补丁的元信息与检查结果。
type PatchInfo struct {
	// PatchID 补丁编号（如 KB5008212、RHSA-2024:1234）。
	PatchID string
	// Title 补丁标题描述。
	Title string
	// Severity 严重程度。
	Severity RiskLevel
	// AffectedProduct 受影响产品名称。
	AffectedProduct string
	// AffectedVersion 受影响版本范围。
	AffectedVersion string
	// FixedVersion 修复后的版本。
	FixedVersion string
	// Status 补丁安装状态。
	Status PatchStatus
	// ReleasedAt 补丁发布时间。
	ReleasedAt time.Time
}

// PatchDB 抽象补丁数据库接口，便于替换内置库与外部数据源。
type PatchDB interface {
	// Lookup 根据产品与版本查询需要的补丁列表。
	Lookup(product, version string) ([]PatchInfo, error)
}

// PatchChecker 补丁检测器，通过比对服务版本与系统信息识别缺失补丁。
type PatchChecker struct {
	// Target 目标主机 IP 或域名。
	Target string
	// ProductList 目标已识别的产品与版本列表。
	ProductList []ProductVersion
	// DB 补丁数据库。
	DB PatchDB
	// Timeout 单次查询超时。
	Timeout time.Duration
	// ctx 用于取消与超时控制。
	ctx context.Context
}

// ProductVersion 表示目标已识别的产品及其版本。
type ProductVersion struct {
	// Name 产品名称（如 "OpenSSH"、"Windows Server 2019"）。
	Name string
	// Version 产品版本号。
	Version string
	// Vendor 厂商名称。
	Vendor string
}

// NewPatchChecker 创建补丁检测器实例。
func NewPatchChecker(target string, products []ProductVersion, db PatchDB) *PatchChecker {
	// TODO: 初始化 PatchChecker，设置默认 Timeout
	return &PatchChecker{
		Target:      target,
		ProductList: products,
		DB:          db,
		Timeout:     5 * time.Second,
		ctx:         context.Background(),
	}
}

// Check 执行补丁检测，返回所有缺失的补丁列表。
func (p *PatchChecker) Check() ([]PatchInfo, error) {
	// TODO: 遍历 ProductList 调用 DB.Lookup 获取补丁需求
	// TODO: 对每条补丁执行 verifyPatch 判断是否已安装
	// TODO: 汇总状态为 PatchStatusMissing 的补丁返回
	return nil, nil
}

// verifyPatch 验证单个补丁是否已安装到目标。
func (p *PatchChecker) verifyPatch(patch PatchInfo, product ProductVersion) (PatchStatus, error) {
	// TODO: 根据产品类型分派到 Windows KB 检查 / Linux 包检查 / 服务版本对比
	// TODO: Windows 通过 wmic/qfe 查询 KB 列表
	// TODO: Linux 通过 rpm/dpkg 查询已安装包版本
	// TODO: 通用服务通过版本号比对 FixedVersion
	_ = patch
	_ = product
	return PatchStatusUnknown, nil
}

// compareVersions 比较两个版本号字符串，返回 -1/0/1。
func compareVersions(v1, v2 string) int {
	// TODO: 实现语义化版本比较（拆分 . 与 - 后缀）
	_ = v1
	_ = v2
	return 0
}

// WithContext 注入 context 用于取消与超时控制。
func (p *PatchChecker) WithContext(ctx context.Context) *PatchChecker {
	// TODO: 替换内部 ctx 并返回 p
	if ctx == nil {
		return p
	}
	p.ctx = ctx
	return p
}

