package config

import "shadowless/backend/types"

// 三档扫描 profile 的常量定义。
//
// Safe(安全): 低并发、长超时、低变异、长间隔,适合生产环境谨慎扫描,
//   尽可能避免压垮目标或触发告警。
// Normal(正常): 中等并发、中等超时、中等变异、中等间隔,
//   平衡速度与隐蔽性,适合大多数场景。
// Aggressive(激进): 高并发、短超时、高变异、零间隔,
//   适合测试环境快速全面扫描,可能在生产环境触发告警或影响服务。
const (
	profileSafeConcurrency     = 10
	profileSafeTimeout         = 60
	profileSafePayloadMutation = "low"
	profileSafeRequestInterval = 500 // 毫秒

	profileNormalConcurrency     = 50
	profileNormalTimeout         = 30
	profileNormalPayloadMutation = "medium"
	profileNormalRequestInterval = 100 // 毫秒

	profileAggressiveConcurrency     = 200
	profileAggressiveTimeout         = 15
	profileAggressivePayloadMutation = "high"
	profileAggressiveRequestInterval = 0 // 毫秒,无间隔
)

// SafeProfile 返回安全扫描策略的 ScanOptions。
// 低并发(10)、长超时(60s)、低 payload 变异、500ms 请求间隔。
func SafeProfile() types.ScanOptions {
	return types.ScanOptions{
		Strategy:        "safe",
		Concurrency:     profileSafeConcurrency,
		Timeout:         profileSafeTimeout,
		PayloadMutation: profileSafePayloadMutation,
		RequestInterval: profileSafeRequestInterval,
	}
}

// NormalProfile 返回正常扫描策略的 ScanOptions。
// 中等并发(50)、中等超时(30s)、中等 payload 变异、100ms 请求间隔。
func NormalProfile() types.ScanOptions {
	return types.ScanOptions{
		Strategy:        "normal",
		Concurrency:     profileNormalConcurrency,
		Timeout:         profileNormalTimeout,
		PayloadMutation: profileNormalPayloadMutation,
		RequestInterval: profileNormalRequestInterval,
	}
}

// AggressiveProfile 返回激进扫描策略的 ScanOptions。
// 高并发(200)、短超时(15s)、高 payload 变异、0ms 请求间隔。
func AggressiveProfile() types.ScanOptions {
	return types.ScanOptions{
		Strategy:        "aggressive",
		Concurrency:     profileAggressiveConcurrency,
		Timeout:         profileAggressiveTimeout,
		PayloadMutation: profileAggressivePayloadMutation,
		RequestInterval: profileAggressiveRequestInterval,
	}
}

// ProfileFor 根据策略名返回对应的 ScanOptions。
// 支持的输入: "safe"、"normal"、"aggressive"(大小写不敏感)。
// 未识别的策略返回 NormalProfile。
func ProfileFor(strategy string) types.ScanOptions {
	switch strategy {
	case "safe":
		return SafeProfile()
	case "normal":
		return NormalProfile()
	case "aggressive":
		return AggressiveProfile()
	default:
		return NormalProfile()
	}
}
