package core

import (
	"testing"
)

// TestResultDedup 验证结果去重与聚合
func TestResultDedup(t *testing.T) {
	store := NewResultStore()

	r1 := &Result{
		TaskID:   "t1",
		Name:     "SQL Injection",
		Category: "sql_injection",
		Risk:     RiskHigh,
		Status:   ResultStatusSuspected,
		Target:   "http://example.com",
		URL:      "http://example.com/login",
		Param:    "username",
		Evidence: []Evidence{{Type: "request", Title: "req1", Detail: "..."}},
	}
	_, added := store.Add(r1)
	if !added {
		t.Fatal("expected first add to be new")
	}
	if r1.ID == "" {
		t.Fatal("expected ID assigned")
	}

	// 添加同 dedupKey 的结果，应触发合并
	r2 := &Result{
		TaskID:   "t2",
		Name:     "SQL Injection (confirmed)",
		Category: "sql_injection",
		Risk:     RiskCritical, // 较高等级
		Status:   ResultStatusConfirmed,
		Target:   "http://example.com",
		URL:      "http://example.com/login",
		Param:    "username",
		Evidence: []Evidence{{Type: "request", Title: "req2", Detail: "..."}},
	}
	exist, added := store.Add(r2)
	if added {
		t.Fatal("expected dedup, not new add")
	}
	if exist.Risk != RiskCritical {
		t.Errorf("expected risk upgraded to critical, got %s", exist.Risk)
	}
	if exist.Status != ResultStatusConfirmed {
		t.Errorf("expected status upgraded to confirmed, got %s", exist.Status)
	}
	if len(exist.Evidence) != 2 {
		t.Errorf("expected 2 evidences after merge, got %d", len(exist.Evidence))
	}
}

// TestResultFilter 验证结果过滤
func TestResultFilter(t *testing.T) {
	store := NewResultStore()
	store.Add(&Result{Name: "v1", Category: "xss", Risk: RiskLow, Target: "a.com"})
	store.Add(&Result{Name: "v2", Category: "sqli", Risk: RiskHigh, Target: "b.com"})
	store.Add(&Result{Name: "v3", Category: "xss", Risk: RiskCritical, Target: "c.com"})

	// 按类别
	res := store.List(ResultFilter{Category: "xss"})
	if len(res) != 2 {
		t.Errorf("expected 2 xss, got %d", len(res))
	}

	// 按风险
	res = store.List(ResultFilter{Risk: RiskCritical})
	if len(res) != 1 {
		t.Errorf("expected 1 critical, got %d", len(res))
	}

	// 按目标
	res = store.List(ResultFilter{Target: "b.com"})
	if len(res) != 1 {
		t.Errorf("expected 1 for b.com, got %d", len(res))
	}
}

// TestResultStats 验证结果统计
func TestResultStats(t *testing.T) {
	store := NewResultStore()
	store.Add(&Result{Category: "xss", Risk: RiskLow, Target: "a"})
	store.Add(&Result{Category: "sqli", Risk: RiskHigh, Target: "b"})
	store.Add(&Result{Category: "xss", Risk: RiskCritical, Target: "c"})

	stats := store.Stats()
	if stats.Total != 3 {
		t.Errorf("expected total 3, got %d", stats.Total)
	}
	if stats.ByRisk[RiskCritical] != 1 {
		t.Errorf("expected 1 critical, got %d", stats.ByRisk[RiskCritical])
	}
	if stats.ByCategory["xss"] != 2 {
		t.Errorf("expected 2 xss, got %d", stats.ByCategory["xss"])
	}
	if stats.ByTarget != 3 {
		t.Errorf("expected 3 targets, got %d", stats.ByTarget)
	}
}

// TestGradeRisk 验证风险自动分级
func TestGradeRisk(t *testing.T) {
	if r := GradeRisk("rce", 2, true); r != RiskCritical {
		t.Errorf("rce confirmed expected critical, got %s", r)
	}
	if r := GradeRisk("rce", 2, false); r != RiskHigh {
		t.Errorf("rce suspected expected high, got %s", r)
	}
	if r := GradeRisk("sql_injection", 0, true); r != RiskInfo {
		t.Errorf("no evidence expected info, got %s", r)
	}
	if r := GradeRisk("unknown_cat", 1, true); r != RiskMedium {
		t.Errorf("unknown cat expected medium, got %s", r)
	}
}

// TestDedupKey 验证去重键稳定性
func TestDedupKey(t *testing.T) {
	r1 := &Result{Target: "http://Example.com", Category: "sql_injection", URL: "/login", Param: "user"}
	r2 := &Result{Target: "http://example.com", Category: "sql_injection", URL: "/login", Param: "user"}
	if r1.DedupKey() != r2.DedupKey() {
		t.Errorf("expected same dedup key after normalization, got %s vs %s", r1.DedupKey(), r2.DedupKey())
	}
}
