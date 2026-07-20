package core

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestResultStore_AddAndGet(t *testing.T) {
	store := NewResultStore(100)
	v := Vulnerability{
		ID:       "V-001",
		Name:     "SQL Injection",
		Severity: "high",
		Target:   "http://example.com",
	}
	store.AddVuln(v)

	vulns := store.ListVulns()
	assert.Len(t, vulns, 1)
	assert.Equal(t, "V-001", vulns[0].ID)

	got := store.GetVuln("V-001")
	assert.NotNil(t, got)
	assert.Equal(t, "SQL Injection", got.Name)
}

func TestResultStore_LRU_Eviction(t *testing.T) {
	store := NewResultStore(3) // 小容量测试 LRU
	for i := 0; i < 5; i++ {
		store.AddVuln(Vulnerability{
			ID:       "V-" + string(rune('0'+i)),
			Name:     "vuln",
			Severity: "low",
		})
	}
	vulns := store.ListVulns()
	assert.Len(t, vulns, 3, "should keep only last 3")
	// 最旧的 V-0, V-1 应该被淘汰
	assert.Nil(t, store.GetVuln("V-0"))
	assert.Nil(t, store.GetVuln("V-1"))
	// 最新的 V-2, V-3, V-4 应该存在
	// 注意：rune('0'+i) 是字符 0,1,2,3,4
}

func TestResultStore_Assets(t *testing.T) {
	store := NewResultStore(100)
	a := Asset{
		ID:      "A-001",
		IP:      "192.168.1.1",
		Port:    80,
		Service: "http",
	}
	store.AddAsset(a)

	assets := store.ListAssets()
	assert.Len(t, assets, 1)
	assert.Equal(t, "192.168.1.1", assets[0].IP)

	got := store.GetAsset("A-001")
	assert.NotNil(t, got)
	assert.Equal(t, 80, got.Port)
}

func TestResultStore_Clear(t *testing.T) {
	store := NewResultStore(100)
	store.AddVuln(Vulnerability{ID: "V-1"})
	store.AddAsset(Asset{ID: "A-1"})
	store.Clear()

	assert.Empty(t, store.ListVulns())
	assert.Empty(t, store.ListAssets())
}

func TestResultStore_FilterBySeverity(t *testing.T) {
	store := NewResultStore(100)
	store.AddVuln(Vulnerability{ID: "V-1", Severity: "high"})
	store.AddVuln(Vulnerability{ID: "V-2", Severity: "low"})
	store.AddVuln(Vulnerability{ID: "V-3", Severity: "high"})

	high := store.ListVulnsBySeverity("high")
	assert.Len(t, high, 2)
}

func TestResultStore_Stats(t *testing.T) {
	store := NewResultStore(100)
	store.AddVuln(Vulnerability{ID: "V-1", Severity: "high"})
	store.AddVuln(Vulnerability{ID: "V-2", Severity: "low"})
	store.AddVuln(Vulnerability{ID: "V-3", Severity: "critical"})
	store.AddAsset(Asset{ID: "A-1"})

	stats := store.Stats()
	assert.Equal(t, 3, stats.TotalVulns)
	assert.Equal(t, 1, stats.TotalAssets)
	assert.Equal(t, 1, stats.Severity["critical"])
	assert.Equal(t, 1, stats.Severity["high"])
	assert.Equal(t, 1, stats.Severity["low"])
}
