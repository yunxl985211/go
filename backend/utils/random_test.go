package utils

import (
	"strings"
	"testing"
	"time"
)

// TestRandomStringLength 验证 RandomString 返回字符串长度正确。
func TestRandomStringLength(t *testing.T) {
	cases := []int{0, -1, 1, 5, 16, 64}
	for _, n := range cases {
		s := RandomString(n)
		if n <= 0 {
			if s != "" {
				t.Errorf("RandomString(%d) = %q, want empty", n, s)
			}
			continue
		}
		if len(s) != n {
			t.Errorf("RandomString(%d) length = %d, want %d", n, len(s), n)
		}
	}
}

// TestRandomStringCharset 验证 RandomString 字符全部来自字母表。
func TestRandomStringCharset(t *testing.T) {
	const allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	s := RandomString(200)
	for _, c := range s {
		if !strings.ContainsRune(allowed, c) {
			t.Errorf("RandomString produced invalid char %q", c)
		}
	}
}

// TestRandomUserAgent 验证 RandomUserAgent 非空且来自已知池。
func TestRandomUserAgent(t *testing.T) {
	for i := 0; i < 20; i++ {
		ua := RandomUserAgent()
		if ua == "" {
			t.Fatal("RandomUserAgent returned empty string")
		}
		if !strings.HasPrefix(ua, "Mozilla/") {
			t.Errorf("RandomUserAgent = %q, want Mozilla/ prefix", ua)
		}
	}
	if UserAgentCount() < 30 {
		t.Errorf("UserAgentCount = %d, want >= 30", UserAgentCount())
	}
}

// TestRandomDelayRange 验证 RandomDelay 落在区间内。
func TestRandomDelayRange(t *testing.T) {
	for i := 0; i < 50; i++ {
		d := RandomDelay(10, 20)
		ms := int(d / time.Millisecond)
		if ms < 10 || ms > 20 {
			t.Errorf("RandomDelay(10,20) = %dms, want [10,20]", ms)
		}
	}
}

// TestRandomDelaySwappedArgs 验证 min>max 时自动交换。
func TestRandomDelaySwappedArgs(t *testing.T) {
	for i := 0; i < 50; i++ {
		d := RandomDelay(20, 10)
		ms := int(d / time.Millisecond)
		if ms < 10 || ms > 20 {
			t.Errorf("RandomDelay(20,10) = %dms, want [10,20]", ms)
		}
	}
}

// TestRandomDelayZero 验证零或负参数返回 0。
func TestRandomDelayZero(t *testing.T) {
	if d := RandomDelay(0, 0); d != 0 {
		t.Errorf("RandomDelay(0,0) = %v, want 0", d)
	}
	if d := RandomDelay(-5, -1); d != 0 {
		t.Errorf("RandomDelay(-5,-1) = %v, want 0", d)
	}
}

// TestRandomIntRange 验证 RandomInt 落在闭区间内。
func TestRandomIntRange(t *testing.T) {
	for i := 0; i < 100; i++ {
		v := RandomInt(1, 10)
		if v < 1 || v > 10 {
			t.Errorf("RandomInt(1,10) = %d, want [1,10]", v)
		}
	}
}

// TestRandomIntEqualArgs 验证 min==max 时返回该值。
func TestRandomIntEqualArgs(t *testing.T) {
	if v := RandomInt(7, 7); v != 7 {
		t.Errorf("RandomInt(7,7) = %d, want 7", v)
	}
}

// TestRandomChoiceEmpty 验证空切片返回空字符串。
func TestRandomChoiceEmpty(t *testing.T) {
	if s := RandomChoice(nil); s != "" {
		t.Errorf("RandomChoice(nil) = %q, want empty", s)
	}
	if s := RandomChoice([]string{}); s != "" {
		t.Errorf("RandomChoice([]) = %q, want empty", s)
	}
}

// TestRandomChoicePicksFromSlice 验证返回值来自切片。
func TestRandomChoicePicksFromSlice(t *testing.T) {
	slice := []string{"a", "b", "c"}
	seen := make(map[string]bool)
	for i := 0; i < 100; i++ {
		s := RandomChoice(slice)
		if !contains(slice, s) {
			t.Errorf("RandomChoice returned %q not in slice", s)
		}
		seen[s] = true
	}
	// 多次调用应能覆盖大部分元素(概率上几乎必然)。
	if len(seen) < 2 {
		t.Errorf("RandomChoice only produced %d distinct values after 100 calls", len(seen))
	}
}

// contains 检查切片是否包含字符串。
func contains(slice []string, s string) bool {
	for _, v := range slice {
		if v == s {
			return true
		}
	}
	return false
}
