package payloads

import (
	"strings"
	"testing"
)

// TestLoadFromEmbedSuccess 验证 LoadFromEmbed 成功加载所有 payload 字典。
func TestLoadFromEmbedSuccess(t *testing.T) {
	g := NewGenerator()
	if err := g.LoadFromEmbed(); err != nil {
		t.Fatalf("LoadFromEmbed failed: %v", err)
	}
	if !g.IsLoaded() {
		t.Fatal("IsLoaded should be true after LoadFromEmbed")
	}
}

// TestLoadFromEmbedIdempotent 验证重复加载是幂等的。
func TestLoadFromEmbedIdempotent(t *testing.T) {
	g := NewGenerator()
	if err := g.LoadFromEmbed(); err != nil {
		t.Fatalf("Load 1 failed: %v", err)
	}
	first := g.Count("SQLi")
	if err := g.LoadFromEmbed(); err != nil {
		t.Fatalf("Load 2 failed: %v", err)
	}
	if got := g.Count("SQLi"); got != first {
		t.Errorf("Load not idempotent: SQLi count %d vs %d", first, got)
	}
}

// TestGetPayloadsByCanonical 验证按规范分类名获取 payload。
func TestGetPayloadsByCanonical(t *testing.T) {
	g := NewGenerator()
	if err := g.LoadFromEmbed(); err != nil {
		t.Fatalf("LoadFromEmbed failed: %v", err)
	}
	cases := []struct {
		category string
		minCount int
	}{
		{"SQLi", 50},
		{"XSS", 50},
		{"CmdInjection", 30},
		{"PathTraversal", 30},
		{"XXE", 20},
	}
	for _, c := range cases {
		got := g.GetPayloads(c.category)
		if len(got) < c.minCount {
			t.Errorf("GetPayloads(%q) = %d items, want >= %d", c.category, len(got), c.minCount)
		}
		// 不应包含空字符串。
		for _, p := range got {
			if p == "" {
				t.Errorf("GetPayloads(%q) contains empty string", c.category)
			}
		}
	}
}

// TestGetPayloadsByEmbedName 验证按 embed 文件名获取 payload,结果与规范名一致。
func TestGetPayloadsByEmbedName(t *testing.T) {
	g := NewGenerator()
	if err := g.LoadFromEmbed(); err != nil {
		t.Fatalf("LoadFromEmbed failed: %v", err)
	}
	canon := g.GetPayloads("SQLi")
	emb := g.GetPayloads("sqli")
	if len(canon) != len(emb) {
		t.Errorf("SQLi vs sqli count mismatch: %d vs %d", len(canon), len(emb))
	}
	// 抽查内容一致(顺序也应一致)。
	for i := 0; i < len(canon) && i < len(emb); i++ {
		if canon[i] != emb[i] {
			t.Errorf("SQLi vs sqli differ at %d: %q vs %q", i, canon[i], emb[i])
			break
		}
	}
}

// TestGetPayloadsCaseInsensitive 验证大小写不敏感兜底匹配。
func TestGetPayloadsCaseInsensitive(t *testing.T) {
	g := NewGenerator()
	if err := g.LoadFromEmbed(); err != nil {
		t.Fatalf("LoadFromEmbed failed: %v", err)
	}
	// "sqli" 全大写应能匹配到 sqli。
	if got := g.GetPayloads("SQLI"); len(got) == 0 {
		t.Error("GetPayloads(SQLI) returned empty, want fallback match")
	}
}

// TestGetPayloadsUnknown 验证未知类别返回 nil。
func TestGetPayloadsUnknown(t *testing.T) {
	g := NewGenerator()
	if err := g.LoadFromEmbed(); err != nil {
		t.Fatalf("LoadFromEmbed failed: %v", err)
	}
	if got := g.GetPayloads("nonexistent"); got != nil {
		t.Errorf("GetPayloads(unknown) = %v, want nil", got)
	}
	if got := g.GetPayloads(""); got != nil {
		t.Errorf("GetPayloads(empty) = %v, want nil", got)
	}
}

// TestGetPayloadsReturnsCopy 验证返回切片是副本,修改不影响内部状态。
func TestGetPayloadsReturnsCopy(t *testing.T) {
	g := NewGenerator()
	if err := g.LoadFromEmbed(); err != nil {
		t.Fatalf("LoadFromEmbed failed: %v", err)
	}
	first := g.GetPayloads("SQLi")
	if len(first) == 0 {
		t.Fatal("SQLi payloads empty")
	}
	original := first[0]
	first[0] = "TAMPERED"
	second := g.GetPayloads("SQLi")
	if second[0] != original {
		t.Errorf("GetPayloads did not return copy, got tampered %q", second[0])
	}
}

// TestCategories 验证 Categories 返回所有规范分类名。
func TestCategories(t *testing.T) {
	g := NewGenerator()
	if err := g.LoadFromEmbed(); err != nil {
		t.Fatalf("LoadFromEmbed failed: %v", err)
	}
	cats := g.Categories()
	want := map[string]bool{
		"SQLi": true, "XSS": true, "CmdInjection": true,
		"PathTraversal": true, "XXE": true,
	}
	if len(cats) != len(want) {
		t.Errorf("Categories count = %d, want %d", len(cats), len(want))
	}
	for _, c := range cats {
		if !want[c] {
			t.Errorf("unexpected category %q", c)
		}
	}
	// 验证已排序。
	for i := 1; i < len(cats); i++ {
		if cats[i-1] > cats[i] {
			t.Errorf("Categories not sorted: %q > %q", cats[i-1], cats[i])
		}
	}
}

// TestCount 验证 Count 与 GetPayloads 一致。
func TestCount(t *testing.T) {
	g := NewGenerator()
	if err := g.LoadFromEmbed(); err != nil {
		t.Fatalf("LoadFromEmbed failed: %v", err)
	}
	for _, cat := range g.Categories() {
		list := g.GetPayloads(cat)
		if g.Count(cat) != len(list) {
			t.Errorf("Count(%q) = %d, want %d", cat, g.Count(cat), len(list))
		}
	}
	if g.Count("nonexistent") != 0 {
		t.Error("Count(unknown) should be 0")
	}
}

// TestCanonicalName 验证规范名与 embed 文件名双向映射。
func TestCanonicalName(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"sqli", "SQLi"},
		{"SQLi", "sqli"},
		{"xss", "XSS"},
		{"XSS", "xss"},
		{"command_injection", "CmdInjection"},
		{"CmdInjection", "command_injection"},
		{"path_traversal", "PathTraversal"},
		{"PathTraversal", "path_traversal"},
		{"xxe", "XXE"},
		{"XXE", "xxe"},
		{"nonexistent", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := CanonicalName(c.in); got != c.want {
			t.Errorf("CanonicalName(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestParseMutationLevel 验证 mutation 级别解析。
func TestParseMutationLevel(t *testing.T) {
	cases := []struct {
		in     string
		want   MutationLevel
		okWant bool
	}{
		{"low", MutationLow, true},
		{"LOW", MutationLow, true},
		{"  Low  ", MutationLow, true},
		{"medium", MutationMedium, true},
		{"MEDIUM", MutationMedium, true},
		{"high", MutationHigh, true},
		{"High", MutationHigh, true},
		{"unknown", MutationLow, false},
		{"", MutationLow, false},
	}
	for _, c := range cases {
		got, ok := ParseMutationLevel(c.in)
		if got != c.want || ok != c.okWant {
			t.Errorf("ParseMutationLevel(%q) = (%v, %v), want (%v, %v)",
				c.in, got, ok, c.want, c.okWant)
		}
	}
}

// TestMutateLowContainsOriginal 验证 MutateLow 结果包含原始 payload。
func TestMutateLowContainsOriginal(t *testing.T) {
	payload := "UNION SELECT"
	variants := MutateLow(payload)
	if len(variants) == 0 {
		t.Fatal("MutateLow returned empty")
	}
	if variants[0] != payload {
		t.Errorf("MutateLow[0] = %q, want %q", variants[0], payload)
	}
	if len(variants) < 2 {
		t.Errorf("MutateLow should produce >= 2 variants, got %d", len(variants))
	}
	// 验证结果去重。
	seen := make(map[string]int)
	for _, v := range variants {
		seen[v]++
	}
	for v, n := range seen {
		if n > 1 {
			t.Errorf("MutateLow produced duplicate variant %q (%d times)", v, n)
		}
	}
}

// TestMutateMediumContainsOriginal 验证 MutateMedium 结果包含原始 payload 且数量 >= Low。
func TestMutateMediumContainsOriginal(t *testing.T) {
	payload := "UNION SELECT"
	low := MutateLow(payload)
	med := MutateMedium(payload)
	if med[0] != payload {
		t.Errorf("MutateMedium[0] = %q, want %q", med[0], payload)
	}
	if len(med) < len(low) {
		t.Errorf("MutateMedium count %d < MutateLow count %d", len(med), len(low))
	}
	// 至少应包含注释插入变种(对 multi-token payload)。
	hasComment := false
	for _, v := range med {
		if strings.Contains(v, "/**/") {
			hasComment = true
			break
		}
	}
	if !hasComment {
		t.Error("MutateMedium should produce at least one variant with /**/ comment")
	}
}

// TestMutateHighContainsOriginal 验证 MutateHigh 结果最丰富,包含编码变种。
func TestMutateHighContainsOriginal(t *testing.T) {
	// 使用含特殊字符的 payload 以确保 URL 编码变种包含 %XX。
	payload := "' OR 1=1--"
	med := MutateMedium(payload)
	high := MutateHigh(payload)
	if high[0] != payload {
		t.Errorf("MutateHigh[0] = %q, want %q", high[0], payload)
	}
	if len(high) < len(med) {
		t.Errorf("MutateHigh count %d < MutateMedium count %d", len(high), len(med))
	}
	// 高级变异应包含 URL 编码变种(%XX 形式)。
	hasEncoded := false
	for _, v := range high {
		if strings.Contains(v, "%") {
			hasEncoded = true
			break
		}
	}
	if !hasEncoded {
		t.Errorf("MutateHigh should produce URL-encoded variant containing '%%', got: %v", high)
	}
	// 高级变异应包含空字节变种。
	hasNull := false
	for _, v := range high {
		if strings.Contains(v, "\x00") {
			hasNull = true
			break
		}
	}
	if !hasNull {
		t.Error("MutateHigh should produce variant with NUL byte")
	}
}

// TestMutateEmptyPayload 验证空 payload 的行为。
func TestMutateEmptyPayload(t *testing.T) {
	for _, fn := range []struct {
		name string
		f    func(string) []string
	}{
		{"MutateLow", MutateLow},
		{"MutateMedium", MutateMedium},
		{"MutateHigh", MutateHigh},
	} {
		got := fn.f("")
		if len(got) != 1 || got[0] != "" {
			t.Errorf("%s(\"\") = %v, want [\"\"]", fn.name, got)
		}
	}
}

// TestMutateDispatcher 验证 Mutate 派发到正确的层级函数。
func TestMutateDispatcher(t *testing.T) {
	payload := "test"
	low1 := Mutate(payload, MutationLow)
	low2 := Mutate(payload, "low")
	low3 := Mutate(payload, "LOW")
	// MutateLow 内部使用 rand,长度可能不同,但应 >= 1。
	if len(low1) == 0 || len(low2) == 0 || len(low3) == 0 {
		t.Error("Mutate with low level should return non-empty")
	}
	if low1[0] != payload || low2[0] != payload || low3[0] != payload {
		t.Error("Mutate result should start with original payload")
	}
	med := Mutate(payload, MutationMedium)
	high := Mutate(payload, MutationHigh)
	if med[0] != payload {
		t.Error("Mutate medium should start with original payload")
	}
	if high[0] != payload {
		t.Error("Mutate high should start with original payload")
	}
	// 未知 level 一律按 low 处理。
	unk := Mutate(payload, "garbage")
	if unk[0] != payload {
		t.Error("Mutate with unknown level should fall back to low")
	}
}

// TestGenerateVariants 验证 Generator.GenerateVariants 行为。
func TestGenerateVariants(t *testing.T) {
	g := NewGenerator()
	if err := g.LoadFromEmbed(); err != nil {
		t.Fatalf("LoadFromEmbed failed: %v", err)
	}
	payload := "UNION SELECT"
	variants := g.GenerateVariants(payload, "low")
	if len(variants) == 0 {
		t.Fatal("GenerateVariants returned empty")
	}
	if variants[0] != payload {
		t.Errorf("GenerateVariants[0] = %q, want %q", variants[0], payload)
	}
	// high 应产生至少与 low 一样多的变种。
	highVariants := g.GenerateVariants(payload, "high")
	if len(highVariants) < len(variants) {
		t.Errorf("high variants %d < low variants %d", len(highVariants), len(variants))
	}
}

// TestGenerateAllVariants 验证批量生成变种去重。
func TestGenerateAllVariants(t *testing.T) {
	g := NewGenerator()
	if err := g.LoadFromEmbed(); err != nil {
		t.Fatalf("LoadFromEmbed failed: %v", err)
	}
	input := []string{"UNION SELECT", "union select", "' OR 1=1--"}
	out := g.GenerateAllVariants(input, "low")
	if len(out) == 0 {
		t.Fatal("GenerateAllVariants returned empty")
	}
	// 验证去重。
	seen := make(map[string]int)
	for _, v := range out {
		seen[v]++
	}
	for v, n := range seen {
		if n > 1 {
			t.Errorf("GenerateAllVariants produced duplicate %q (%d times)", v, n)
		}
	}
	// 空切片应返回 nil。
	if got := g.GenerateAllVariants(nil, "low"); got != nil {
		t.Errorf("GenerateAllVariants(nil) = %v, want nil", got)
	}
}

// TestSortVariants 验证 SortVariants 去重并排序。
func TestSortVariants(t *testing.T) {
	in := []string{"b", "a", "c", "a", "b"}
	got := SortVariants(in)
	want := []string{"a", "b", "c"}
	if len(got) != len(want) {
		t.Fatalf("SortVariants len = %d, want %d", len(got), len(want))
	}
	for i, v := range got {
		if v != want[i] {
			t.Errorf("SortVariants[%d] = %q, want %q", i, v, want[i])
		}
	}
}

// TestMutationLevelsValid 验证 MutationLevel 常量值。
func TestMutationLevelsValid(t *testing.T) {
	if MutationLow != "low" {
		t.Errorf("MutationLow = %q, want %q", MutationLow, "low")
	}
	if MutationMedium != "medium" {
		t.Errorf("MutationMedium = %q, want %q", MutationMedium, "medium")
	}
	if MutationHigh != "high" {
		t.Errorf("MutationHigh = %q, want %q", MutationHigh, "high")
	}
}
