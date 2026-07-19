package embed

import (
	"regexp"
	"strings"
	"testing"
)

// TestLoadSuccess 验证 Load 成功加载所有资源。
func TestLoadSuccess(t *testing.T) {
	if err := Load(); err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
}

// TestFingerprintsLoaded 验证指纹库加载且条目数符合预期。
func TestFingerprintsLoaded(t *testing.T) {
	if err := Load(); err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	fps := Resources.Fingerprints()
	if len(fps) < 50 {
		t.Errorf("Fingerprints count = %d, want >= 50", len(fps))
	}
	// 抽查每条指纹的必要字段。
	for _, fp := range fps {
		if fp.Name == "" {
			t.Error("Fingerprint has empty Name")
		}
		if fp.Regex == "" {
			t.Errorf("Fingerprint %q has empty Regex", fp.Name)
		}
		if fp.Protocol == "" {
			t.Errorf("Fingerprint %q has empty Protocol", fp.Name)
		}
		// regex 应为合法正则。
		if _, err := regexp.Compile(fp.Regex); err != nil {
			t.Errorf("Fingerprint %q has invalid regex %q: %v", fp.Name, fp.Regex, err)
		}
	}
}

// TestFingerprintsCoverCommonProtocols 验证覆盖关键协议。
func TestFingerprintsCoverCommonProtocols(t *testing.T) {
	if err := Load(); err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	fps := Resources.Fingerprints()
	names := make(map[string]bool, len(fps))
	for _, fp := range fps {
		names[fp.Name] = true
	}
	want := []string{"HTTP", "HTTPS", "SSH", "FTP", "SMTP", "MySQL", "Redis",
		"MongoDB", "PostgreSQL", "MSSQL", "RDP", "SMB", "TLS", "DNS",
		"DHCP", "SNMP", "LDAP", "NTP", "VNC", "Telnet"}
	for _, w := range want {
		if !names[w] {
			t.Errorf("expected fingerprint %q not found", w)
		}
	}
}

// TestWafSignaturesLoaded 验证 WAF 签名加载。
func TestWafSignaturesLoaded(t *testing.T) {
	if err := Load(); err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	wafs := Resources.WafSignatures()
	if len(wafs) < 30 {
		t.Errorf("WafSignatures count = %d, want >= 30", len(wafs))
	}
	// 每条至少要有 name 与 vendor。
	for _, w := range wafs {
		if w.Name == "" {
			t.Error("WafSignature has empty Name")
		}
		if w.Vendor == "" {
			t.Errorf("WafSignature %q has empty Vendor", w.Name)
		}
	}
}

// TestWafSignaturesCoverMajorWAFs 验证覆盖主要 WAF 产品。
func TestWafSignaturesCoverMajorWAFs(t *testing.T) {
	if err := Load(); err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	wafs := Resources.WafSignatures()
	names := make(map[string]bool, len(wafs))
	for _, w := range wafs {
		names[w.Name] = true
	}
	want := []string{"Cloudflare", "AWS WAF", "ModSecurity", "Akamai",
		"Imperva Incapsula", "F5 BIG-IP ASM", "Citrix Netscaler",
		"Wordfence", "Sucuri", "AliYun Dun", "Tencent Cloud WAF",
		"Chaitin SafeLine", "Anheng MingYu", "NSFOCUS NIDS", "Sangfor WAF",
		"Fortinet FortiWeb", "Fastly"}
	for _, w := range want {
		if !names[w] {
			t.Errorf("expected WAF %q not found", w)
		}
	}
}

// TestWordlistLoaded 验证字典加载。
func TestWordlistLoaded(t *testing.T) {
	if err := Load(); err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	wl := Resources.Wordlist()
	if len(wl) < 500 {
		t.Errorf("Wordlist count = %d, want >= 500", len(wl))
	}
	// 抽查包含关键词条目。
	wanted := []string{"admin", "login", "api", "wp-admin", ".git", ".env", "phpinfo.php"}
	set := make(map[string]bool, len(wl))
	for _, w := range wl {
		set[strings.ToLower(w)] = true
	}
	for _, w := range wanted {
		if !set[w] {
			t.Errorf("expected wordlist entry %q not found", w)
		}
	}
	// 不应包含空字符串。
	for _, w := range wl {
		if w == "" {
			t.Error("wordlist contains empty string")
		}
	}
}

// TestPayloadsLoaded 验证各 payload 类别加载。
func TestPayloadsLoaded(t *testing.T) {
	if err := Load(); err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	cases := []struct {
		category string
		minCount int
	}{
		{"sqli", 50},
		{"xss", 50},
		{"command_injection", 30},
		{"path_traversal", 30},
		{"xxe", 20},
	}
	for _, c := range cases {
		got := Resources.Payloads(c.category)
		if len(got) < c.minCount {
			t.Errorf("Payloads(%q) count = %d, want >= %d", c.category, len(got), c.minCount)
		}
		// 不应包含空字符串。
		for _, p := range got {
			if p == "" {
				t.Errorf("Payloads(%q) contains empty string", c.category)
			}
		}
	}
}

// TestPayloadsUnknownCategory 验证未知类别返回 nil。
func TestPayloadsUnknownCategory(t *testing.T) {
	if err := Load(); err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if got := Resources.Payloads("nonexistent"); got != nil {
		t.Errorf("Payloads(unknown) = %v, want nil", got)
	}
}

// TestPayloadCategories 验证类别枚举返回所有类别。
func TestPayloadCategories(t *testing.T) {
	if err := Load(); err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	cats := Resources.PayloadCategories()
	if len(cats) < 5 {
		t.Errorf("PayloadCategories count = %d, want >= 5", len(cats))
	}
	// 应为已排序。
	for i := 1; i < len(cats); i++ {
		if cats[i-1] > cats[i] {
			t.Errorf("PayloadCategories not sorted: %q > %q", cats[i-1], cats[i])
		}
	}
}

// TestLoadIdempotent 验证重复 Load 是幂等的。
func TestLoadIdempotent(t *testing.T) {
	if err := Load(); err != nil {
		t.Fatalf("Load 1 failed: %v", err)
	}
	fps1 := Resources.Fingerprints()
	if err := Load(); err != nil {
		t.Fatalf("Load 2 failed: %v", err)
	}
	fps2 := Resources.Fingerprints()
	if len(fps1) != len(fps2) {
		t.Errorf("Load not idempotent: %d vs %d fingerprints", len(fps1), len(fps2))
	}
}

// TestFingerprintsBeforeLoad 验证 Load 前返回 nil。
func TestFingerprintsBeforeLoad(t *testing.T) {
	// 通过新 holder 实例验证(避免影响全局 Load 状态)。
	h := &resourceHolder{}
	if got := h.Fingerprints(); got != nil {
		t.Errorf("Fingerprints before Load = %v, want nil", got)
	}
	if got := h.WafSignatures(); got != nil {
		t.Errorf("WafSignatures before Load = %v, want nil", got)
	}
	if got := h.Wordlist(); got != nil {
		t.Errorf("Wordlist before Load = %v, want nil", got)
	}
	if got := h.Payloads("sqli"); got != nil {
		t.Errorf("Payloads before Load = %v, want nil", got)
	}
}

// TestFingerprintsReturnsCopy 验证返回的切片是副本,修改不影响内部状态。
func TestFingerprintsReturnsCopy(t *testing.T) {
	if err := Load(); err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	fps1 := Resources.Fingerprints()
	if len(fps1) == 0 {
		t.Fatal("Fingerprints empty")
	}
	original := fps1[0].Name
	fps1[0] = Fingerprint{Name: "TAMPERED", Port: 1, Regex: "x", Protocol: "y"}
	fps2 := Resources.Fingerprints()
	if fps2[0].Name != original {
		t.Errorf("Fingerprints() returned internal slice, got tampered name %q", fps2[0].Name)
	}
}
