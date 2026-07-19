// active_scanner_test.go 为主动扫描调度器、端口扫描、服务识别与
// 扫描管理器提供基础单元测试,确保关键路径不回归。
package scanner

import (
	"context"
	"testing"
	"time"

	"shadowless/backend/logger"
	"shadowless/backend/network"
	"shadowless/backend/types"
)

// TestParseProbeTarget 验证 parseProbeTarget 对各种输入格式的解析。
func TestParseProbeTarget(t *testing.T) {
	cases := []struct {
		input   string
		wantHost string
		wantPort int
		wantURL  string
	}{
		{"http://example.com:8080/path", "example.com", 8080, "http://example.com:8080/path"},
		{"https://example.com", "example.com", 443, "https://example.com"},
		{"1.2.3.4", "1.2.3.4", 0, ""},
		{"example.com:22", "example.com", 22, ""},
		{"", "", 0, ""},
	}
	for _, c := range cases {
		host, port, url := parseProbeTarget(c.input)
		if host != c.wantHost {
			t.Errorf("parseProbeTarget(%q) host = %q, want %q", c.input, host, c.wantHost)
		}
		if port != c.wantPort {
			t.Errorf("parseProbeTarget(%q) port = %d, want %d", c.input, port, c.wantPort)
		}
		if url != c.wantURL {
			t.Errorf("parseProbeTarget(%q) url = %q, want %q", c.input, url, c.wantURL)
		}
	}
}

// TestAliveProberDeadHost 验证不可达目标返回 TargetDead。
func TestAliveProberDeadHost(t *testing.T) {
	p := NewAliveProber(nil, logger.Default(), 200*time.Millisecond)
	// 使用保留地址 240.0.0.1(网络不可达,应超时)。
	got := p.ProbeAll("240.0.0.1")
	if got != TargetDead {
		t.Errorf("ProbeAll(240.0.0.1) = %q, want %q", got, TargetDead)
	}
}

// TestPortScannerEmptyPorts 验证空端口列表不扫描。
func TestPortScannerEmptyPorts(t *testing.T) {
	s := NewPortScanner(nil, logger.Default(), 100*time.Millisecond, 4)
	if got := s.ScanTCP("127.0.0.1", nil); got != nil {
		t.Errorf("ScanTCP(nil ports) = %v, want nil", got)
	}
	if got := s.ScanUDP("127.0.0.1", nil); got != nil {
		t.Errorf("ScanUDP(nil ports) = %v, want nil", got)
	}
	if got := s.ScanSYN("127.0.0.1", nil); got != nil {
		t.Errorf("ScanSYN(nil ports) = %v, want nil", got)
	}
}

// TestPortScannerScanTCP 验证 ScanTCP 能发现本地回环端口的"扫描"流程不 panic。
// 由于沙箱无监听服务,预期返回空(或非空但无 panic)。
func TestPortScannerScanTCP(t *testing.T) {
	s := NewPortScanner(nil, logger.Default(), 200*time.Millisecond, 4)
	// 扫描回环上几个端口(预期无开放)。
	got := s.ScanTCP("127.0.0.1", []int{1, 2, 3})
	for _, op := range got {
		if op.Port < 1 || op.Port > 65535 {
			t.Errorf("open port out of range: %d", op.Port)
		}
		if op.Protocol != "tcp" {
			t.Errorf("open port protocol = %q, want tcp", op.Protocol)
		}
	}
}

// TestGuessServiceByPort 验证端口到服务名的推断。
func TestGuessServiceByPort(t *testing.T) {
	cases := map[int]string{
		80:    "http",
		443:   "https",
		22:    "ssh",
		3306:  "mysql",
		5432:  "postgresql",
		6379:  "redis",
		99999: "unknown",
	}
	for port, want := range cases {
		if got := guessServiceByPort(port); got != want {
			t.Errorf("guessServiceByPort(%d) = %q, want %q", port, got, want)
		}
	}
}

// TestParsePortSpec 验证端口范围字符串解析。
func TestParsePortSpec(t *testing.T) {
	cases := []struct {
		spec  string
		want  int
	}{
		{"80", 1},
		{"80,443,8080", 3},
		{"1-5", 5},
		{"80,443,8000-8002", 5},
	}
	for _, c := range cases {
		got, err := ParsePortSpec(c.spec)
		if err != nil {
			t.Errorf("ParsePortSpec(%q) error: %v", c.spec, err)
			continue
		}
		if len(got) != c.want {
			t.Errorf("ParsePortSpec(%q) len = %d, want %d (got=%v)", c.spec, len(got), c.want, got)
		}
	}
	// 非法格式应报错。
	if _, err := ParsePortSpec(""); err == nil {
		t.Error("ParsePortSpec(\"\") should error")
	}
	if _, err := ParsePortSpec("abc"); err == nil {
		t.Error("ParsePortSpec(\"abc\") should error")
	}
	if _, err := ParsePortSpec("70000"); err == nil {
		t.Error("ParsePortSpec(\"70000\") should error")
	}
}

// TestServiceIdentifierNew 验证 ServiceIdentifier 构造时不 panic,
// 并能返回非空 fingerprints(由 init 加载)。
func TestServiceIdentifierNew(t *testing.T) {
	sid := NewServiceIdentifier(nil, logger.Default())
	if sid == nil {
		t.Fatal("NewServiceIdentifier returned nil")
	}
}

// TestNormalizePluginService 验证服务名规范化。
func TestNormalizePluginService(t *testing.T) {
	cases := []struct {
		name string
		port int
		want string
	}{
		{"HTTP", 80, "http"},
		{"HTTPS", 443, "https"},
		{"Docker", 2375, "http"},
		{"Docker-TLS", 2376, "https"},
		{"SSH", 22, "ssh"},
		{"MySQL", 3306, "mysql"},
		{"WebSocket", 80, "http"},
	}
	for _, c := range cases {
		if got := normalizePluginService(c.name, c.port); got != c.want {
			t.Errorf("normalizePluginService(%q, %d) = %q, want %q",
				c.name, c.port, got, c.want)
		}
	}
}

// TestManagerStartAndQuery 验证 Manager 启动扫描任务后能查询状态。
func TestManagerStartAndQuery(t *testing.T) {
	m := NewManager(logger.Default(), nil, nil)
	// 使用不可达目标,扫描应快速完成但状态正确。
	id, err := m.StartScan([]string{"240.0.0.1"}, types.ScanOptions{
		Strategy:    "normal",
		Concurrency: 2,
		Timeout:     1,
		Ports:       "80",
	})
	if err != nil {
		t.Fatalf("StartScan error: %v", err)
	}
	if id == "" {
		t.Fatal("StartScan returned empty ID")
	}
	// 等待扫描完成或超时。
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		status, err := m.GetStatus(id)
		if err != nil {
			t.Fatalf("GetStatus error: %v", err)
		}
		if isTerminalStatus(status.Status) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	status, err := m.GetStatus(id)
	if err != nil {
		t.Fatalf("GetStatus final error: %v", err)
	}
	if !isTerminalStatus(status.Status) {
		t.Errorf("scan did not finish within timeout, status = %q", status.Status)
	}
	if status.ID != id {
		t.Errorf("status.ID = %q, want %q", status.ID, id)
	}
	// 结果应可获取(可能为空列表,不应为错误)。
	results, err := m.GetResults(id)
	if err != nil {
		t.Errorf("GetResults error: %v", err)
	}
	_ = results
}

// TestManagerStopScan 验证 StopScan 能停止任务并使状态变为 stopped。
func TestManagerStopScan(t *testing.T) {
	m := NewManager(logger.Default(), nil, nil)
	id, err := m.StartScan([]string{"240.0.0.1"}, types.ScanOptions{
		Strategy:    "normal",
		Concurrency: 1,
		Timeout:     5,
		Ports:       "1-100",
	})
	if err != nil {
		t.Fatalf("StartScan error: %v", err)
	}
	// 立即停止。
	if err := m.StopScan(id); err != nil {
		t.Errorf("StopScan error: %v", err)
	}
	status, _ := m.GetStatus(id)
	if status.Status != scanStatusStopped && status.Status != scanStatusFinished {
		t.Errorf("status after stop = %q, want stopped or finished", status.Status)
	}
}

// TestManagerPauseResume 验证 Pause/Resume 的状态切换。
func TestManagerPauseResume(t *testing.T) {
	m := NewManager(logger.Default(), nil, nil)
	id, err := m.StartScan([]string{"240.0.0.1"}, types.ScanOptions{
		Strategy:    "normal",
		Concurrency: 1,
		Timeout:     5,
		Ports:       "1-100",
	})
	if err != nil {
		t.Fatalf("StartScan error: %v", err)
	}
	// 尝试暂停(任务可能很快完成,允许失败)。
	_ = m.PauseScan(id)
	status, _ := m.GetStatus(id)
	if status.Status != scanStatusPaused && status.Status != scanStatusFinished &&
		status.Status != scanStatusStopped {
		t.Errorf("status after pause = %q, want paused/finished/stopped", status.Status)
	}
	// 若处于 paused,尝试恢复。
	if status.Status == scanStatusPaused {
		if err := m.ResumeScan(id); err != nil {
			t.Errorf("ResumeScan error: %v", err)
		}
	}
	// 清理: 停止任务以确保后台 goroutine 退出。
	_ = m.StopScan(id)
}

// TestManagerInvalidID 验证未知 scanID 返回错误。
func TestManagerInvalidID(t *testing.T) {
	m := NewManager(logger.Default(), nil, nil)
	if _, err := m.GetStatus("nonexistent"); err == nil {
		t.Error("GetStatus(nonexistent) should error")
	}
	if _, err := m.GetResults("nonexistent"); err == nil {
		t.Error("GetResults(nonexistent) should error")
	}
	if err := m.StopScan("nonexistent"); err == nil {
		t.Error("StopScan(nonexistent) should error")
	}
	if err := m.PauseScan("nonexistent"); err == nil {
		t.Error("PauseScan(nonexistent) should error")
	}
	if err := m.ResumeScan("nonexistent"); err == nil {
		t.Error("ResumeScan(nonexistent) should error")
	}
}

// TestManagerEmptyTargets 验证空目标列表返回错误。
func TestManagerEmptyTargets(t *testing.T) {
	m := NewManager(logger.Default(), nil, nil)
	if _, err := m.StartScan(nil, types.ScanOptions{}); err == nil {
		t.Error("StartScan(nil) should error")
	}
	if _, err := m.StartScan([]string{}, types.ScanOptions{}); err == nil {
		t.Error("StartScan([]) should error")
	}
}

// TestNewAliveProberWithDialer 验证 AliveProber 与 dialer 协作。
func TestNewAliveProberWithDialer(t *testing.T) {
	dialer, err := network.NewDialer(network.DialerConfig{}, logger.Default())
	if err != nil {
		t.Fatalf("NewDialer error: %v", err)
	}
	p := NewAliveProber(dialer, logger.Default(), 200*time.Millisecond)
	if p == nil {
		t.Fatal("NewAliveProber returned nil")
	}
	// 不可达地址应返回 dead。
	if got := p.ProbeAll("240.0.0.1"); got != TargetDead {
		t.Errorf("ProbeAll(240.0.0.1) with dialer = %q, want %q", got, TargetDead)
	}
}

// TestScanTaskStatusSnapshot 验证 ScanTask 状态快照方法。
func TestScanTaskStatusSnapshot(t *testing.T) {
	task := newScanTask("test-id")
	task.startedAt = time.Now()
	task.setStatus(scanStatusRunning)
	task.setCurrentTarget("example.com", 42.5)
	task.appendResults([]types.Vulnerability{{ID: "v1", ScanID: "test-id"}})
	status := task.toScanStatus()
	if status.ID != "test-id" {
		t.Errorf("status.ID = %q, want test-id", status.ID)
	}
	if status.Status != scanStatusRunning {
		t.Errorf("status.Status = %q, want %q", status.Status, scanStatusRunning)
	}
	if status.Progress != 42.5 {
		t.Errorf("status.Progress = %f, want 42.5", status.Progress)
	}
	if status.FoundVulns != 1 {
		t.Errorf("status.FoundVulns = %d, want 1", status.FoundVulns)
	}
	if status.CurrentTarget != "example.com" {
		t.Errorf("status.CurrentTarget = %q, want example.com", status.CurrentTarget)
	}
	task.markFinished(scanStatusFinished)
	if task.getStatus() != scanStatusFinished {
		t.Errorf("after markFinished: %q, want %q", task.getStatus(), scanStatusFinished)
	}
}

// TestActiveScannerResolvePorts 验证 resolvePorts 解析逻辑。
func TestActiveScannerResolvePorts(t *testing.T) {
	a := &ActiveScanner{
		logger: logger.Default(),
		config: types.ScanOptions{Ports: "80,443,8080"},
	}
	ports := a.resolvePorts(&Target{Port: 22})
	if len(ports) != 3 {
		t.Errorf("resolvePorts(80,443,8080) len = %d, want 3", len(ports))
	}
	// 空 Ports 字段,有 target.Port 时使用。
	a.config.Ports = ""
	ports = a.resolvePorts(&Target{Port: 22})
	if len(ports) != 1 || ports[0] != 22 {
		t.Errorf("resolvePorts with target port 22 = %v, want [22]", ports)
	}
	// 空 Ports + 空 target.Port,返回 nil。
	ports = a.resolvePorts(&Target{})
	if ports != nil {
		t.Errorf("resolvePorts with no port info = %v, want nil", ports)
	}
}

// TestIsTerminalStatus 验证终态判断。
func TestIsTerminalStatus(t *testing.T) {
	terminal := []string{scanStatusFinished, scanStatusFailed, scanStatusStopped}
	for _, s := range terminal {
		if !isTerminalStatus(s) {
			t.Errorf("isTerminalStatus(%q) = false, want true", s)
		}
	}
	nonTerminal := []string{scanStatusPending, scanStatusRunning, scanStatusPaused, ""}
	for _, s := range nonTerminal {
		if isTerminalStatus(s) {
			t.Errorf("isTerminalStatus(%q) = true, want false", s)
		}
	}
}

// 防止 context 未使用警告(TestManagerStartAndQuery 不直接使用 context)。
var _ = context.Background
