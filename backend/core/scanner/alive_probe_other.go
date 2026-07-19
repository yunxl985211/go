// alive_probe_other.go 在非 Linux 平台(Windows/macOS 等)下提供 ICMP 探测的降级实现。
// 由于 Windows/macOS 不支持原生 raw socket 发送 ICMP,ProbeICMP 降级为 TCP 80 端口探测。
// 任何错误返回 false,不 panic。

//go:build !linux
// +build !linux

package scanner

// probeICMPPlatform 在非 Linux 平台下降级为 TCP 探测。
// 由于无法直接发送 ICMP Echo,以 TCP 80 端口探测代替,成功即视为存活。
func (p *AliveProber) probeICMPPlatform(host string) bool {
	if p.logger != nil {
		p.logger.Debug("scanner.alive_probe",
			"icmp raw socket unsupported on this platform, fallback to TCP 80")
	}
	return p.ProbeTCP(host, 80)
}
