package discovery

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"gosm/lib/config"
	"gosm/lib/core"
)

// ServiceFingerprintModule does a deeper banner grab for known text
// protocols on common ports. Useful when you want service/version detail
// without running a full port scan first (e.g. you already know the open
// ports out-of-band and pass them via task.Config.Ports).
type ServiceFingerprintModule struct{}

// NewServiceFingerprintModule constructs the module.
func NewServiceFingerprintModule() *ServiceFingerprintModule { return &ServiceFingerprintModule{} }

// Name implements core.Module.
func (m *ServiceFingerprintModule) Name() string { return "service-fingerprint" }

// Plan emits one unit per (target, text-protocol-port) pair.
func (m *ServiceFingerprintModule) Plan(task *core.Task) []core.WorkUnit {
	textPorts := []int{21, 22, 23, 25, 110, 143, 465, 587, 993, 995}
	portSet := map[int]bool{}
	for _, p := range textPorts {
		portSet[p] = true
	}
	// Honour task.Config.Ports if set: only fingerprint ports the user asked for.
	if len(task.Config.Ports) > 0 {
		allowed := map[int]bool{}
		for _, p := range task.Config.Ports {
			if portSet[p] {
				allowed[p] = true
			}
		}
		portSet = allowed
	}
	var units []core.WorkUnit
	for _, h := range task.Targets {
		for p := range portSet {
			units = append(units, &serviceFPUnit{host: h, port: p})
		}
	}
	return units
}

type serviceFPUnit struct {
	host string
	port int
}

func (u *serviceFPUnit) ID() string { return fmt.Sprintf("svcfp://%s:%d", u.host, u.port) }

func (u *serviceFPUnit) Run(ctx context.Context, task *core.Task) error {
	addr := net.JoinHostPort(u.host, strconv.Itoa(u.port))
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil
	}
	defer conn.Close()

	banner := readMultiLineBanner(conn, 4, 2*time.Second)
	if banner == "" {
		return nil
	}
	svc := config.PortServiceMap[u.port]
	if svc == "" {
		svc = GuessServiceFromBanner(banner)
	}
	task.AddAsset(core.Asset{
		Host:         u.host,
		Port:         u.port,
		Protocol:     "tcp",
		Service:      svc,
		Banner:       banner,
		DiscoveredAt: time.Now().UTC().Format(time.RFC3339),
	})
	return nil
}

// readMultiLineBanner reads up to `maxLines` lines within `timeout`.
// Used for protocols that send multi-line greetings (FTP, SMTP).
func readMultiLineBanner(conn net.Conn, maxLines int, timeout time.Duration) string {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	r := bufio.NewReader(conn)
	var sb strings.Builder
	for i := 0; i < maxLines; i++ {
		line, err := r.ReadString('\n')
		if line != "" {
			sb.WriteString(line)
		}
		if err != nil {
			break
		}
	}
	out := sb.String()
	if len(out) > 512 {
		out = out[:512]
	}
	if out == "" {
		return ""
	}
	return strconv.Quote(out)
}

// GuessServiceFromBanner does coarse prefix matching on a banner string.
// Exported so port_scanner can reuse it.
func GuessServiceFromBanner(b string) string {
	switch {
	case strings.Contains(b, "SSH-"):
		return "ssh"
	case strings.Contains(b, "FTP") || strings.Contains(b, "vsFTPd") || strings.Contains(b, "ProFTPD"):
		return "ftp"
	case strings.Contains(b, "SMTP") || strings.Contains(b, "Postfix") || strings.Contains(b, "Exim"):
		return "smtp"
	case strings.Contains(b, "POP3"):
		return "pop3"
	case strings.Contains(b, "IMAP"):
		return "imap"
	case strings.Contains(b, "RDP"):
		return "rdp"
	}
	return ""
}
