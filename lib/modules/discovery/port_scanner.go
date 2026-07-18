// Package discovery implements asset-discovery modules: host liveness,
// port scanning, and service fingerprinting via banner grab.
package discovery

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strconv"
	"time"

	"gosm/lib/config"
	"gosm/lib/core"
)

// PortScanModule plans one WorkUnit per (target, port) pair.
type PortScanModule struct {
	ports []int
}

// NewPortScanModule builds a module. If ports is empty, config.CommonPorts
// is used at Plan time.
func NewPortScanModule(ports []int) *PortScanModule {
	return &PortScanModule{ports: ports}
}

// Name implements core.Module.
func (m *PortScanModule) Name() string { return "port-scan" }

// Plan enumerates target × port work units.
func (m *PortScanModule) Plan(task *core.Task) []core.WorkUnit {
	ports := m.ports
	if len(ports) == 0 {
		ports = task.Config.Ports
	}
	if len(ports) == 0 {
		ports = config.CommonPorts
	}
	var units []core.WorkUnit
	for _, host := range task.Targets {
		for _, p := range ports {
			units = append(units, &portScanUnit{host: host, port: p})
		}
	}
	return units
}

// portScanUnit does a TCP connect probe and, on success, a short banner
// read for known text protocols. It records an Asset on success.
type portScanUnit struct {
	host string
	port int
}

func (u *portScanUnit) ID() string { return fmt.Sprintf("tcp://%s:%d", u.host, u.port) }

func (u *portScanUnit) Run(ctx context.Context, task *core.Task) error {
	addr := net.JoinHostPort(u.host, strconv.Itoa(u.port))
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		// Closed port — not an error worth reporting as a vuln.
		return nil
	}
	defer conn.Close()

	banner := grabGreetingBanner(conn, u.port)
	svc := config.PortServiceMap[u.port]
	if svc == "" && banner != "" {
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

// grabGreetingBanner attempts a non-intrusive banner read for protocols
// that greet on connect (SSH, FTP, SMTP, POP3, etc.). For request-response
// protocols (HTTP) it returns "" — those need an active probe, which is the
// HTTP fingerprint module's job, not the port scanner's.
func grabGreetingBanner(conn net.Conn, port int) string {
	greetPorts := map[int]bool{
		21: true, 22: true, 23: true, 25: true, 110: true, 143: true,
		465: true, 587: true, 993: true, 995: true, 3389: true,
	}
	if !greetPorts[port] {
		return ""
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	r := bufio.NewReader(conn)
	line, err := r.ReadString('\n')
	if err != nil || line == "" {
		return ""
	}
	if len(line) > 256 {
		line = line[:256]
	}
	return strconv.Quote(line)
}
