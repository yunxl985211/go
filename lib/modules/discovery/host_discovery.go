package discovery

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"

	"gosm/lib/core"
)

// HostDiscoveryModule checks whether each target host is reachable via TCP
// probe against a small set of common ports. This avoids needing raw-socket
// ICMP (which requires root/CAP_NET_RAW and is platform-dependent).
//
// A host is considered "alive" if any of the probe ports accepts a TCP
// connection within the timeout.
type HostDiscoveryModule struct {
	probePorts []int
}

// NewHostDiscoveryModule builds a module. Default probe ports: 80, 443, 445,
// 22, 3389 — a mix that catches most live servers without being too noisy.
func NewHostDiscoveryModule(probePorts []int) *HostDiscoveryModule {
	if len(probePorts) == 0 {
		probePorts = []int{22, 80, 443, 445, 3389}
	}
	return &HostDiscoveryModule{probePorts: probePorts}
}

// Name implements core.Module.
func (m *HostDiscoveryModule) Name() string { return "host-discovery" }

// Plan enumerates one work unit per target host.
func (m *HostDiscoveryModule) Plan(task *core.Task) []core.WorkUnit {
	units := make([]core.WorkUnit, 0, len(task.Targets))
	for _, h := range task.Targets {
		units = append(units, &hostDiscoveryUnit{host: h, ports: m.probePorts})
	}
	return units
}

type hostDiscoveryUnit struct {
	host  string
	ports []int
}

func (u *hostDiscoveryUnit) ID() string { return fmt.Sprintf("host:%s", u.host) }

func (u *hostDiscoveryUnit) Run(ctx context.Context, task *core.Task) error {
	for _, p := range u.ports {
		addr := net.JoinHostPort(u.host, strconv.Itoa(p))
		d := net.Dialer{Timeout: 2 * time.Second}
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			continue
		}
		_ = conn.Close()
		task.AddAsset(core.Asset{
			Host:         u.host,
			Service:      "host-alive",
			DiscoveredAt: time.Now().UTC().Format(time.RFC3339),
		})
		return nil
	}
	return nil
}
