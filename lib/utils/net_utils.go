package utils

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ParseTargets expands a list of IPs, CIDRs, and IP ranges into a flat
// list of host strings. Hostnames are passed through unchanged (DNS
// resolution happens at scan time).
//
// Examples accepted:
//
//	192.168.1.1
//	10.0.0.0/24
//	192.168.1.10-192.168.1.20
//	example.com
func ParseTargets(specs []string) ([]string, error) {
	var out []string
	seen := map[string]struct{}{}
	for _, s := range specs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		// CIDR?
		if _, _, err := net.ParseCIDR(s); err == nil {
			ips, err := cidrHosts(s)
			if err != nil {
				return nil, fmt.Errorf("cidr %s: %w", s, err)
			}
			for _, ip := range ips {
				if _, ok := seen[ip]; !ok {
					seen[ip] = struct{}{}
					out = append(out, ip)
				}
			}
			continue
		}
		// Range a-b?
		if strings.Contains(s, "-") && strings.Count(s, "-") == 1 {
			parts := strings.SplitN(s, "-", 2)
			a := net.ParseIP(strings.TrimSpace(parts[0]))
			b := net.ParseIP(strings.TrimSpace(parts[1]))
			if a != nil && b != nil {
				ips, err := ipRange(a, b)
				if err != nil {
					return nil, fmt.Errorf("range %s: %w", s, err)
				}
				for _, ip := range ips {
					if _, ok := seen[ip]; !ok {
						seen[ip] = struct{}{}
						out = append(out, ip)
					}
				}
				continue
			}
		}
		// Single IP or hostname.
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out, nil
}

// ParsePorts parses port specs like "80,443,1000-2000,8080".
func ParsePorts(spec string) ([]int, error) {
	var out []int
	seen := map[int]struct{}{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			ab := strings.SplitN(part, "-", 2)
			a, err := strconv.Atoi(strings.TrimSpace(ab[0]))
			if err != nil {
				return nil, fmt.Errorf("bad port range %q: %v", part, err)
			}
			b, err := strconv.Atoi(strings.TrimSpace(ab[1]))
			if err != nil {
				return nil, fmt.Errorf("bad port range %q: %v", part, err)
			}
			if a < 1 || a > 65535 || b < 1 || b > 65535 || a > b {
				return nil, fmt.Errorf("invalid range %q", part)
			}
			for p := a; p <= b; p++ {
				if _, ok := seen[p]; !ok {
					seen[p] = struct{}{}
					out = append(out, p)
				}
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("bad port %q: %v", part, err)
		}
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("port out of range: %d", p)
		}
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	return out, nil
}

func cidrHosts(cidr string) ([]string, error) {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	var out []string
	for ip := ip.Mask(ipnet.Mask); ipnet.Contains(ip); incIP(ip) {
		out = append(out, ip.String())
	}
	// Drop network and broadcast for /24 and narrower.
	if len(out) > 2 {
		out = out[1 : len(out)-1]
	}
	return out, nil
}

func ipRange(a, b net.IP) ([]string, error) {
	a4 := a.To4()
	b4 := b.To4()
	if a4 == nil || b4 == nil {
		return nil, fmt.Errorf("only IPv4 ranges supported")
	}
	start := ipv4ToUint32(a4)
	end := ipv4ToUint32(b4)
	if start > end {
		return nil, fmt.Errorf("range start > end")
	}
	var out []string
	for v := start; v <= end; v++ {
		out = append(out, uint32ToIPv4(v))
	}
	return out, nil
}

func ipv4ToUint32(ip net.IP) uint32 {
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}

func uint32ToIPv4(v uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d",
		(v>>24)&0xff, (v>>16)&0xff, (v>>8)&0xff, v&0xff)
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

// ResolveHost resolves a hostname to its first IPv4/IPv6 address.
// Returns the original input if it's already an IP literal.
func ResolveHost(host string) (string, error) {
	if net.ParseIP(host) != nil {
		return host, nil
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return "", err
	}
	if len(ips) == 0 {
		return "", fmt.Errorf("no IPs for %s", host)
	}
	return ips[0].String(), nil
}
