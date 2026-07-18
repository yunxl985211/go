// Package config holds runtime defaults and tunables. Values here are the
// out-of-the-box behavior; nothing is read from disk unless the user passes
// an explicit config file path (handled by main.go).
package config

import "time"

// Defaults are conservative. Tune via CLI flags or scan templates.
const (
	DefaultConcurrency int           = 16
	DefaultTimeout     time.Duration = 5 * time.Second
	DefaultRetries     int           = 1
	DefaultMaxBody     int           = 1 << 20 // 1 MiB
)

// CommonPorts is a small, well-known port list used when the user does not
// specify -p. Deliberately tiny — full-range scanning should be opt-in.
var CommonPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 143, 161, 389, 443, 445, 465,
	587, 636, 993, 995, 1433, 1521, 1883, 2049, 2181, 2375, 2376,
	3306, 3389, 5432, 5900, 5984, 6379, 6443, 8080, 8443, 8888,
	9000, 9090, 9200, 9300, 11211, 27017,
}

// PortServiceMap is a coarse banner-less hint for common ports.
var PortServiceMap = map[int]string{
	21:   "ftp",
	22:   "ssh",
	23:   "telnet",
	25:   "smtp",
	53:   "dns",
	80:   "http",
	110:  "pop3",
	143:  "imap",
	161:  "snmp",
	389:  "ldap",
	443:  "https",
	445:  "smb",
	465:  "smtps",
	587:  "submission",
	636:  "ldaps",
	993:  "imaps",
	995:  "pop3s",
	1433: "mssql",
	1521: "oracle",
	1883: "mqtt",
	2049: "nfs",
	2181: "zookeeper",
	2375: "docker",
	2376: "docker-tls",
	3306: "mysql",
	3389: "rdp",
	5432: "postgresql",
	5900: "vnc",
	5984: "couchdb",
	6379: "redis",
	6443: "k8s-api",
	8080: "http-alt",
	8443: "https-alt",
	8888: "http-alt",
	9000: "http-alt",
	9090: "prometheus",
	9200: "elasticsearch",
	9300: "elasticsearch",
	11211: "memcached",
	27017: "mongodb",
}
