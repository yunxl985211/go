// Package database 数据库安全检测模块。
//
// mysql_check.go MySQL 安全检测：未授权访问、弱口令、版本漏洞。
// 通过 net 包实现 MySQL 协议握手，无外部驱动依赖。
package database

import (
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"

	"gosm/lib/core"
)

// MySQLCheckResult MySQL 检测结果
type MySQLCheckResult struct {
	Host      string
	Port      int
	Anonymous bool   // 是否未授权访问（root 空密码）
	WeakCred  bool   // 是否弱口令
	Username  string // 成功登录的用户名
	Password  string // 成功登录的密码
	Version   string // MySQL 版本（来自握手包）
	Error     string
}

// MySQLChecker MySQL 检测器
type MySQLChecker struct {
	timeout time.Duration
}

// NewMySQLChecker 创建检测器
func NewMySQLChecker(timeout time.Duration) *MySQLChecker {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &MySQLChecker{timeout: timeout}
}

// Check 检测目标 MySQL
func (c *MySQLChecker) Check(host string, port int, users, passwords []string) (*MySQLCheckResult, error) {
	if port == 0 {
		port = 3306
	}
	result := &MySQLCheckResult{Host: host, Port: port}

	// 1. 抓取握手包获取版本与服务 banner
	greeting, authData, err := c.getGreeting(host, port)
	if err != nil {
		result.Error = "greeting: " + err.Error()
		return result, nil
	}
	result.Version = greeting.ServerVersion
	if strings.HasPrefix(greeting.ServerVersion, "5.") || strings.HasPrefix(greeting.ServerVersion, "8.") {
		// 是 MySQL 服务
	} else {
		result.Error = "not mysql service: " + greeting.ServerVersion
		return result, nil
	}

	// 2. 尝试 root 空密码（未授权访问）
	if c.tryAuth(host, port, "root", "", authData, greeting) {
		result.Anonymous = true
		result.Username = "root"
		result.Password = ""
		return result, nil
	}

	// 3. 弱口令
	for _, u := range users {
		for _, p := range passwords {
			if u == "" {
				continue
			}
			if c.tryAuth(host, port, u, p, authData, greeting) {
				result.WeakCred = true
				result.Username = u
				result.Password = p
				return result, nil
			}
		}
	}

	result.Error = "no auth bypass"
	return result, nil
}

// mysqlGreeting MySQL 握手包解析结果
type mysqlGreeting struct {
	ProtocolVersion byte
	ServerVersion   string
	ConnectionID    uint32
	AuthPluginData  []byte
	CapabilityFlags uint32
	CharacterSet    byte
	StatusFlags     uint16
	AuthPluginName  string
}

// getGreeting 获取 MySQL 服务握手包
func (c *MySQLChecker) getGreeting(host string, port int) (*mysqlGreeting, []byte, error) {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), c.timeout)
	if err != nil {
		return nil, nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(c.timeout))

	// 读取 4 字节长度头
	header := make([]byte, 4)
	if _, err := readFull(conn, header); err != nil {
		return nil, nil, err
	}
	pktLen := int(header[0]) | int(header[1])<<8 | int(header[2])<<16
	if pktLen <= 0 || pktLen > 1024*1024 {
		return nil, nil, fmt.Errorf("invalid packet length: %d", pktLen)
	}
	payload := make([]byte, pktLen)
	if _, err := readFull(conn, payload); err != nil {
		return nil, nil, err
	}

	g := &mysqlGreeting{}
	pos := 0
	g.ProtocolVersion = payload[pos]
	pos++
	// null-terminated server version
	end := bytes.IndexByte(payload[pos:], 0)
	if end < 0 {
		return nil, nil, fmt.Errorf("invalid server version")
	}
	g.ServerVersion = string(payload[pos : pos+end])
	pos += end + 1
	// connection id (4 bytes)
	if pos+4 > len(payload) {
		return nil, nil, fmt.Errorf("packet too short")
	}
	g.ConnectionID = binary.LittleEndian.Uint32(payload[pos : pos+4])
	pos += 4
	// auth-plugin-data-part-1 (8 bytes)
	if pos+8 > len(payload) {
		return nil, nil, fmt.Errorf("packet too short")
	}
	authData := make([]byte, 8)
	copy(authData, payload[pos:pos+8])
	pos += 8
	// filler (1 byte)
	pos++
	// capability flags lower 2 bytes
	if pos+2 > len(payload) {
		return nil, nil, fmt.Errorf("packet too short")
	}
	capsLower := binary.LittleEndian.Uint16(payload[pos : pos+2])
	pos += 2
	// character set (1 byte)
	if pos >= len(payload) {
		return nil, nil, fmt.Errorf("packet too short")
	}
	g.CharacterSet = payload[pos]
	pos++
	// status flags (2 bytes)
	if pos+2 > len(payload) {
		return nil, nil, fmt.Errorf("packet too short")
	}
	g.StatusFlags = binary.LittleEndian.Uint16(payload[pos : pos+2])
	pos += 2
	// capability flags upper 2 bytes
	if pos+2 > len(payload) {
		return nil, nil, fmt.Errorf("packet too short")
	}
	capsUpper := binary.LittleEndian.Uint16(payload[pos : pos+2])
	pos += 2
	g.CapabilityFlags = uint32(capsLower) | uint32(capsUpper)<<16
	// auth-plugin-data length or 0 (1 byte)
	if pos >= len(payload) {
		return nil, nil, fmt.Errorf("packet too short")
	}
	authDataLen := int(payload[pos])
	pos++
	// reserved (10 bytes)
	pos += 10
	// auth-plugin-data-part-2 (max(13, authDataLen-8) bytes)
	if authDataLen > 8 {
		part2Len := authDataLen - 8
		if part2Len < 13 {
			part2Len = 13
		}
		if pos+part2Len > len(payload) {
			part2Len = len(payload) - pos
		}
		authData = append(authData, payload[pos:pos+part2Len]...)
		pos += part2Len
	}
	// auth plugin name (null-terminated)
	if pos < len(payload) {
		end := bytes.IndexByte(payload[pos:], 0)
		if end > 0 {
			g.AuthPluginName = string(payload[pos : pos+end])
		}
	}
	return g, authData, nil
}

// tryAuth 尝试 MySQL 认证
func (c *MySQLChecker) tryAuth(host, port int, user, pwd string, authData []byte, greeting *mysqlGreeting) bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), c.timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(c.timeout))

	// 读取并丢弃握手包
	header := make([]byte, 4)
	if _, err := readFull(conn, header); err != nil {
		return false
	}
	pktLen := int(header[0]) | int(header[1])<<8 | int(header[2])<<16
	if pktLen <= 0 || pktLen > 1024*1024 {
		return false
	}
	if _, err := readFull(conn, make([]byte, pktLen)); err != nil {
		return false
	}

	// 构造登录请求
	var buf bytes.Buffer
	// capability flags (4 bytes, little-endian): CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_LONG_PASSWORD
	caps := uint32(0x00008000 | 0x00002000 | 0x00000001)
	buf.WriteByte(byte(caps))
	buf.WriteByte(byte(caps >> 8))
	buf.WriteByte(byte(caps >> 16))
	buf.WriteByte(byte(caps >> 24))
	// max packet size (4 bytes)
	buf.WriteByte(0xff)
	buf.WriteByte(0xff)
	buf.WriteByte(0xff)
	buf.WriteByte(0x00)
	// character set
	buf.WriteByte(33) // utf8
	// reserved (23 bytes)
	buf.Write(make([]byte, 23))
	// username (null-terminated)
	buf.WriteString(user)
	buf.WriteByte(0)
	// auth response (length-encoded)
	authResp := mysqlNativePasswordAuth(pwd, authData)
	if len(authResp) < 256 {
		buf.WriteByte(byte(len(authResp)))
		buf.Write(authResp)
	} else {
		// 简化：不支持超长 auth response
		return false
	}
	// database (empty)
	// auth plugin name (null-terminated)
	buf.WriteString("mysql_native_password")
	buf.WriteByte(0)

	// 构造完整包
	pkt := make([]byte, 4)
	pkt[0] = byte(len(buf.Bytes()))
	pkt[1] = byte(len(buf.Bytes()) >> 8)
	pkt[2] = byte(len(buf.Bytes()) >> 16)
	pkt[3] = 1 // sequence id = 1
	pkt = append(pkt, buf.Bytes()...)

	if _, err := conn.Write(pkt); err != nil {
		return false
	}

	// 读取响应
	respHeader := make([]byte, 4)
	if _, err := readFull(conn, respHeader); err != nil {
		return false
	}
	respLen := int(respHeader[0]) | int(respHeader[1])<<8 | int(respHeader[2])<<16
	if respLen <= 0 || respLen > 1024*1024 {
		return false
	}
	resp := make([]byte, respLen)
	if _, err := readFull(conn, resp); err != nil {
		return false
	}
	if len(resp) == 0 {
		return false
	}
	// 0x00 表示 OK 包（登录成功），0xFF 表示错误
	if resp[0] == 0x00 {
		return true
	}
	return false
}

// mysqlNativePasswordAuth 实现 mysql_native_password 认证算法
// SHA1(password) XOR SHA1(salt + SHA1(SHA1(password)))
func mysqlNativePasswordAuth(password string, salt []byte) []byte {
	if password == "" {
		return nil
	}
	hash1 := sha1.Sum([]byte(password))
	hash2 := sha1.Sum(hash1[:])
	concat := append(salt, hash2[:]...)
	hash3 := sha1.Sum(concat)
	result := make([]byte, len(hash1))
	for i := range hash1 {
		result[i] = hash1[i] ^ hash3[i]
	}
	return result
}

// readFull 读取完整字节
func readFull(conn net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

// ToVulnerability 转为漏洞
func (r *MySQLCheckResult) ToVulnerability() *core.Vulnerability {
	if !r.Anonymous && !r.WeakCred {
		return nil
	}
	severity := "high"
	name := "MySQL 弱口令"
	if r.Anonymous {
		severity = "critical"
		name = "MySQL 未授权访问"
	}
	return &core.Vulnerability{
		Name:        name,
		Severity:    severity,
		Category:    "Database",
		Target:      fmt.Sprintf("%s:%d", r.Host, r.Port),
		Evidence:    fmt.Sprintf("user=%s password=%s version=%s", r.Username, r.Password, r.Version),
		Description: fmt.Sprintf("MySQL 服务 %s:%d 可通过 %s/%s 登录（版本 %s），可读取/篡改数据库内容", r.Host, r.Port, r.Username, r.Password, r.Version),
		Remediation: "为 root 设置强密码；禁止 root 远程登录；限制 3306 端口仅内网；使用最小权限账号；启用 binlog 审计。",
		References:  []string{"https://owasp.org/www-community/vulnerabilities/Password_Management_Hardcoded_Password"},
		Discovered:  time.Now().Unix(),
	}
}

// MySQLVersionVulns MySQL 版本相关漏洞
var MySQLVersionVulns = []struct {
	MinVersion string
	MaxVersion string
	CVE        string
	Desc       string
}{
	{"5.7.0", "5.7.27", "CVE-2019-2805", "MySQL Server Server: Replication 漏洞"},
	{"5.7.0", "5.7.28", "CVE-2019-2974", "MySQL Server Server: Optimizer 漏洞"},
	{"8.0.0", "8.0.18", "CVE-2019-2974", "MySQL Server Server: Optimizer 漏洞"},
	{"5.6.0", "5.6.45", "CVE-2019-2805", "MySQL Server Server: Replication 漏洞"},
}

// CheckVersionVulns 检查版本相关漏洞
func (r *MySQLCheckResult) CheckVersionVulns() []core.Vulnerability {
	if r.Version == "" {
		return nil
	}
	var vulns []core.Vulnerability
	for _, v := range MySQLVersionVulns {
		if versionInRange(r.Version, v.MinVersion, v.MaxVersion) {
			vulns = append(vulns, core.Vulnerability{
				Name:        v.CVE,
				Severity:    "medium",
				Category:    "CVE",
				Target:      fmt.Sprintf("%s:%d", r.Host, r.Port),
				Evidence:    fmt.Sprintf("version=%s range=%s-%s", r.Version, v.MinVersion, v.MaxVersion),
				Description: v.Desc,
				CVE:         v.CVE,
				Remediation: "升级到 MySQL 最新稳定版本；关注 Oracle CPU 季度补丁。",
				Discovered:  time.Now().Unix(),
			})
		}
	}
	return vulns
}

// versionInRange 简化版本范围判断
func versionInRange(version, minV, maxV string) bool {
	vParts := parseVersionParts(version)
	minParts := parseVersionParts(minV)
	maxParts := parseVersionParts(maxV)
	if compareVer(vParts, minParts) < 0 {
		return false
	}
	if compareVer(vParts, maxParts) > 0 {
		return false
	}
	return true
}

func parseVersionParts(v string) []int {
	parts := strings.Split(v, ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		n := 0
		for _, c := range p {
			if c >= '0' && c <= '9' {
				n = n*10 + int(c-'0')
			} else {
				break
			}
		}
		out = append(out, n)
	}
	return out
}

func compareVer(a, b []int) int {
	maxLen := len(a)
	if len(b) > maxLen {
		maxLen = len(b)
	}
	for i := 0; i < maxLen; i++ {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x < y {
			return -1
		}
		if x > y {
			return 1
		}
	}
	return 0
}
