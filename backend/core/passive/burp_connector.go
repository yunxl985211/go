// burp_connector.go 实现无影扫描器与 Burp Suite 的双向联动,
// 通过包装 PassiveListener 实现两种集成模式:
//
//   - AsUpstream(无影作为 Burp 上游):
//     Browser → 无影 → Burp → Target
//     无影监听本地端口,将所有出站流量经 Burp 转发,便于 Burp 进一步改写或扫描。
//
//   - AsDownstream(无影作为 Burp 下游):
//     Browser → Burp → 无影 → Target
//     Burp 将其出站流量转发到无影,无影被动分析后直连目标获取响应。
//     该模式下无影不修改请求(被动模式)。
//
// BurpConnector 自身不维护连接状态,仅作为 PassiveListener 的配置入口。
package passive

import (
	"errors"
	"fmt"
	"strings"

	"shadowless/backend/logger"
)

// BurpConnector 是 Burp Suite 联动配置器,通过设置 PassiveListener
// 的上游代理与 upstreamBurp 标记,实现"无影作为 Burp 上游/下游"两种集成模式。
//
// BurpConnector 不持有连接状态,可被复用配置多个 listener。
type BurpConnector struct {
	// port Burp 联动时无影监听的本地端口。
	port int
	// logger 统一日志中心,严禁使用 log.Printf。
	logger *logger.Hub
}

// NewBurpConnector 创建一个新的 BurpConnector 实例。
// port 指定无影监听的本地端口;log 为 nil 时使用 logger.Default()。
func NewBurpConnector(port int, log *logger.Hub) *BurpConnector {
	if log == nil {
		log = logger.Default()
	}
	return &BurpConnector{port: port, logger: log}
}

// AsUpstream 配置 listener 为"无影作为 Burp 上游"模式,
// 即 Browser → 无影 → Burp → Target 流量路径。
//
// 无影监听本地端口,所有出站流量经 Burp (burpAddr) 转发到目标,
// Burp 可进一步改写/重放请求。upstreamBurp 标记设为 true,
// upstreamURL 设为 "http://<burpAddr>"。
//
// listener 为 nil 或 burpAddr 为空时返回错误。
// listener 已启动时返回错误。
func (c *BurpConnector) AsUpstream(listener *PassiveListener, burpAddr string) error {
	if listener == nil {
		return errors.New("passive.burp: nil listener")
	}
	if strings.TrimSpace(burpAddr) == "" {
		return errors.New("passive.burp: empty burpAddr")
	}
	upstreamURL := burpAddr
	if !strings.Contains(upstreamURL, "://") {
		upstreamURL = "http://" + upstreamURL
	}
	c.logger.Info("passive.burp",
		fmt.Sprintf("configuring listener as Burp upstream (port=%d, burp=%s)",
			c.port, burpAddr))
	return listener.Start(c.port, true, upstreamURL)
}

// AsDownstream 配置 listener 为"无影作为 Burp 下游"模式,
// 即 Browser → Burp → 无影 → Target 流量路径。
//
// Burp 将出站流量转发到无影,无影被动分析请求/响应,直连目标获取响应。
// 该模式下无影不修改请求(被动模式),upstreamBurp 标记设为 false,
// upstreamURL 留空。burpAddr 仅用于日志记录,不参与请求路由。
//
// listener 为 nil 时返回错误。listener 已启动时返回错误。
func (c *BurpConnector) AsDownstream(listener *PassiveListener, burpAddr string) error {
	if listener == nil {
		return errors.New("passive.burp: nil listener")
	}
	c.logger.Info("passive.burp",
		fmt.Sprintf("configuring listener as Burp downstream (port=%d, burp=%s, informational)",
			c.port, burpAddr))
	return listener.Start(c.port, false, "")
}

// Port 返回 BurpConnector 配置的本地监听端口。
func (c *BurpConnector) Port() int {
	return c.port
}
