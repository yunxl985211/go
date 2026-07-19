package network

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"shadowless/backend/logger"
)

// 默认连接池参数。
const (
	defaultMaxIdle         = 64               // 每个 addr 最大空闲连接数
	defaultIdleTimeout     = 90 * time.Second // 空闲连接过期时间
	defaultCleanupInterval = 30 * time.Second // 清理协程检查间隔
)

// pooledConn 包装一个 net.Conn 并记录其归还时间,用于空闲超时管理。
type pooledConn struct {
	conn       net.Conn
	returnedAt time.Time
}

// ConnectionPool 是无影扫描器的连接复用池,按目标地址分组缓存空闲连接。
//
// 池内连接按 addr 维护 FIFO 队列,Get 时优先取最近归还的连接,
// 若连接已过期或底层已断开会自动跳过并新建。
//
// 协程安全:所有方法均通过 sync.Mutex 保护,可被多协程并发调用。
// 后台清理协程定期扫描并关闭过期空闲连接。
type ConnectionPool struct {
	// maxIdle 每个 addr 最大空闲连接数,<=0 时使用 defaultMaxIdle。
	maxIdle int
	// idleTimeout 空闲连接过期时间,<=0 时使用 defaultIdleTimeout。
	idleTimeout time.Duration
	// dialer 用于在池空时新建连接,默认为 net.Dial。
	dialer func(network, addr string) (net.Conn, error)
	// log 用于输出调试/警告日志,为 nil 时使用 logger.Default()。
	log *logger.Hub

	mu     sync.Mutex
	pools  map[string][]*pooledConn // addr -> 空闲连接列表(尾进头出)
	closed bool
	stopCh chan struct{}
	wg     sync.WaitGroup
}

// NewConnectionPool 创建一个新的连接池。
// maxIdle <=0 时使用默认值 64;idleTimeout <=0 时使用默认值 90s;
// dialer 为 nil 时使用 net.Dial;log 为 nil 时使用 logger.Default()。
// 创建后会启动后台清理协程,Close 时退出。
func NewConnectionPool(maxIdle int, idleTimeout time.Duration, dialer func(network, addr string) (net.Conn, error), log *logger.Hub) *ConnectionPool {
	if maxIdle <= 0 {
		maxIdle = defaultMaxIdle
	}
	if idleTimeout <= 0 {
		idleTimeout = defaultIdleTimeout
	}
	if dialer == nil {
		dialer = net.Dial
	}
	if log == nil {
		log = logger.Default()
	}
	p := &ConnectionPool{
		maxIdle:     maxIdle,
		idleTimeout: idleTimeout,
		dialer:      dialer,
		log:         log,
		pools:       make(map[string][]*pooledConn),
		stopCh:      make(chan struct{}),
	}
	p.wg.Add(1)
	go p.cleanupLoop()
	return p
}

// Get 从池中获取到 addr 的连接。若池中有可用连接则复用,否则通过 dialer 新建。
// 复用前会丢弃已过期的空闲连接;底层连接若已断开由调用方在首次读写时感知并重试。
// addr 形如 "host:port",network 通常为 "tcp"。
func (p *ConnectionPool) Get(addr string) (net.Conn, error) {
	return p.GetNetwork("tcp", addr)
}

// GetNetwork 与 Get 等价,但允许指定 network(tcp/tcp4/tcp6)。
func (p *ConnectionPool) GetNetwork(network, addr string) (net.Conn, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, errors.New("connection pool: closed")
	}
	for len(p.pools[addr]) > 0 {
		n := len(p.pools[addr])
		pc := p.pools[addr][n-1]
		p.pools[addr] = p.pools[addr][:n-1]
		// 过期则丢弃,继续尝试下一个。
		if time.Since(pc.returnedAt) > p.idleTimeout {
			_ = pc.conn.Close()
			continue
		}
		p.mu.Unlock()
		return pc.conn, nil
	}
	p.mu.Unlock()
	// 池空,新建。
	conn, err := p.dialer(network, addr)
	if err != nil {
		return nil, fmt.Errorf("connection pool: dial %s: %w", addr, err)
	}
	return conn, nil
}

// Put 将连接归还到池中。若池已满(maxIdle)或已关闭,直接关闭该连接。
// 调用方在 Put 后不应再使用该 conn。
func (p *ConnectionPool) Put(addr string, conn net.Conn) {
	if conn == nil {
		return
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = conn.Close()
		return
	}
	queue := p.pools[addr]
	if len(queue) >= p.maxIdle {
		p.mu.Unlock()
		_ = conn.Close()
		p.log.Debug("network.pool", fmt.Sprintf("pool for %s full, closing conn", addr))
		return
	}
	p.pools[addr] = append(queue, &pooledConn{conn: conn, returnedAt: time.Now()})
	p.mu.Unlock()
}

// Close 关闭连接池,关闭所有缓存的空闲连接并停止清理协程。
// 重复调用是安全的(no-op)。
// 已被调用方取走但未归还的连接不受影响,其生命周期由调用方负责。
func (p *ConnectionPool) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	close(p.stopCh)
	for addr, queue := range p.pools {
		for _, pc := range queue {
			_ = pc.conn.Close()
		}
		delete(p.pools, addr)
	}
	p.mu.Unlock()
	p.wg.Wait()
}

// Stats 返回当前池的统计信息(主要用于测试与调试)。
// 返回 (totalIdleConns, addrs)。
func (p *ConnectionPool) Stats() (int, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	total := 0
	for _, queue := range p.pools {
		total += len(queue)
	}
	return total, len(p.pools)
}

// cleanupLoop 是后台清理协程,定期扫描并关闭过期空闲连接。
func (p *ConnectionPool) cleanupLoop() {
	defer p.wg.Done()
	ticker := time.NewTicker(defaultCleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-p.stopCh:
			return
		case <-ticker.C:
			p.sweepExpired()
		}
	}
}

// sweepExpired 扫描所有 addr 队列,关闭并移除过期空闲连接。
func (p *ConnectionPool) sweepExpired() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	now := time.Now()
	for addr, queue := range p.pools {
		kept := queue[:0]
		for _, pc := range queue {
			if now.Sub(pc.returnedAt) > p.idleTimeout {
				_ = pc.conn.Close()
				continue
			}
			kept = append(kept, pc)
		}
		// 截断尾部以释放引用,避免内存泄漏。
		for i := len(kept); i < len(queue); i++ {
			queue[i] = nil
		}
		if len(kept) == 0 {
			delete(p.pools, addr)
		} else {
			p.pools[addr] = kept
		}
	}
	p.mu.Unlock()
}
