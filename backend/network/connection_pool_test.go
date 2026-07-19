package network

import (
	"net"
	"sync"
	"testing"
	"time"

	"shadowless/backend/logger"
)

// fakeConn 是用于测试的最小 net.Conn 实现,仅记录 Close 调用。
type fakeConn struct {
	closed bool
	addr   string
}

func (f *fakeConn) Read(b []byte) (n int, err error)   { return 0, nil }
func (f *fakeConn) Write(b []byte) (n int, err error)  { return len(b), nil }
func (f *fakeConn) Close() error                       { f.closed = true; return nil }
func (f *fakeConn) LocalAddr() net.Addr                { return nil }
func (f *fakeConn) RemoteAddr() net.Addr               { return nil }
func (f *fakeConn) SetDeadline(t time.Time) error      { return nil }
func (f *fakeConn) SetReadDeadline(t time.Time) error  { return nil }
func (f *fakeConn) SetWriteDeadline(t time.Time) error { return nil }

// TestConnectionPoolReuse 验证 Put 后再 Get 能复用同一连接。
func TestConnectionPoolReuse(t *testing.T) {
	var dialCount int
	dialer := func(network, addr string) (net.Conn, error) {
		dialCount++
		return &fakeConn{addr: addr}, nil
	}
	pool := NewConnectionPool(0, 0, dialer, logger.NewHub(0))
	defer pool.Close()

	addr := "example.com:80"
	c1, err := pool.Get(addr)
	if err != nil {
		t.Fatalf("Get error: %v", err)
	}
	if dialCount != 1 {
		t.Errorf("expected 1 dial, got %d", dialCount)
	}

	// 归还后再取,应复用而非重新拨号。
	pool.Put(addr, c1)
	c2, err := pool.Get(addr)
	if err != nil {
		t.Fatalf("Get error: %v", err)
	}
	if dialCount != 1 {
		t.Errorf("expected reuse (dial count still 1), got %d", dialCount)
	}
	if c2 != c1 {
		t.Error("expected same conn instance, got different")
	}
	_ = c2.Close()
}

// TestConnectionPoolMaxIdle 验证超过 maxIdle 的归还连接会被关闭。
func TestConnectionPoolMaxIdle(t *testing.T) {
	var dialCount int
	dialer := func(network, addr string) (net.Conn, error) {
		dialCount++
		return &fakeConn{addr: addr}, nil
	}
	pool := NewConnectionPool(2, 0, dialer, logger.NewHub(0))
	defer pool.Close()

	addr := "host:80"
	conns := make([]net.Conn, 5)
	for i := range conns {
		c, err := pool.Get(addr)
		if err != nil {
			t.Fatalf("Get error: %v", err)
		}
		conns[i] = c
	}
	// 归还 5 个,只有前 2 个会被保留,后 3 个应被关闭。
	for _, c := range conns {
		pool.Put(addr, c)
	}
	// 验证后 3 个已关闭。
	for i, c := range conns[2:] {
		fc := c.(*fakeConn)
		if !fc.closed {
			t.Errorf("conn at index %d should be closed (over maxIdle)", i+2)
		}
	}
	// 验证前 2 个未关闭。
	for i, c := range conns[:2] {
		fc := c.(*fakeConn)
		if fc.closed {
			t.Errorf("conn at index %d should NOT be closed", i)
		}
	}
}

// TestConnectionPoolExpiredCleanup 验证过期空闲连接被清理。
func TestConnectionPoolExpiredCleanup(t *testing.T) {
	var dialCount int
	dialer := func(network, addr string) (net.Conn, error) {
		dialCount++
		return &fakeConn{addr: addr}, nil
	}
	// 使用 100ms 空闲超时。
	pool := NewConnectionPool(10, 100*time.Millisecond, dialer, logger.NewHub(0))
	defer pool.Close()

	addr := "host:80"
	c, err := pool.Get(addr)
	if err != nil {
		t.Fatalf("Get error: %v", err)
	}
	pool.Put(addr, c)

	// 等待空闲超时。
	time.Sleep(200 * time.Millisecond)

	// 触发清理:由于 Get 内部会丢弃过期连接,这里再次 Get 应触发新拨号。
	c2, err := pool.Get(addr)
	if err != nil {
		t.Fatalf("Get error: %v", err)
	}
	if dialCount != 2 {
		t.Errorf("expected 2 dials (expired conn discarded), got %d", dialCount)
	}
	if c2 == c {
		t.Error("expected new conn, got expired one")
	}

	// 验证原 conn 已被关闭。
	fc := c.(*fakeConn)
	if !fc.closed {
		t.Error("expired conn should have been closed")
	}
	_ = c2.Close()
}

// TestConnectionPoolPutAfterClose 验证 Close 后 Put 直接关闭连接。
func TestConnectionPoolPutAfterClose(t *testing.T) {
	dialer := func(network, addr string) (net.Conn, error) {
		return &fakeConn{addr: addr}, nil
	}
	pool := NewConnectionPool(0, 0, dialer, logger.NewHub(0))

	c, err := pool.Get("host:80")
	if err != nil {
		t.Fatalf("Get error: %v", err)
	}
	pool.Close()
	pool.Put("host:80", c)

	fc := c.(*fakeConn)
	if !fc.closed {
		t.Error("conn should be closed after pool.Close + Put")
	}
}

// TestConnectionPoolGetAfterClose 验证 Close 后 Get 返回错误。
func TestConnectionPoolGetAfterClose(t *testing.T) {
	dialer := func(network, addr string) (net.Conn, error) {
		return &fakeConn{addr: addr}, nil
	}
	pool := NewConnectionPool(0, 0, dialer, logger.NewHub(0))
	pool.Close()

	_, err := pool.Get("host:80")
	if err == nil {
		t.Error("expected error from Get after Close, got nil")
	}
}

// TestConnectionPoolCloseClosesIdle 验证 Close 关闭所有缓存的空闲连接。
func TestConnectionPoolCloseClosesIdle(t *testing.T) {
	dialer := func(network, addr string) (net.Conn, error) {
		return &fakeConn{addr: addr}, nil
	}
	pool := NewConnectionPool(10, 0, dialer, logger.NewHub(0))

	conns := make([]*fakeConn, 3)
	for i := range conns {
		c, _ := pool.Get("host:80")
		conns[i] = c.(*fakeConn)
		pool.Put("host:80", c)
	}

	pool.Close()

	for i, fc := range conns {
		if !fc.closed {
			t.Errorf("conn %d not closed by pool.Close", i)
		}
	}
}

// TestConnectionPoolDoubleClose 验证重复 Close 是安全的。
func TestConnectionPoolDoubleClose(t *testing.T) {
	pool := NewConnectionPool(0, 0, nil, logger.NewHub(0))
	pool.Close()
	// 再次 Close 不应 panic。
	pool.Close()
}

// TestConnectionPoolStats 验证 Stats 返回正确的统计信息。
func TestConnectionPoolStats(t *testing.T) {
	dialer := func(network, addr string) (net.Conn, error) {
		return &fakeConn{addr: addr}, nil
	}
	pool := NewConnectionPool(10, 0, dialer, logger.NewHub(0))
	defer pool.Close()

	c1, _ := pool.Get("a:80")
	c2, _ := pool.Get("b:80")
	pool.Put("a:80", c1)
	pool.Put("b:80", c2)

	total, addrs := pool.Stats()
	if total != 2 {
		t.Errorf("total idle = %d, want 2", total)
	}
	if addrs != 2 {
		t.Errorf("addrs = %d, want 2", addrs)
	}
}

// TestConnectionPoolConcurrent 验证并发 Get/Put 不出竞态。
func TestConnectionPoolConcurrent(t *testing.T) {
	dialer := func(network, addr string) (net.Conn, error) {
		return &fakeConn{addr: addr}, nil
	}
	pool := NewConnectionPool(20, 0, dialer, logger.NewHub(0))
	defer pool.Close()

	const goroutines = 20
	const iters = 50
	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			addr := "host:80"
			for j := 0; j < iters; j++ {
				c, err := pool.Get(addr)
				if err != nil {
					t.Errorf("goroutine %d iter %d Get error: %v", id, j, err)
					return
				}
				// 短暂持有后归还。
				pool.Put(addr, c)
			}
		}(i)
	}
	wg.Wait()
}

// TestConnectionPoolMultipleAddrs 验证不同 addr 的池互不影响。
func TestConnectionPoolMultipleAddrs(t *testing.T) {
	var dialCounts map[string]int = make(map[string]int)
	var mu sync.Mutex
	dialer := func(network, addr string) (net.Conn, error) {
		mu.Lock()
		dialCounts[addr]++
		mu.Unlock()
		return &fakeConn{addr: addr}, nil
	}
	pool := NewConnectionPool(10, 0, dialer, logger.NewHub(0))
	defer pool.Close()

	c1, _ := pool.Get("a:80")
	c2, _ := pool.Get("b:80")
	if c1 == c2 {
		t.Error("expected different conns for different addrs")
	}

	pool.Put("a:80", c1)
	pool.Put("b:80", c2)

	// 取 a 应复用 a 的连接,不拨新号。
	c3, _ := pool.Get("a:80")
	if c3 != c1 {
		t.Error("expected reuse for a:80")
	}
	c4, _ := pool.Get("b:80")
	if c4 != c2 {
		t.Error("expected reuse for b:80")
	}

	mu.Lock()
	defer mu.Unlock()
	if dialCounts["a:80"] != 1 {
		t.Errorf("a:80 dial count = %d, want 1", dialCounts["a:80"])
	}
	if dialCounts["b:80"] != 1 {
		t.Errorf("b:80 dial count = %d, want 1", dialCounts["b:80"])
	}
}
