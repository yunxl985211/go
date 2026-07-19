// httpx_connector.go 实现无影扫描器与 httpx 工具的管道联动,
// 将 httpx 的输出(URL 列表或 JSON 结果)转换为 HTTP GET 事务,
// 推送到 trafficChan 供被动分析器处理。
//
// 支持三种输入模式:
//   - stdin: 从标准输入读取 URL 列表(每行一个 URL)
//   - json:  从标准输入解析 httpx JSON 输出(每行一个 JSON 对象,提取 "url" 字段)
//   - file:  从用户指定的文件路径读取 URL 列表(仅在用户主动选择时允许读取文件)
//
// 文件路径通过 SetFilePath 设置,默认空。stdin/json 模式不读取文件。
package passive

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"

	"shadowless/backend/logger"
	"shadowless/backend/types"
)

// httpxLineBuffer 是单行读取的最大缓冲字节数,允许长 URL 输入。
const httpxLineBuffer = 1 * 1024 * 1024

// HttpxConnector 是 httpx 管道输入连接器,从 stdin/json/file 读取 URL
// 并将其转换为 HTTP GET 事务推送到 trafficChan 供被动分析器处理。
//
// HttpxConnector 持有 trafficChan 引用与可选的文件路径;每次 Connect 调用
// 都会读取一次输入并推送事务,可重复调用以处理多批输入。
type HttpxConnector struct {
	// trafficChan 推送事务的通道(由 PassiveScanner 提供)。
	trafficChan chan<- *types.HTTPTransaction
	// logger 统一日志中心,严禁使用 log.Printf。
	logger *logger.Hub
	// filePath file 模式下读取的文件路径,需通过 SetFilePath 设置。
	filePath string
	// input stdin/json 模式下的输入源,默认 os.Stdin。可在测试中替换。
	input io.Reader
}

// NewHttpxConnector 创建一个新的 HttpxConnector 实例。
// trafficChan 为推送事务的通道;log 为 nil 时使用 logger.Default()。
func NewHttpxConnector(trafficChan chan<- *types.HTTPTransaction, log *logger.Hub) *HttpxConnector {
	if log == nil {
		log = logger.Default()
	}
	return &HttpxConnector{
		trafficChan: trafficChan,
		logger:      log,
		input:       os.Stdin,
	}
}

// SetFilePath 设置 file 模式下要读取的文件路径。
// 调用方应在 Connect("file") 之前调用此方法;否则 Connect("file") 返回错误。
// 此方法是被动扫描中唯一允许用户主动选择读取本地文件的入口。
func (c *HttpxConnector) SetFilePath(path string) {
	c.filePath = path
}

// SetInput 替换 stdin/json 模式下的输入源,主要用于测试。
// 调用方传入 nil 时恢复为 os.Stdin。
func (c *HttpxConnector) SetInput(r io.Reader) {
	if r == nil {
		c.input = os.Stdin
		return
	}
	c.input = r
}

// Connect 按指定输入类型读取 URL 并推送为 HTTP GET 事务到 trafficChan。
//
// inputType 取值:
//   - "stdin": 从标准输入读取 URL 列表(每行一个 URL)
//   - "json":  从标准输入解析 httpx JSON 输出(每行一个 JSON 对象,提取 "url" 字段)
//   - "file":  从 SetFilePath 指定的文件路径读取 URL 列表(每行一个 URL)
//
// 对每个 URL 构造一个 HTTP GET 事务推送到 trafficChan。
// 输入类型不合法或读取失败时返回错误。
func (c *HttpxConnector) Connect(inputType string) error {
	if c.trafficChan == nil {
		return errors.New("passive.httpx: nil traffic channel")
	}
	switch inputType {
	case "stdin":
		return c.readFromReader(c.input, false)
	case "json":
		return c.readFromReader(c.input, true)
	case "file":
		if strings.TrimSpace(c.filePath) == "" {
			return errors.New("passive.httpx: file path not set, call SetFilePath first")
		}
		f, err := os.Open(c.filePath)
		if err != nil {
			return fmt.Errorf("passive.httpx: open file %q: %w", c.filePath, err)
		}
		defer f.Close()
		c.logger.Info("passive.httpx", fmt.Sprintf("reading URLs from file: %s", c.filePath))
		return c.readFromReader(f, false)
	default:
		return fmt.Errorf("passive.httpx: unsupported inputType %q", inputType)
	}
}

// readFromReader 逐行读取输入,对每个 URL 构造 HTTP GET 事务并推送。
// asJSON 为 true 时每行解析为 JSON 对象并提取 "url" 字段。
// 空行与解析失败的 JSON 行会被静默跳过,不影响其他行处理。
func (c *HttpxConnector) readFromReader(r io.Reader, asJSON bool) error {
	if r == nil {
		return errors.New("passive.httpx: nil input reader")
	}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), httpxLineBuffer)
	count := 0
	skipped := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		urlStr := line
		if asJSON {
			var obj map[string]interface{}
			if err := json.Unmarshal([]byte(line), &obj); err != nil {
				c.logger.Debug("passive.httpx",
					fmt.Sprintf("skip invalid json line: %v", err))
				skipped++
				continue
			}
			u, ok := obj["url"].(string)
			if !ok || u == "" {
				skipped++
				continue
			}
			urlStr = u
		}
		// 自动补全 scheme,默认 http。
		lower := strings.ToLower(urlStr)
		if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
			urlStr = "http://" + urlStr
		}
		tx := &types.HTTPTransaction{
			ID:        uuid.NewString(),
			Method:    "GET",
			URL:       urlStr,
			Headers:   map[string]string{"User-Agent": "shadowless-httpx-connector"},
			Timestamp: time.Now(),
		}
		c.pushTransaction(tx)
		count++
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("passive.httpx: read input: %w", err)
	}
	c.logger.Info("passive.httpx",
		fmt.Sprintf("imported %d URLs (skipped %d invalid lines)", count, skipped))
	return nil
}

// pushTransaction 非阻塞地将事务推送到 trafficChan。
// 通道满时丢弃事务并记录 WARN 日志,避免阻塞 httpx 输入处理。
func (c *HttpxConnector) pushTransaction(tx *types.HTTPTransaction) {
	if c.trafficChan == nil || tx == nil {
		return
	}
	select {
	case c.trafficChan <- tx:
	default:
		c.logger.Warn("passive.httpx", "traffic channel full, transaction dropped")
	}
}
