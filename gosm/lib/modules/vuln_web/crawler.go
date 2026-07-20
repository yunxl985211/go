// Package vuln_web Web 漏洞检测模块。
//
// crawler.go 简易 Web 爬虫：使用 goquery 提取页面链接、表单及参数，
// 为后续漏洞扫描器提供目标输入点列表。所有结果驻留内存。
package vuln_web

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/PuerkitoBio/goquery"

	"gosm/lib/utils"
)

// FormField 表单字段
type FormField struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// FormInfo 表单信息
type FormInfo struct {
	Action   string      `json:"action"`
	Method   string      `json:"method"`
	Fields   []FormField `json:"fields"`
	HasCSRF  bool        `json:"hasCsrf"`
	SourceURL string     `json:"sourceUrl"`
}

// CrawlResult 单页爬取结果
type CrawlResult struct {
	URL       string     `json:"url"`
	Title     string     `json:"title"`
	Status    int        `json:"status"`
	Links     []string   `json:"links"`
	Forms     []FormInfo `json:"forms"`
	Params    []string   `json:"params"`
	StaticRes []string   `json:"staticResources"`
}

// Crawler 爬虫
type Crawler struct {
	client    *http.Client
	maxDepth  int
	maxPages  int
	visited   map[string]bool
	mu        sync.Mutex
	userAgent string
}

// NewCrawler 创建爬虫
func NewCrawler(timeout time.Duration, maxDepth, maxPages int) *Crawler {
	if maxDepth <= 0 {
		maxDepth = 3
	}
	if maxPages <= 0 {
		maxPages = 50
	}
	return &Crawler{
		client:    utils.NewHTTPClient(timeout),
		maxDepth:  maxDepth,
		maxPages:  maxPages,
		visited:   make(map[string]bool),
		userAgent: utils.RandomUserAgent(),
	}
}

// Crawl 从入口 URL 开始爬取
func (c *Crawler) Crawl(entryURL string) ([]CrawlResult, error) {
	var results []CrawlResult
	base, err := url.Parse(entryURL)
	if err != nil {
		return nil, fmt.Errorf("invalid entry url: %w", err)
	}
	queue := []struct {
		url   string
		depth int
	}{{entryURL, 0}}

	for len(queue) > 0 && len(results) < c.maxPages {
		item := queue[0]
		queue = queue[1:]

		c.mu.Lock()
		if c.visited[item.url] {
			c.mu.Unlock()
			continue
		}
		c.visited[item.url] = true
		c.mu.Unlock()

		if item.depth > c.maxDepth {
			continue
		}

		res, err := c.fetchPage(item.url)
		if err != nil || res == nil {
			continue
		}
		results = append(results, *res)

		if item.depth < c.maxDepth {
			for _, link := range res.Links {
				absLink := resolveURL(base, link)
				if absLink != "" && sameHost(base, absLink) {
					queue = append(queue, struct {
						url   string
						depth int
					}{absLink, item.depth + 1})
				}
			}
		}
	}
	return results, nil
}

// fetchPage 抓取并解析单个页面
func (c *Crawler) fetchPage(rawURL string) (*CrawlResult, error) {
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return &CrawlResult{URL: rawURL, Status: resp.StatusCode}, nil
	}

	doc, err := goquery.NewDocumentFromReader(resp.Body)
	if err != nil {
		return &CrawlResult{URL: rawURL, Status: resp.StatusCode}, nil
	}

	result := &CrawlResult{
		URL:    rawURL,
		Status: resp.StatusCode,
		Title:  strings.TrimSpace(doc.Find("title").First().Text()),
	}

	// 提取链接
	doc.Find("a[href]").Each(func(_ int, s *goquery.Selection) {
		if href, ok := s.Attr("href"); ok && href != "" {
			result.Links = append(result.Links, href)
		}
	})

	// 提取静态资源
	doc.Find("link[href], script[src], img[src]").Each(func(_ int, s *goquery.Selection) {
		if src, ok := s.Attr("href"); ok && src != "" {
			result.StaticRes = append(result.StaticRes, src)
		}
		if src, ok := s.Attr("src"); ok && src != "" {
			result.StaticRes = append(result.StaticRes, src)
		}
	})

	// 提取表单
	doc.Find("form").Each(func(_ int, s *goquery.Selection) {
		form := FormInfo{
			Action:     getAttr(s, "action"),
			Method:     strings.ToUpper(getAttr(s, "method")),
			SourceURL:  rawURL,
		}
		if form.Method == "" {
			form.Method = "GET"
		}
		s.Find("input, select, textarea").Each(func(_ int, f *goquery.Selection) {
			field := FormField{
				Name:  getAttr(f, "name"),
				Type:  getAttr(f, "type"),
				Value: getAttr(f, "value"),
			}
			if field.Type == "" {
				field.Type = "text"
			}
			if field.Name != "" {
				form.Fields = append(form.Fields, field)
				if strings.Contains(strings.ToLower(field.Name), "csrf") ||
					strings.Contains(strings.ToLower(field.Name), "token") {
					form.HasCSRF = true
				}
			}
		})
		result.Forms = append(result.Forms, form)
	})

	// 从 URL 提取参数
	if u, err := url.Parse(rawURL); err == nil {
		for k := range u.Query() {
			result.Params = append(result.Params, k)
		}
	}

	return result, nil
}

// resolveURL 将相对 URL 解析为绝对 URL
func resolveURL(base *url.URL, href string) string {
	if href == "" || strings.HasPrefix(href, "#") ||
		strings.HasPrefix(href, "javascript:") ||
		strings.HasPrefix(href, "mailto:") {
		return ""
	}
	rel, err := url.Parse(href)
	if err != nil {
		return ""
	}
	return base.ResolveReference(rel).String()
}

// sameHost 判断是否同主机
func sameHost(base *url.URL, other string) bool {
	u, err := url.Parse(other)
	if err != nil {
		return false
	}
	return u.Host == base.Host
}

// getAttr 安全获取属性
func getAttr(s *goquery.Selection, name string) string {
	v, _ := s.Attr(name)
	return v
}
