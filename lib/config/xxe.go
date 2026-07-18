// Package config 文件 xxe.go：XXE 检测配置定义。
//
// 主要职责：
//   - 定义 XXE XML Payload 集
//   - 定义 Blind XXE 回调与远程 DTD 加载配置
package config

// XXEConfig 是 XXE 检测配置结构体。
type XXEConfig struct {
	Payloads      []string `json:"payloads"`       // XML Payload 集
	BlindCallback string   `json:"blind_callback"` // Blind XXE 回调地址
	DTDURL        string   `json:"dtd_url"`        // 远程 DTD 加载地址
}
