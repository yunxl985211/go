// Package gosm 是 Go Security Scanner 的主模块声明。
// GOSM 是一款基于 Go 后端 + Electron/Vue3 前端的跨平台图形化综合网络安全扫描工具。
module gosm

go 1.22

require (
	github.com/google/gopacket v1.1.19
	github.com/panjf2000/ants/v2 v2.10.0
	github.com/valyala/fasthttp v1.55.0
	golang.org/x/crypto v0.24.0
	golang.org/x/sys v0.21.0
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/andybalholm/brotli v1.1.0 // indirect
	github.com/klauspost/compress v1.17.9 // indirect
	github.com/valyala/bytebufferpool v1.0.0 // indirect
)
