# Checklist

## 阶段 1: MVP 骨架

- [ ] Wails v2 工程结构完整,`main.go`/`wails.json`/`go.mod` 齐全
- [ ] `wails dev` 能启动开发模式,桌面窗口正常显示
- [ ] 前端 React + TS + Antd 工程可独立 `npm run dev` 启动
- [ ] `frontend/src/wailsjs/go/main/index.ts` 包含全部后端绑定方法 TS 声明
- [ ] `backend/app.go` 声明 spec 5.1-5.7 节点全部绑定方法(可临时返回 not implemented)
- [ ] `backend/types/types.go` 定义全部共享类型
- [ ] `go build ./...` 通过,无未定义符号
- [ ] 日志系统实现内存环形缓冲(默认 20MB)+ WebSocket 推送
- [ ] 全局搜索无 `log.Printf`、`fmt.Fprintf(os.File)` 等写文件代码
- [ ] 配置管理支持加载/保存,扫描策略含安全/正常/激进三档
- [ ] `backend/embed/` 下含 fingerprints.json、waf_signatures.json、default_wordlist.txt、payloads/ 目录
- [ ] `//go:embed` 正确加载内嵌资源
- [ ] 工具函数库(random/hash/fileutil/stringutil)含单元测试
- [ ] 网络基础库(dialer/socks5/http_proxy/resolver/connection_pool)可经代理访问外部

## 阶段 2: 核心扫描能力

- [ ] 主动扫描调度器支持任务队列、协程池、并发控制、超时
- [ ] `StartActiveScan`/`StopScan`/`PauseScan`/`ResumeScan`/`GetScanStatus`/`GetScanResults` 全部实现
- [ ] 端口扫描在 Linux/macOS 用 SYN 半连接,Windows 降级到 connect 扫描(条件编译)
- [ ] 服务识别基于指纹库,可识别 80/443/22 等常见端口服务
- [ ] 存活探测支持 ICMP/TCP/HTTP 三种方式
- [ ] 插件加载器与注册表可枚举/筛选插件
- [ ] 至少 15 个基础漏洞插件实现完整检测逻辑,无 `TODO`/`panic("not implemented")`
- [ ] 每个插件针对本地靶机能正确检出漏洞
- [ ] Payload 生成器可产生 N 个变种 Payload
- [ ] 被动 HTTP 代理监听器支持 CONNECT 隧道
- [ ] Burp 联动支持上游/下游两种模式
- [ ] httpx 管道输入可接收数据流
- [ ] 被动分析器可从流量中提取 URL/参数/Header/Cookie 并匹配规则
- [ ] `StartPassiveProxy`/`StopPassiveProxy`/`GetPassiveTraffic`/`ConnectHttpxPipeline` 全部实现
- [ ] 报告生成器支持 HTML/JSON 导出
- [ ] `GenerateReport`/`ExportReport` 实现并写入用户指定路径

## 阶段 3: WAF 绕过与隧道

- [ ] WAF 指纹识别覆盖 Cloudflare、AWS WAF、ModSecurity、阿里云、长亭等 30+ WAF
- [ ] `DetectWAF` 返回 WafInfo(含类型、置信度)
- [ ] Evasion Pipeline DSL 支持大小写变换、关键字替换、HPP、分块传输、协议混淆、Content-Type 切换、分片注入
- [ ] `GenerateEvasionPipeline`/`TestEvasion` 实现
- [ ] HTTP 隧道含客户端与服务端,支持自动重连与加密压缩
- [ ] DNS 隧道含内置简化 DNS 服务端,可传输小量数据
- [ ] ICMP 隧道在 Linux root 下可运行,Windows/macOS 优雅降级
- [ ] WebSocket 隧道支持双向通信
- [ ] SSH 隧道基于 golang.org/x/crypto/ssh 实现动态端口转发
- [ ] 隧道管理器支持建立、维持、自动重连、熔断、状态推送
- [ ] `CreateTunnel`/`DestroyTunnel`/`ListTunnels` 实现

## 阶段 4: 协议引擎

- [ ] 协议工厂注册表含统一 Protocol 接口(Name/Parse/Build/Fuzz/Identify)
- [ ] `ParseProtocolData`/`BuildProtocolPacket` 实现
- [ ] 链路层协议 ≥ 10 个,每个含解析/构建/模糊/识别
- [ ] 网络层协议 ≥ 10 个
- [ ] 传输层协议 ≥ 5 个
- [ ] 隧道/VPN 协议 ≥ 8 个
- [ ] 路由协议 ≥ 5 个
- [ ] 应用层协议 - Web 类 ≥ 15 个
- [ ] 应用层协议 - 邮件/消息类 ≥ 15 个
- [ ] 应用层协议 - 文件传输/远程登录类 ≥ 15 个
- [ ] 应用层协议 - 数据库类 ≥ 15 个
- [ ] 应用层协议 - IoT/工业控制类 ≥ 15 个
- [ ] 应用层协议 - 多媒体/认证/其他类 ≥ 15 个
- [ ] 应用层协议 - 区块链/容器/其他类 ≥ 15 个
- [ ] 协议总数 ≥ 200,每个文件平均 ≥ 500 行

## 阶段 5: 编解码库

- [ ] 编解码注册表含 Codec 接口与链式编解码
- [ ] `EncodeData`/`DecodeData`/`AutoDetectEncoding` 实现
- [ ] Base 家族编解码器 ≥ 15 个
- [ ] 字符编码 ≥ 20 个
- [ ] 压缩编解码 ≥ 7 个
- [ ] 经典密码 ≥ 8 个
- [ ] 哈希与序列化 ≥ 15 个
- [ ] 其他编码 ≥ 15 个
- [ ] 编解码器总数 ≥ 100,每个有单元测试
- [ ] 混合编码链支持 `base64(gzip(json(data)))` 风格,UI 可配置

## 阶段 6: 漏洞插件

- [ ] SQLi 系列变体 ≥ 20 个
- [ ] XSS 系列变体 ≥ 15 个
- [ ] 命令注入系列变体 ≥ 10 个
- [ ] SSRF/XXE/反序列化系列 ≥ 20 个
- [ ] 认证/会话/权限类插件 ≥ 30 个
- [ ] 信息泄露/配置错误类插件 ≥ 30 个
- [ ] 服务/组件特定漏洞插件 ≥ 40 个
- [ ] 协议层漏洞插件 ≥ 20 个
- [ ] 插件总数 ≥ 200,每个有最小验证用例

## 阶段 7: 前端 UI

- [ ] Layout + Sidebar 实现暗黑/明亮主题切换
- [ ] Dashboard 展示扫描状态、漏洞统计、吞吐量、活跃目标、最新日志流
- [ ] ScannerControl 完整扫描流程可从前端操作
- [ ] PassiveListener 被动代理可启停并展示流量
- [ ] LiveLogs 日志实时推送并支持筛选/搜索/锁定滚动
- [ ] WafBypassPanel 拖拽式 Pipeline 编辑器可生成并测试
- [ ] TunnelManager 隧道可从前端创建/销毁/查看状态
- [ ] ProtocolInspector 任一协议可解析并展示树形字段
- [ ] CodecToolbox 链式编解码实时预览
- [ ] ReportPanel 报告可生成并导出 HTML/JSON/PDF
- [ ] SettingsPanel 设置可保存并生效
- [ ] 所有文件操作使用操作系统原生对话框,无命令行窗口弹出

## 阶段 8: 打磨与跨平台

- [ ] Linux 下 `wails build` 生成单一可执行文件,双击运行无终端窗口
- [ ] 跨平台条件编译问题已修复
- [ ] 协程池限制最大并发,所有扫描任务设置超时
- [ ] 长时间扫描内存稳定,无泄漏
- [ ] `README.md` 含编译、运行、使用说明
- [ ] 每个 `.go` 文件头含简要描述,导出函数有文档注释
- [ ] 全局搜索无 `TODO`/`panic("not implemented")` 占位
- [ ] Go 代码总行数接近 20 万行目标(允许 80%+ 进度作为本会话交付)
- [ ] 协议数 ≥ 200、插件数 ≥ 200、编解码器数 ≥ 100
