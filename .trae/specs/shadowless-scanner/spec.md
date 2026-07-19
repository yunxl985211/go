# 无影(Shadowless)漏洞扫描器 Spec

> **范围声明**: 用户原始需求期望一次性生成约 20 万行 Go 代码(含 200+ 协议、200+ 插件、100+ 编解码器)。受单次会话输出能力限制,本规范将项目按 **MVP 优先级分层**,先交付可编译运行的核心骨架与关键模块,再通过多轮迭代逐步扩展协议/插件/编解码覆盖度。最终代码量目标保持 20 万行,但分阶段达成。

## Why

当前市面漏洞扫描工具大多依赖命令行操作,使用门槛高、WAF 绕过能力弱、协议覆盖有限。本产品旨在为安全测试人员提供一款**纯图形化、零命令行、无本地日志、强 WAF 绕过、广协议覆盖**的桌面端漏洞扫描器,支持与 Burp Suite、httpx 等工具联动,开箱即用。

## What Changes

- 新建 Wails v2 桌面应用工程,前端 React + TypeScript + Ant Design,后端纯 Go
- 实现**主动扫描引擎**: 目标管理、端口扫描、服务识别、漏洞检测调度、并发控制
- 实现**被动扫描引擎**: HTTP 正向代理监听、Burp 上游/下游联动、httpx 管道接入、被动分析规则
- 实现 **WAF 绕过模块**: 编码绕过、关键字替换、HPP、分块传输、协议混淆、WAF 指纹识别、Evasion Pipeline DSL
- 实现**隧道模块**: HTTP、DNS、ICMP、WebSocket、SSH 隧道及统一管理器
- 实现**协议引擎**: 分层分目录实现 200+ 协议(链路层/网络层/传输层/应用层),每个协议含解析/构建/模糊/识别
- 实现**编解码库**: 100+ 编解码器(Base 家族、字符编码、压缩、经典密码、序列化、混合编码链)
- 实现**漏洞检测插件**: 200+ 插件(SQLi、XSS、命令注入、SSRF、XXE、反序列化、未授权访问、JWT 弱签名等)
- 实现**日志系统**: 内存环形缓冲 + WebSocket 推送,严禁本地文件日志
- 实现**报告生成**: HTML/JSON/PDF(前端生成)导出
- 实现**前端 UI**: 仪表盘、主动扫描、被动监听、实时日志、WAF 绕过配置、隧道管理、协议检查器、编解码工具箱、报告、设置共 10 大模块
- 实现**内嵌资源**: 通过 `//go:embed` 嵌入指纹库、WAF 签名、字典、Payload
- **BREAKING**: 无,全新项目

## Impact

- Affected specs: 无(全新项目)
- Affected code: 
  - `/workspace/main.go`、`/workspace/wails.json`、`/workspace/go.mod`
  - `/workspace/frontend/**`(React + TS 全部前端源码)
  - `/workspace/backend/**`(全部 Go 后端源码)
  - `/workspace/build/**`(打包资源)
  - `/workspace/backend/embed/**`(内嵌资源)

## ADDED Requirements

### Requirement: 桌面应用骨架
系统 SHALL 提供 Wails v2 桌面应用骨架,前端 React + TypeScript + Ant Design,后端纯 Go,打包为单一可执行文件,双击运行无终端窗口,支持 Windows/macOS/Linux 三平台。

#### Scenario: 应用启动
- **WHEN** 用户双击可执行文件
- **THEN** 显示桌面窗口,无终端/CMD 窗口弹出
- **AND** 前端通过 Wails JS 绑定可调用后端 `app.go` 中声明的全部方法

#### Scenario: 跨平台编译
- **WHEN** 执行 `wails build` 
- **THEN** 在 Windows、macOS、Linux 任一平台生成对应可执行文件
- **AND** 同一份代码在三平台行为一致

### Requirement: 主动漏洞扫描
系统 SHALL 提供主动漏洞扫描能力,支持单个 URL、IP 段、域名列表、文件导入(内存处理)作为目标输入,执行存活探测→端口扫描→服务识别→漏洞检测的完整流程,支持安全/正常/激进三种扫描策略,可调节并发数与延迟。

#### Scenario: 启动主动扫描
- **WHEN** 前端调用 `StartActiveScan(targets, options)`
- **THEN** 返回 `scanID` 并启动后台协程调度
- **AND** 前端可通过 `GetScanStatus(scanID)` 查询状态、`GetScanResults(scanID)` 获取漏洞

#### Scenario: 扫描控制
- **WHEN** 前端调用 `PauseScan`/`ResumeScan`/`StopScan`
- **THEN** 扫描任务对应暂停/恢复/停止,状态实时同步

### Requirement: 被动漏洞扫描
系统 SHALL 提供被动扫描能力,作为 HTTP 正向代理监听本地端口,实时分析经过的 HTTP/HTTPS 流量,支持与 Burp Suite(上游/下游代理链)、httpx(管道输入)联动,从流量中提取 URL/参数/Header/Cookie 进行被动规则匹配。

#### Scenario: 启动被动代理
- **WHEN** 前端调用 `StartPassiveProxy(port, upstreamBurp, upstreamURL)`
- **THEN** 在指定端口启动 HTTP 正向代理
- **AND** 实时捕获流量并推送给被动分析器

#### Scenario: Burp 联动
- **WHEN** 配置 Burp 上游代理为无影监听端口
- **THEN** 无影作为中间人代理分析请求并转发
- **AND** 不修改请求内容(被动模式)

### Requirement: WAF 绕过模块
系统 SHALL 提供多维度 WAF 绕过能力,包括编码绕过、大小写变换、关键字替换、HPP、分块传输、协议混淆、Content-Type 切换、分片注入、隧道绕过,并通过 Evasion Pipeline DSL 让用户拖拽组合多个绕过步骤。系统 SHALL 内置 WAF 指纹识别(Cloudflare、AWS WAF、ModSecurity 等)动态调整策略。

#### Scenario: WAF 检测
- **WHEN** 前端调用 `DetectWAF(target)`
- **THEN** 返回 `WafInfo`(含 WAF 类型、置信度)
- **AND** 据此生成针对性 Evasion Pipeline

#### Scenario: Evasion Pipeline 测试
- **WHEN** 前端调用 `TestEvasion(originalReq, evasionSteps)`
- **THEN** 后端按 DSL 执行变换并重放请求
- **AND** 返回响应与是否绕过成功

### Requirement: 隧道模块
系统 SHALL 提供 HTTP、DNS、ICMP、WebSocket、SSH 五种隧道,将扫描流量封装在看似正常的协议中,统一管理器负责建立、维持、自动重连、加密压缩、熔断。

#### Scenario: 创建隧道
- **WHEN** 前端调用 `CreateTunnel(tunType, config)`
- **THEN** 返回 `tunnelID` 并启动隧道协程
- **AND** 隧道状态变化通过事件推送到前端

#### Scenario: 销毁隧道
- **WHEN** 前端调用 `DestroyTunnel(tunnelID)`
- **THEN** 隧道优雅关闭并释放资源

### Requirement: 协议引擎
系统 SHALL 实现 200+ 协议引擎,覆盖链路层、网络层、传输层、应用层,每个协议提供识别方法、解析器、构建器、模糊器(及适用时的状态机)。每个协议实现文件平均不低于 500 行。

#### Scenario: 协议解析
- **WHEN** 前端调用 `ParseProtocolData(protoName, data)`
- **THEN** 返回 `ParsedResult`(树形字段结构)

#### Scenario: 协议构建
- **WHEN** 前端调用 `BuildProtocolPacket(protoName, fields)`
- **THEN** 返回构造的二进制报文

### Requirement: 编解码库
系统 SHALL 实现 100+ 编解码算法(Base 家族、字符编码、压缩、经典密码、序列化、混合编码链),支持自动识别与链式操作,每个编码方法独立文件,实现完整的编码器和解码器。

#### Scenario: 链式编码
- **WHEN** 前端调用 `EncodeData(chain, input)`
- **THEN** 按 `chain` 顺序依次编码,返回最终字节

#### Scenario: 自动识别
- **WHEN** 前端调用 `AutoDetectEncoding(data)`
- **THEN** 返回可能的 `CodecStep` 链

### Requirement: 日志系统(无本地落盘)
系统 SHALL 严禁在本地文件系统生成任何日志文件,所有日志通过内存环形缓冲(默认 20MB)暂存,并通过 WebSocket 实时推送至前端。日志结构含时间戳、级别、来源模块、消息。

#### Scenario: 日志订阅
- **WHEN** 前端调用 `SubscribeLogs()`
- **THEN** 返回日志通道,前端实时接收 `LogEntry`

#### Scenario: 缓冲溢出
- **WHEN** 环形缓冲区超过阈值
- **THEN** 自动丢弃最旧日志,不导致内存溢出

### Requirement: 报告生成
系统 SHALL 支持扫描结束后手动导出 HTML、JSON、PDF(前端生成)报告,包含概览、漏洞列表、风险统计、修复建议,报告数据在内存组装,用户保存到选定路径。

#### Scenario: 生成报告
- **WHEN** 前端调用 `GenerateReport(scanID, format)`
- **THEN** 返回 `ReportData`

#### Scenario: 导出报告
- **WHEN** 前端调用 `ExportReport(scanID, format, savePath)`
- **THEN** 报告写入用户指定路径

### Requirement: 内嵌资源
系统 SHALL 通过 `//go:embed` 嵌入指纹库(`fingerprints.json`)、WAF 签名(`waf_signatures.json`)、字典(`default_wordlist.txt`)、Payload 库(`payloads/`),应用启动即用,用户无需下载额外文件。

#### Scenario: 启动加载
- **WHEN** 应用启动
- **THEN** 内嵌资源自动加载到全局变量
- **AND** 各模块可直接引用

### Requirement: 前端 UI
系统 SHALL 提供 10 大 UI 模块: 仪表盘、主动扫描、被动监听、实时日志、WAF 绕过配置、隧道管理、协议检查器、编解码工具箱、报告、设置。支持暗黑/明亮主题切换,所有文件操作使用操作系统原生对话框,不得弹出命令行窗口。

#### Scenario: 主题切换
- **WHEN** 用户切换主题
- **THEN** 全局主题立即生效

#### Scenario: 文件选择
- **WHEN** 用户触发文件选择
- **THEN** 弹出操作系统原生对话框
- **AND** 不弹出命令行窗口

## MODIFIED Requirements

无(全新项目)

## REMOVED Requirements

无(全新项目)

## 实施约束

1. **代码量目标**: 最终 Go 代码不低于 20 万行(含注释,空行约占 10%),通过多轮迭代达成,不在单次会话强求
2. **编译可用**: 每一阶段交付的代码必须可编译通过,无未定义符号
3. **无本地日志**: 全局禁止 `log.Printf`、`fmt.Fprintf(os.File)` 等写文件行为
4. **无占位符**: 不得使用 `TODO`、`panic("not implemented")` 代替实现
5. **每个 `.go` 文件头** 含简要描述,导出函数/类型有文档注释
6. **协议/插件/编解码** 数量按阶段递增,最终达标
7. **跨平台**: 使用条件编译适配平台差异(如原始套接字)

## 阶段交付计划(供 tasks.md 参考)

- **阶段 1 (MVP 骨架)**: Wails 工程初始化、前端基础布局、后端 app.go 骨架、日志系统、配置管理、内嵌资源框架
- **阶段 2 (核心扫描)**: 主动扫描调度器、目标管理、端口扫描、服务识别、被动代理监听、基础插件(10-20 个)
- **阶段 3 (WAF 绕过 + 隧道)**: WAF 指纹识别、Evasion Pipeline DSL、HTTP/DNS/ICMP/WebSocket/SSH 隧道
- **阶段 4 (协议引擎扩充)**: 扩充至 200+ 协议(分批实现,每批 30-50 个)
- **阶段 5 (编解码扩充)**: 扩充至 100+ 编解码器
- **阶段 6 (插件扩充)**: 扩充至 200+ 漏洞插件
- **阶段 7 (前端完善)**: 10 大 UI 模块全部实现、主题切换、报告导出
- **阶段 8 (打磨)**: 报告生成、性能优化、跨平台测试
