# Tasks

> 本任务清单按 8 个阶段组织,每阶段含若干可独立验证的任务。阶段 1-3 为 MVP 必须完成项,阶段 4-8 为增量扩充。所有任务的目标都是产出可编译、可运行的代码,不得有 `TODO`/`panic("not implemented")` 占位。

## 阶段 1: MVP 骨架 ✅

- [x] Task 1.1: 初始化 Wails v2 工程结构
  - [x] SubTask 1.1.1: 创建 `main.go`(Wails 应用入口,无终端窗口,窗口尺寸 1280x800)
  - [x] SubTask 1.1.2: 创建 `wails.json`(配置 Wails v2,前端使用 vite)
  - [x] SubTask 1.1.3: 创建 `go.mod`(模块名 `shadowless`,Go 1.22+,声明 Wails v2 依赖)
  - [x] SubTask 1.1.4: 创建 `build/appicon.png`(应用图标,占位用 base64 内嵌)
  - [x] SubTask 1.1.5: 创建 `build/windows/installer.nsi`(Windows 安装脚本骨架)
  - [x] SubTask 1.1.6: 创建 `README.md`(简要说明编译与运行,使用 Wails 构建)
  - [x] 验证: `go build ./...` 通过(沙箱无 GUI 不验证 wails dev)

- [x] Task 1.2: 前端工程初始化
  - [x] SubTask 1.2.1: 创建 `frontend/package.json`(React 18、TypeScript 5、Ant Design 5、Vite 5、zustand 状态管理)
  - [x] SubTask 1.2.2: 创建 `frontend/tsconfig.json`(严格模式,路径别名 `@/*` 指向 `src/*`)
  - [x] SubTask 1.2.3: 创建 `frontend/vite.config.ts`(Wails 集成,端口 5173)
  - [x] SubTask 1.2.4: 创建 `frontend/index.html`(挂载点 `#root`)
  - [x] SubTask 1.2.5: 创建 `frontend/src/main.tsx`(ReactDOM 渲染入口、Antd ConfigProvider、主题)
  - [x] SubTask 1.2.6: 创建 `frontend/src/App.tsx`(Layout + 路由占位)
  - [x] SubTask 1.2.7: 创建 `frontend/src/styles/global.css`(暗黑/明亮主题变量)
  - [x] SubTask 1.2.8: 创建 `frontend/src/wailsjs/go/main/index.ts`(后端绑定 TS 声明)
  - [x] SubTask 1.2.9: 创建 `frontend/src/wailsjs/runtime/package.json`(Wails runtime 声明)
  - [x] 验证: 文件结构完整(沙箱不执行 npm)

- [x] Task 1.3: 后端 app.go 骨架与 API 绑定声明
  - [x] SubTask 1.3.1: 创建 `backend/app.go`(App 结构体,持有 logger、config、scanner 等子系统的引用,`Startup`/`Shutdown` 生命周期方法)
  - [x] SubTask 1.3.2: 在 `app.go` 中声明所有 spec 5.1-5.7 节点的绑定方法签名(返回 `not implemented` 错误的临时实现,后续任务逐一填充真实逻辑)
  - [x] SubTask 1.3.3: 创建 `backend/types/types.go`(ScanOptions、ScanStatus、Vulnerability、TrafficFilter、HTTPTransaction、LogEntry、WafInfo、EvasionPipeline、TunnelConfig、TunnelInfo、ParsedResult、CodecStep、ReportData 等共享类型)
  - [x] 验证: `go build ./...` 通过

- [x] Task 1.4: 日志系统(无本地落盘)
  - [x] SubTask 1.4.1: 创建 `backend/logger/level.go`(DEBUG/INFO/WARN/ERROR 级别枚举与字符串解析)
  - [x] SubTask 1.4.2: 创建 `backend/logger/hub.go`(全局 Hub,内存环形缓冲默认 20MB,sync.Mutex 保护,订阅者通道广播)
  - [x] SubTask 1.4.3: 创建 `backend/logger/ws_broadcaster.go`(通过 Wails 事件机制推送给前端,实现 `SubscribeLogs`/`GetRecentLogs`)
  - [x] SubTask 1.4.4: 全局搜索确保无 `log.Printf`、`fmt.Fprintf(os.File)` 等写文件代码
  - [x] 验证: 13 个单元测试通过

- [x] Task 1.5: 配置管理
  - [x] SubTask 1.5.1: 创建 `backend/config/config.go`(Config 结构体,JSON 序列化,可保存到用户目录但日志类不落盘)
  - [x] SubTask 1.5.2: 创建 `backend/config/defaults.go`(默认并发数 50、超时 30s、扫描策略 normal)
  - [x] SubTask 1.5.3: 创建 `backend/config/profile.go`(扫描配置 profile,安全/正常/激进三档)
  - [x] 验证: 8 个单元测试通过

- [x] Task 1.6: 内嵌资源框架
  - [x] SubTask 1.6.1: 创建 `backend/embed/resources.go`(`//go:embed` 加载 fingerprints.json、waf_signatures.json、default_wordlist.txt、payloads/)
  - [x] SubTask 1.6.2: 创建 `backend/embed/fingerprints.json`(50 条协议指纹正则)
  - [x] SubTask 1.6.3: 创建 `backend/embed/waf_signatures.json`(30 条 WAF 探测规则)
  - [x] SubTask 1.6.4: 创建 `backend/embed/default_wordlist.txt`(656 条常用路径/参数名)
  - [x] SubTask 1.6.5: 创建 `backend/embed/payloads/`(SQLi/XSS/命令注入/路径穿越/XXE 共 5 个 payload 文件)
  - [x] 验证: 12 个单元测试通过

- [x] Task 1.7: 工具函数库
  - [x] SubTask 1.7.1: 创建 `backend/utils/random.go`(随机字符串、随机 User-Agent、随机延迟)
  - [x] SubTask 1.7.2: 创建 `backend/utils/hash.go`(MD5/SHA1/SHA256/CRC32)
  - [x] SubTask 1.7.3: 创建 `backend/utils/fileutil.go`(仅读取内嵌资源,不写文件)
  - [x] SubTask 1.7.4: 创建 `backend/utils/stringutil.go`(字符串变形、大小写随机、空字节插入)
  - [x] 验证: 40 个单元测试通过(额外含 urlutil)

- [x] Task 1.8: 网络基础库
  - [x] SubTask 1.8.1: 创建 `backend/network/dialer.go`(支持代理、超时、隧道封装的拨号器)
  - [x] SubTask 1.8.2: 创建 `backend/network/socks5.go`(SOCKS5 客户端)
  - [x] SubTask 1.8.3: 创建 `backend/network/http_proxy.go`(HTTP 代理客户端)
  - [x] SubTask 1.8.4: 创建 `backend/network/resolver.go`(自定义 DNS 解析器)
  - [x] SubTask 1.8.5: 创建 `backend/network/connection_pool.go`(连接复用池)
  - [x] 验证: 单元测试通过(网络相关用例在沙箱自动 skip)

## 阶段 2: 核心扫描能力

- [ ] Task 2.1: 主动扫描调度器
  - [ ] SubTask 2.1.1: 创建 `backend/core/scanner/context.go`(扫描上下文,含 scanID、目标、策略、取消信号、暂停信号)
  - [ ] SubTask 2.1.2: 创建 `backend/core/scanner/scheduler.go`(任务队列、协程池、并发控制、超时)
  - [ ] SubTask 2.1.3: 创建 `backend/core/scanner/target_manager.go`(目标生命周期:解析、去重、状态)
  - [ ] SubTask 2.1.4: 创建 `backend/core/scanner/active_scanner.go`(主动扫描主流程:存活→端口→服务→漏洞)
  - [ ] SubTask 2.1.5: 实现 `app.go` 中 `StartActiveScan`/`StopScan`/`PauseScan`/`ResumeScan`/`GetScanStatus`/`GetScanResults`
  - [ ] 验证: 启动扫描后能查询状态、获取(空)结果;能暂停/恢复/停止

- [ ] Task 2.2: 端口扫描与服务识别
  - [ ] SubTask 2.2.1: 创建 `backend/core/scanner/portscanner.go`(TCP 全连接扫描,SYN 半连接在 Linux 用 raw socket、Windows 用条件编译降级到 connect)
  - [ ] SubTask 2.2.2: 创建 `backend/core/scanner/service_ident.go`(基于指纹库的服务识别)
  - [ ] SubTask 2.2.3: 创建 `backend/core/scanner/alive_probe.go`(ICMP/TCP/HTTP 存活探测)
  - [ ] 验证: 对 localhost 启动扫描能识别 80/443/22 等常见端口及服务

- [ ] Task 2.3: 插件加载器与注册表
  - [ ] SubTask 2.3.1: 创建 `backend/core/scanner/plugin_loader.go`(插件接口定义、加载、按服务/漏洞类型筛选)
  - [ ] SubTask 2.3.2: 创建 `backend/core/plugins/registry.go`(全局注册表,init 自动注册)
  - [ ] 验证: 注册的插件可被加载器枚举与筛选

- [ ] Task 2.4: 基础漏洞插件(15 个,涵盖主要类型)
  - [ ] SubTask 2.4.1: 创建 `backend/core/plugins/sql_injection_error.go`(基于错误的 SQLi 检测)
  - [ ] SubTask 2.4.2: 创建 `backend/core/plugins/sql_injection_time.go`(基于时间的 SQLi 检测)
  - [ ] SubTask 2.4.3: 创建 `backend/core/plugins/sql_injection_boolean.go`(基于布尔的 SQLi 检测)
  - [ ] SubTask 2.4.4: 创建 `backend/core/plugins/xss_reflected.go`(反射型 XSS 检测)
  - [ ] SubTask 2.4.5: 创建 `backend/core/plugins/xss_stored.go`(存储型 XSS 检测)
  - [ ] SubTask 2.4.6: 创建 `backend/core/plugins/command_injection.go`(命令注入检测)
  - [ ] SubTask 2.4.7: 创建 `backend/core/plugins/ssrf_detector.go`(SSRF 检测)
  - [ ] SubTask 2.4.8: 创建 `backend/core/plugins/xxe_detector.go`(XXE 检测)
  - [ ] SubTask 2.4.9: 创建 `backend/core/plugins/path_traversal.go`(路径穿越检测)
  - [ ] SubTask 2.4.10: 创建 `backend/core/plugins/open_redirect.go`(开放重定向检测)
  - [ ] SubTask 2.4.11: 创建 `backend/core/plugins/jwt_weak_sign.go`(JWT 弱签名检测)
  - [ ] SubTask 2.4.12: 创建 `backend/core/plugins/unauth_access.go`(未授权访问检测)
  - [ ] SubTask 2.4.13: 创建 `backend/core/plugins/info_leak.go`(信息泄露检测)
  - [ ] SubTask 2.4.14: 创建 `backend/core/plugins/cors_misconfig.go`(CORS 错误配置检测)
  - [ ] SubTask 2.4.15: 创建 `backend/core/plugins/csrf_detector.go`(CSRF 检测)
  - [ ] 验证: 每个插件针对本地靶机能正确检出漏洞

- [ ] Task 2.5: Payload 库
  - [ ] SubTask 2.5.1: 创建 `backend/core/payloads/generator.go`(Payload 生成器,从字典+变形规则组合)
  - [ ] SubTask 2.5.2: 创建 `backend/core/payloads/mutation.go`(Payload 变异:大小写、注释、编码)
  - [ ] SubTask 2.5.3: 创建 `backend/core/payloads/dictionaries/`(各漏洞类型的字典文件,内嵌)
  - [ ] 验证: 生成器可产生 N 个变种 Payload

- [ ] Task 2.6: 被动扫描引擎
  - [ ] SubTask 2.6.1: 创建 `backend/core/passive/http_listener.go`(HTTP 正向代理监听器,支持 CONNECT 隧道)
  - [ ] SubTask 2.6.2: 创建 `backend/core/passive/burp_connector.go`(Burp 上游/下游联动)
  - [ ] SubTask 2.6.3: 创建 `backend/core/passive/httpx_connector.go`(httpx 管道输入)
  - [ ] SubTask 2.6.4: 创建 `backend/core/passive/traffic_parser.go`(流量规范化解析)
  - [ ] SubTask 2.6.5: 创建 `backend/core/passive/passive_analyzer.go`(被动规则匹配引擎)
  - [ ] SubTask 2.6.6: 创建 `backend/core/scanner/passive_scanner.go`(被动扫描调度)
  - [ ] SubTask 2.6.7: 实现 `app.go` 中 `StartPassiveProxy`/`StopPassiveProxy`/`GetPassiveTraffic`/`ConnectHttpxPipeline`
  - [ ] 验证: 浏览器配置代理后,无影能实时捕获并分析流量

- [ ] Task 2.7: 报告生成器
  - [ ] SubTask 2.7.1: 创建 `backend/core/reporting/report_builder.go`(报告数据组装)
  - [ ] SubTask 2.7.2: 创建 `backend/core/reporting/html_exporter.go`(HTML 导出)
  - [ ] SubTask 2.7.3: 创建 `backend/core/reporting/json_exporter.go`(JSON 导出)
  - [ ] SubTask 2.7.4: 实现 `app.go` 中 `GenerateReport`/`ExportReport`
  - [ ] 验证: 扫描后能生成 HTML/JSON 报告并导出到用户指定路径

## 阶段 3: WAF 绕过与隧道

- [ ] Task 3.1: WAF 指纹识别
  - [ ] SubTask 3.1.1: 创建 `backend/waf_bypass/waf_detector.go`(发送探针、匹配签名、返回 WafInfo)
  - [ ] SubTask 3.1.2: 扩充 `backend/embed/waf_signatures.json`(覆盖 Cloudflare、AWS WAF、ModSecurity、阿里云、长亭 等 30+ WAF)
  - [ ] SubTask 3.1.3: 实现 `app.go` 中 `DetectWAF`
  - [ ] 验证: 对已知 WAF 站点能正确识别

- [ ] Task 3.2: Evasion Pipeline DSL 与变换库
  - [ ] SubTask 3.2.1: 创建 `backend/waf_bypass/evasions.go`(大小写变换、关键字替换、HPP、分块传输、协议混淆、Content-Type 切换、分片注入)
  - [ ] SubTask 3.2.2: 创建 `backend/waf_bypass/encoder.go`(调用 codec 包实现编码绕过)
  - [ ] SubTask 3.2.3: 创建 `backend/waf_bypass/fragmentor.go`(请求分片)
  - [ ] SubTask 3.2.4: 创建 `backend/waf_bypass/protocol_confusion.go`(HTTP/0.9、流水线、畸形 Header)
  - [ ] SubTask 3.2.5: 实现 `app.go` 中 `GenerateEvasionPipeline`/`TestEvasion`
  - [ ] 验证: 拖拽组合多个步骤可生成 Pipeline 并测试效果

- [ ] Task 3.3: HTTP 隧道
  - [ ] SubTask 3.3.1: 创建 `backend/tunnel/http_tunnel.go`(客户端:将原始数据封装进 HTTP Body 传输;服务端:解码并转发)
  - [ ] SubTask 3.3.2: 实现自动重连与加密压缩
  - [ ] 验证: 通过 HTTP 隧道可访问外部 HTTP 服务

- [ ] Task 3.4: DNS 隧道
  - [ ] SubTask 3.4.1: 创建 `backend/tunnel/dns_tunnel.go`(数据编码到子域名,内置简化 DNS 服务端)
  - [ ] 验证: DNS 隧道可传输小量数据

- [ ] Task 3.5: ICMP 隧道
  - [ ] SubTask 3.5.1: 创建 `backend/tunnel/icmp_tunnel.go`(载荷嵌入 ICMP 包,需原始套接字,跨平台条件编译)
  - [ ] 验证: ICMP 隧道在 Linux root 下可运行

- [ ] Task 3.6: WebSocket 隧道
  - [ ] SubTask 3.6.1: 创建 `backend/tunnel/websocket_tunnel.go`(长连接封装攻击流量)
  - [ ] 验证: WebSocket 隧道可双向通信

- [ ] Task 3.7: SSH 隧道
  - [ ] SubTask 3.7.1: 创建 `backend/tunnel/ssh_tunnel.go`(动态端口转发,基于 golang.org/x/crypto/ssh)
  - [ ] 验证: SSH 隧道可转发本地流量

- [ ] Task 3.8: 隧道管理器
  - [ ] SubTask 3.8.1: 创建 `backend/tunnel/manager.go`(统一管理器:建立、维持、自动重连、熔断、状态推送)
  - [ ] SubTask 3.8.2: 实现 `app.go` 中 `CreateTunnel`/`DestroyTunnel`/`ListTunnels`
  - [ ] 验证: 可同时管理多种隧道,状态实时同步前端

## 阶段 4: 协议引擎扩充至 200+

> 分批实现,每批 30-50 个协议。每个协议文件需含: 协议字段结构体、解析器、构建器、模糊器、识别方法,平均不低于 500 行。

- [ ] Task 4.1: 协议引擎框架
  - [ ] SubTask 4.1.1: 创建 `backend/protocols/registry.go`(协议工厂注册,统一接口 Protocol: Name/Parse/Build/Fuzz/Identify)
  - [ ] SubTask 4.1.2: 实现 `app.go` 中 `ParseProtocolData`/`BuildProtocolPacket`
  - [ ] 验证: 注册的协议可被枚举与调用

- [ ] Task 4.2: 链路层协议(批 1,~10 个)
  - [ ] SubTask 4.2.1: 创建 `backend/protocols/link/ethernet.go`
  - [ ] SubTask 4.2.2: 创建 `backend/protocols/link/arp.go`
  - [ ] SubTask 4.2.3: 创建 `backend/protocols/link/vlan.go`
  - [ ] SubTask 4.2.4: 创建 `backend/protocols/link/ppp.go`、`pppoe.go`、`slip.go`、`fddi.go` 等(共 10 个)
  - [ ] 验证: 每个协议可解析与构建二进制报文

- [ ] Task 4.3: 网络层协议(批 2,~10 个)
  - [ ] SubTask 4.3.1: 创建 `backend/protocols/net/ipv4.go`、`ipv6.go`、`icmp.go`、`icmpv6.go`、`igmp.go`、`ipsec_ah.go`、`ipsec_esp.go` 等(共 10 个)
  - [ ] 验证: 每个协议可解析与构建

- [ ] Task 4.4: 传输层协议(批 3,~5 个)
  - [ ] SubTask 4.4.1: 创建 `backend/protocols/trans/tcp.go`、`udp.go`、`sctp.go`、`dccp.go`、`quic.go`
  - [ ] 验证: TCP/UDP 报文可解析与构建

- [ ] Task 4.5: 隧道/VPN 协议(批 4,~8 个)
  - [ ] SubTask 4.5.1: 创建 `backend/protocols/tunnel/gre.go`、`vxlan.go`、`geneve.go`、`l2tp.go`、`pptp.go`、`openvpn.go`、`wireguard.go` 等

- [ ] Task 4.6: 路由协议(批 5,~5 个)
  - [ ] SubTask 4.6.1: 创建 `backend/protocols/route/bgp.go`、`ospf.go`、`rip.go`、`eigrp.go`、`is_is.go`

- [ ] Task 4.7: 应用层协议 - Web 类(批 6,~15 个)
  - [ ] SubTask 4.7.1: 创建 `backend/protocols/app/http/`(HTTP/1.0、1.1、2、3 子目录,parser.go、builder.go、versions/)
  - [ ] SubTask 4.7.2: 创建 `backend/protocols/app/websocket.go`、`gopher.go`、`whois.go`、`socks.go` 等

- [ ] Task 4.8: 应用层协议 - 邮件/消息类(批 7,~15 个)
  - [ ] SubTask 4.8.1: 创建 `backend/protocols/app/` 下 smtp、smtps、pop3、pop3s、imap、imaps、xmpp、irc、stomp、mgcp、sip、sips 等

- [ ] Task 4.9: 应用层协议 - 文件传输/远程登录类(批 8,~15 个)
  - [ ] SubTask 4.9.1: 创建 `backend/protocols/app/` 下 ftp、ftps、sftp、tftp、ssh、telnet、rdp、vnc、smb、smb2、nfs、afp 等

- [ ] Task 4.10: 应用层协议 - 数据库类(批 9,~15 个)
  - [ ] SubTask 4.10.1: 创建 `backend/protocols/app/` 下 mysql、postgresql、mssql_tds、oracle_tns、mongodb_wire、redis、memcached、cassandra、couchdb 等

- [ ] Task 4.11: 应用层协议 - IoT/工业控制类(批 10,~15 个)
  - [ ] SubTask 4.11.1: 创建 `backend/protocols/app/` 下 mqtt、coap、amqp、modbus、dnp3、bacnet、profinet、ethernet_ip 等

- [ ] Task 4.12: 应用层协议 - 多媒体/认证/其他类(批 11,~15 个)
  - [ ] SubTask 4.12.1: 创建 `backend/protocols/app/` 下 rtp、rtcp、rtsp、rtmp、h323、diameter、radius、kerberos、ntlm、ldap、ldaps、snmp、ntp、dhcp、dhcpv6、dns、dnssec 等

- [ ] Task 4.13: 应用层协议 - 区块链/容器/其他类(批 12,~15 个)
  - [ ] SubTask 4.13.1: 创建 `backend/protocols/app/` 下 bittorrent、bitcoin、ethereum、docker_api、k8s_api 等
  - [ ] 验证: 全部协议数量达到 200+,每个协议平均行数 ≥ 500

## 阶段 5: 编解码库扩充至 100+

- [ ] Task 5.1: 编解码框架
  - [ ] SubTask 5.1.1: 创建 `backend/codec/registry.go`(Codec 接口: Name/Encode/Decode,链式编解码)
  - [ ] SubTask 5.1.2: 实现 `app.go` 中 `EncodeData`/`DecodeData`/`AutoDetectEncoding`
  - [ ] 验证: 链式编码与自动识别可用

- [ ] Task 5.2: Base 家族编解码器(~15 个)
  - [ ] SubTask 5.2.1: 创建 `backend/codec/base64.go`、`base64url.go`、`base32.go`、`base32hex.go`、`base16.go`、`base45.go`、`base58.go`、`base62.go`、`base85.go`、`ascii85.go`、`base91.go`、`base92.go`、`base100.go`、`z85.go`

- [ ] Task 5.3: 字符编码(~20 个)
  - [ ] SubTask 5.3.1: 创建 `backend/codec/url.go`、`hex.go`、`binary.go`、`octal.go`、`html_entity.go`、`xml_entity.go`、`json_escape.go`、`javascript_escape.go`、`css_escape.go`、`sql_char.go`、`unicode_escape.go`、`utf7.go`、`utf16.go`、`utf32.go`、`punycode.go`、`quoted_printable.go`、`mime_header.go`、`percent.go` 等

- [ ] Task 5.4: 压缩编解码(~7 个)
  - [ ] SubTask 5.4.1: 创建 `backend/codec/gzip.go`、`deflate.go`、`zlib.go`、`brotli.go`、`lz4.go`、`zstd.go`、`snappy.go`

- [ ] Task 5.5: 经典密码(~8 个)
  - [ ] SubTask 5.5.1: 创建 `backend/codec/xor.go`、`rot13.go`、`rot47.go`、`caesar.go`、`vigenere.go`、`atbash.go`、`morse.go`、`rc4.go`

- [ ] Task 5.6: 哈希与序列化(~15 个)
  - [ ] SubTask 5.6.1: 创建 `backend/codec/md5.go`、`sha1.go`、`sha256.go`、`sha512.go`、`crc32.go`、`adler32.go`、`fnv.go`、`xxhash.go`、`json_serde.go`、`msgpack.go`、`xml_serde.go`、`yaml_serde.go`、`protobuf.go` 等

- [ ] Task 5.7: 其他编码(~15 个)
  - [ ] SubTask 5.7.1: 创建 `backend/codec/uuencode.go`、`xxencode.go`、`binhex.go`、`yenc.go`、`sqr.go`、`pjl.go`、`aes.go`、`des.go`、`3des.go` 等
  - [ ] 验证: 编解码器数量达到 100+,每个有单元测试

- [ ] Task 5.8: 混合编码链
  - [ ] SubTask 5.8.1: 在 `registry.go` 中实现 `base64(gzip(json(data)))` 风格的链式编解码与 UI 可配置
  - [ ] 验证: 三层链式编码可正确编码并解码还原

## 阶段 6: 漏洞插件扩充至 200+

- [ ] Task 6.1: SQLi 系列扩充(20 个变体)
  - [ ] SubTask 6.1.1: 创建 `backend/core/plugins/` 下 sql_injection_union.go、sql_injection_stacked.go、sql_injection_oob.go 等 20 个 SQLi 变体

- [ ] Task 6.2: XSS 系列扩充(15 个变体)
  - [ ] SubTask 6.2.1: 创建 DOM XSS、SVG XSS、各种 context 下的 XSS 共 15 个

- [ ] Task 6.3: 命令注入系列扩充(10 个变体)
  - [ ] SubTask 6.3.1: Windows/Linux/各种 shell 注入共 10 个

- [ ] Task 6.4: SSRF/XXE/反序列化系列扩充(20 个)
  - [ ] SubTask 6.4.1: SSRF 各种协议、XXE 各种向量、Java/PHP/Python 反序列化共 20 个

- [ ] Task 6.5: 认证/会话/权限类(30 个)
  - [ ] SubTask 6.5.1: 弱口令、默认凭证、会话固定、会话预测、JWT 各种问题、越权、垂直水平越权等共 30 个

- [ ] Task 6.6: 信息泄露/配置错误类(30 个)
  - [ ] SubTask 6.6.1: 备份文件、源码泄露、git/svn 泄露、错误配置、目录列表、敏感文件等共 30 个

- [ ] Task 6.7: 服务/组件特定漏洞(40 个)
  - [ ] SubTask 6.7.1: 针对常见服务(Tomcat、Nginx、Apache、Weblogic、Struts、Spring、Docker、K8s、Redis、MySQL 等)的特定漏洞检测共 40 个

- [ ] Task 6.8: 协议层漏洞(20 个)
  - [ ] SubTask 6.8.1: 针对各协议(SSL/TLS 弱算法、SMB 漏洞、RDP 漏洞、DNS 缓存投毒等)共 20 个
  - [ ] 验证: 插件总数达到 200+,每个插件有最小验证用例

## 阶段 7: 前端 UI 完善

- [ ] Task 7.1: 布局与导航
  - [ ] SubTask 7.1.1: 创建 `frontend/src/components/Layout.tsx`(Antd Layout,左侧 Sidebar,顶部 Header 含主题切换)
  - [ ] SubTask 7.1.2: 创建 `frontend/src/components/Sidebar.tsx`(10 大模块导航)
  - [ ] SubTask 7.1.3: 实现暗黑/明亮主题切换(zustand 持久化)
  - [ ] 验证: 主题切换立即生效

- [ ] Task 7.2: 仪表盘
  - [ ] SubTask 7.2.1: 创建 `frontend/src/components/Dashboard.tsx`(扫描状态、漏洞统计、吞吐量、活跃目标、最新日志流)
  - [ ] 验证: 数据从后端实时拉取并展示

- [ ] Task 7.3: 主动扫描面板
  - [ ] SubTask 7.3.1: 创建 `frontend/src/components/ScannerControl.tsx`(目标配置、策略选择、插件选择、调度设置、开始/暂停/停止、进度展示)
  - [ ] 验证: 完整的扫描流程可从前端操作

- [ ] Task 7.4: 被动监听面板
  - [ ] SubTask 7.4.1: 创建 `frontend/src/components/PassiveListener.tsx`(监听端口、Burp/httpx 联动、实时请求列表、漏洞高亮)
  - [ ] 验证: 被动代理可启停并展示流量

- [ ] Task 7.5: 实时日志面板
  - [ ] SubTask 7.5.1: 创建 `frontend/src/components/LiveLogs.tsx`(滚动视图、级别筛选、关键字搜索、自动滚动锁定、导出)
  - [ ] 验证: 日志实时推送并支持筛选

- [ ] Task 7.6: WAF 绕过配置面板
  - [ ] SubTask 7.6.1: 创建 `frontend/src/components/WafBypassPanel.tsx`(拖拽式 Evasion Pipeline 编辑器、内置模板)
  - [ ] 验证: 拖拽组合步骤可生成 Pipeline 并测试

- [ ] Task 7.7: 隧道管理面板
  - [ ] SubTask 7.7.1: 创建 `frontend/src/components/TunnelManager.tsx`(类型选择、连接配置、状态监控)
  - [ ] 验证: 隧道可从前端创建/销毁/查看状态

- [ ] Task 7.8: 协议检查器面板
  - [ ] SubTask 7.8.1: 创建 `frontend/src/components/ProtocolInspector.tsx`(粘贴/加载数据、选择协议、树形展示字段)
  - [ ] 验证: 任一协议可解析并展示

- [ ] Task 7.9: 编解码工具箱面板
  - [ ] SubTask 7.9.1: 创建 `frontend/src/components/CodecToolbox.tsx`(输入文本、选择编码/解码链、实时预览)
  - [ ] 验证: 链式编解码实时预览

- [ ] Task 7.10: 报告面板
  - [ ] SubTask 7.10.1: 创建 `frontend/src/components/ReportPanel.tsx`(生成、预览、导出 HTML/JSON/PDF)
  - [ ] 验证: 报告可生成并导出

- [ ] Task 7.11: 设置面板
  - [ ] SubTask 7.11.1: 创建 `frontend/src/components/SettingsPanel.tsx`(并发数、超时、代理、自定义字典导入-仅内存)
  - [ ] 验证: 设置可保存并生效

## 阶段 8: 打磨与跨平台验证

- [ ] Task 8.1: 跨平台编译验证
  - [ ] SubTask 8.1.1: 在 Linux 执行 `wails build` 验证编译
  - [ ] SubTask 8.1.2: 修复跨平台条件编译问题(原始套接字、文件路径等)
  - [ ] 验证: Linux 下生成单一可执行文件,双击运行无终端窗口

- [ ] Task 8.2: 性能优化
  - [ ] SubTask 8.2.1: 协程池限制最大并发,所有扫描任务设置超时
  - [ ] SubTask 8.2.2: 内存使用监控,长时间运行无泄漏
  - [ ] 验证: 长时间扫描内存稳定

- [ ] Task 8.3: 文档完善
  - [ ] SubTask 8.3.1: 完善 `README.md`(编译、运行、使用说明)
  - [ ] SubTask 8.3.2: 每个 `.go` 文件头含简要描述,导出函数有文档注释
  - [ ] 验证: 全局搜索无 `TODO`/`panic("not implemented")`

- [ ] Task 8.4: 最终代码量核对
  - [ ] SubTask 8.4.1: 统计 Go 代码行数,确认接近 20 万行目标
  - [ ] SubTask 8.4.2: 统计协议数 ≥ 200、插件数 ≥ 200、编解码器数 ≥ 100
  - [ ] 验证: 达标或接近达标(允许 80%+ 进度作为本会话交付)

# Task Dependencies

- 阶段 1 各任务相互独立,可并行(除 Task 1.3 依赖 1.4/1.5/1.6 的类型)
- 阶段 2 依赖阶段 1 完成
- 阶段 3 依赖阶段 1 完成,与阶段 2 部分任务可并行
- 阶段 4/5/6 相互独立,可并行(均依赖阶段 1 的框架)
- 阶段 7 依赖阶段 1-3 的后端 API 已实现
- 阶段 8 依赖所有前置阶段
