# GOSM - Go Security Scanner

基于 Go 后端 + Electron/Vue3 前端构建的跨平台图形化综合网络安全扫描工具。

## 特性概览

- **单文件编译部署**：所有静态资源通过 `go embed` 编译进二进制，开箱即用
- **跨平台支持**：Windows / macOS / Linux 三大桌面操作系统
- **七大核心能力**：资产探测、Web 漏洞扫描、系统漏洞验证、服务爆破、数据库安全检测、容器安全审计、合规基线检查
- **双引擎架构**：主动扫描 + 被动扫描（含 Burp Suite 双向联动）
- **WAF 绕过体系**：编码混淆、流量分片、协议混淆、Payload 变异、IP 绕过、速率控制
- **零本地日志**：全程内存运行，不产生任何本地日志/缓存文件

## 目录结构

```
.
├── main.go              # 程序主入口
├── go.mod               # Go 模块依赖
├── data/                # 静态资源库（go embed 嵌入）
├── poc/                 # POC 漏洞库（YAML/JSON）
├── lib/                 # 核心代码库
│   ├── core/            # 核心引擎层
│   ├── utils/           # 通用工具函数库
│   ├── controller/      # 业务控制层
│   ├── config/          # 配置管理模块
│   ├── modules/         # 功能模块层
│   ├── plugins/         # 插件系统
│   └── tomp/            # 隧道与 WAF 绕过技术
├── ui/                  # 桌面端 UI 层（Electron + Vue3）
│   ├── electron/        # Electron 主进程层
│   └── src/             # Vue3 渲染进程层
├── *_view.go            # Go 侧 UI 绑定代码
└── ui/widgets/          # Go 侧 UI 组件库
```

## 编译与部署

### 环境要求

- Go 1.22+
- Node.js 18+
- Electron 30.x 构建环境

### 构建流程

```bash
# 1. 前端构建
cd ui && npm install && npm run build && cd ..

# 2. 后端编译
go build -ldflags "-s -w -H windowsgui"

# 3. 打包封装（在 ui/ 下执行）
npm run electron:build
```

## 合法使用声明

本工具仅供安全研究与授权测试使用。使用前请确保已获得目标系统的合法授权。
未经授权对他人系统进行扫描属于违法行为，使用者需自行承担相应法律责任。
