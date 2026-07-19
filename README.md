# 无影 Shadowless v3.0

无影(Shadowless)是一款基于 [Wails v2](https://wails.io) 构建的漏洞扫描器,
集成主动扫描、被动监听、WAF 规避、隧道、协议解析与编解码、报告生成等能力。

## 技术栈

- 后端: Go + Wails v2
- 前端: 位于 `frontend/` 目录(由后续任务填充)
- 模块名: `shadowless`

## 开发与打包

```bash
# 开发模式(热重载,需要 GUI 环境)
wails dev

# 打包发布(需要 GUI 环境)
wails build
```

## 工程结构

```
.
├── main.go                 # Wails 应用入口
├── wails.json              # Wails v2 配置
├── backend/                # 后端业务逻辑
│   ├── app.go              # App 结构体与 Wails 绑定方法
│   └── types/              # 共享类型定义
├── frontend/               # 前端工程目录
│   └── dist/               # 前端构建产物(由 //go:embed 嵌入)
└── build/                  # 打包资源(图标、安装脚本)
    ├── appicon.txt         # 图标占位说明(实际打包需替换为 appicon.png)
    └── windows/
        └── installer.nsi   # Windows NSIS 安装脚本
```
