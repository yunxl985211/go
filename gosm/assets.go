// Package main: assets.go 内嵌 data/ 目录所有资源到二进制中。
// 通过 embed.FS 提供，零本地文件依赖。
package main

import "embed"

// EmbedDataFS 内嵌的 data/ 目录文件系统
//
//go:embed data/*
var EmbedDataFS embed.FS
