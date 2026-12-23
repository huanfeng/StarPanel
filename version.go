package main

import (
	_ "embed"
	"runtime/debug"
	"strings"
)

// VERSION 是版本号的唯一来源，发布标签必须与它一致。
//
//go:embed VERSION
var baseVersion string

// version 由发布构建通过 -ldflags "-X main.version=v1.2.3" 注入。
var version string

// buildVersion 返回发布版本号；其他构建是「版本号-dev」，能取到提交号时附在后面。
func buildVersion() string {
	if version != "" {
		return strings.TrimPrefix(version, "v")
	}
	out := strings.TrimSpace(baseVersion) + "-dev"
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return out
	}
	rev, dirty := "", false
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if rev == "" {
		return out
	}
	out += "+" + rev[:min(len(rev), 7)]
	if dirty {
		out += ".dirty"
	}
	return out
}
