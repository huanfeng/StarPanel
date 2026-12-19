package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// 前端是原生 HTML/JS（无构建步骤、无类型检查），这些测试补一层低成本的静态检查，
// 专门拦住重构 HTML 或拆分脚本时最容易漏掉的问题。

// scriptPages 列出每个脚本运行在哪些页面上。
var scriptPages = map[string][]string{
	"rules.js":         {"traversal.html", "forward.html"},
	"stun-settings.js": {"traversal.html"},
	"ddns.js":          {"ddns.html"},
	"ddns-accounts.js": {"ddns.html"},
	"proxy.js":         {"proxy.html"},
	"certs.js":         {"certs.html"},
	"settings.js":      {"settings.html"},
	"overview.js":      {"overview.html"},
}

// byID("x") 引用的元素必须在页面里存在；写成 byID("x") ?? … 表示可选，跳过。
var byIDPattern = regexp.MustCompile(`byID\("([A-Za-z0-9_-]+)"\)(\s*\?\?)?`)

func readFrontendFile(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestScriptElementIDsExistInPages(t *testing.T) {
	for script, pages := range scriptPages {
		source := readFrontendFile(t, script)
		for _, page := range pages {
			html := readFrontendFile(t, page)
			for _, match := range byIDPattern.FindAllStringSubmatch(source, -1) {
				if match[2] != "" {
					continue
				}
				if !strings.Contains(html, `id="`+match[1]+`"`) {
					t.Errorf("%s 引用了 #%s，但 %s 里没有这个元素", script, match[1], page)
				}
			}
		}
	}
}

var scriptSrcPattern = regexp.MustCompile(`<script src="/([A-Za-z0-9_.-]+\.js)"`)

func TestPagesReferenceExistingScripts(t *testing.T) {
	pages, _ := filepath.Glob("*.html")
	for _, page := range pages {
		for _, match := range scriptSrcPattern.FindAllStringSubmatch(readFrontendFile(t, page), -1) {
			if _, err := os.Stat(match[1]); err != nil {
				t.Errorf("%s 引用了不存在的脚本 %s", page, match[1])
			}
		}
	}
}

// 本机装有 node 时检查所有脚本的语法；没有 node（例如 CI 精简环境）则跳过。
func TestScriptsParse(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	scripts, _ := filepath.Glob("*.js")
	for _, script := range scripts {
		if out, err := exec.Command(node, "--check", script).CombinedOutput(); err != nil {
			t.Errorf("%s 语法错误：%s", script, out)
		}
	}
}
