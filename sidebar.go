package main

import (
	"html"
	"strings"
)

// navItem 是左侧菜单的一项：有 Href 的是页面链接，有 Children 的是可折叠的功能分组。
type navItem struct {
	Label    string
	Key      string // 分组的稳定标识，用于记住折叠状态
	Href     string
	Icon     string
	Children []navItem
}

// navTree 是全站唯一的菜单定义。各页面 HTML 里只保留 <!--#sidebar--> 占位符，由 withSidebar 替换。
var navTree = []navItem{
	{Label: "概览", Href: "/", Icon: "overview"},
	{Label: "内网穿透", Key: "net", Icon: "rules", Children: []navItem{
		{Label: "STUN 穿透", Href: "/traversal"},
	}},
	{Label: "端口转发", Href: "/forward", Icon: "forward"},
	{Label: "动态域名", Href: "/ddns", Icon: "ddns"},
	{Label: "Web 服务", Key: "web", Icon: "proxy", Children: []navItem{
		{Label: "反向代理", Href: "/proxy"},
		{Label: "证书", Href: "/certs"},
	}},
	{Label: "网络诊断", Href: "/diagnostics", Icon: "diagnostic"},
}

const sidebarMarker = "<!--#sidebar-->"

// withSidebar 把页面里的侧边栏占位符替换为以 current 为当前页的菜单。缺少占位符属于构建错误，直接 panic。
func withSidebar(page, current string) string {
	if strings.Count(page, sidebarMarker) != 1 {
		panic("page for " + current + " must contain exactly one " + sidebarMarker)
	}
	return strings.Replace(page, sidebarMarker, renderSidebar(current), 1)
}

func renderSidebar(current string) string {
	var b strings.Builder
	b.WriteString(`<aside class="sidebar">
      <a class="brand" href="/"><span class="brand-mark" aria-hidden="true"></span><span class="brand-copy"><strong>EasyPanel</strong><small>家庭网络面板</small></span></a>
      <p class="sidebar-label">管理</p>
      <nav class="side-nav" aria-label="主导航">
`)
	for i, item := range navTree {
		if len(item.Children) == 0 {
			writeNavLink(&b, item, current, "")
			continue
		}
		active := false
		for _, child := range item.Children {
			active = active || child.Href == current
		}
		class := "nav-group"
		if active {
			class += " has-current"
		}
		id := "nav-group-" + string(rune('a'+i))
		b.WriteString(`        <div class="` + class + `" data-nav-group="` + item.Key + `">
          <button class="nav-link nav-group-head" type="button" aria-expanded="true" aria-controls="` + id + `"><span class="nav-icon ` + item.Icon + `" aria-hidden="true"></span>` + html.EscapeString(item.Label) + `<span class="nav-caret" aria-hidden="true"></span></button>
          <div class="nav-group-items" id="` + id + `">
`)
		for _, child := range item.Children {
			b.WriteString("  ")
			writeNavLink(&b, child, current, "nav-sub")
		}
		b.WriteString("          </div>\n        </div>\n")
	}
	b.WriteString(`      </nav>
      <nav class="side-nav side-nav-foot" aria-label="系统">
`)
	writeNavLink(&b, navItem{Label: "设置", Href: "/settings", Icon: "settings"}, current, "")
	b.WriteString(`      </nav>
      <a class="sidebar-foot" href="/logout">退出登录</a>
    </aside>`)
	return b.String()
}

func writeNavLink(b *strings.Builder, item navItem, current, extra string) {
	class := "nav-link"
	if extra != "" {
		class += " " + extra
	}
	attrs := ""
	if item.Href == current {
		class += " is-current"
		attrs = ` aria-current="page"`
	}
	icon := ""
	if item.Icon != "" {
		icon = `<span class="nav-icon ` + item.Icon + `" aria-hidden="true"></span>`
	}
	b.WriteString(`        <a class="` + class + `" href="` + item.Href + `"` + attrs + `>` + icon + html.EscapeString(item.Label) + "</a>\n")
}
