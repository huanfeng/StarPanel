package main

import (
	"strings"
	"testing"
)

// 每个页面都必须注入了侧边栏，且当前页高亮唯一、所在分组标记为 has-current。
func TestPagesHaveSidebarWithCurrentItem(t *testing.T) {
	pages := map[string]string{"/": overviewHTML, "/traversal": traversalHTML, "/forward": forwardHTML, "/ddns": ddnsHTML, "/proxy": proxyHTML, "/certs": certsHTML, "/settings": settingsHTML}
	for path, page := range pages {
		if strings.Contains(page, sidebarMarker) {
			t.Fatalf("%s: placeholder left in page", path)
		}
		if strings.Count(page, `aria-current="page"`) != 1 || !strings.Contains(page, `href="`+path+`" aria-current="page"`) {
			t.Fatalf("%s: exactly the current page must be highlighted", path)
		}
	}
	if !strings.Contains(traversalHTML, `<div class="nav-group has-current" data-nav-group="内网穿透">`) {
		t.Fatal("the group holding the current page must be marked")
	}
	if !strings.Contains(certsHTML, `<div class="nav-group has-current" data-nav-group="Web 服务">`) {
		t.Fatal("certs belongs to the Web 服务 group")
	}
}
