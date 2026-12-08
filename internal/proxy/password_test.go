package proxy

import (
	"strings"
	"testing"
)

func TestPasswordHashAndCheck(t *testing.T) {
	h, err := hashPassword("pässword")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "pbkdf2-sha256$100000$") || strings.Contains(h, "pässword") {
		t.Fatal(h)
	}
	h2, _ := hashPassword("pässword")
	if h == h2 {
		t.Fatal("每次哈希应使用不同的盐")
	}
	c, err := newBasicChecker(&BasicAuth{Username: "admin", PasswordHash: h})
	if err != nil {
		t.Fatal(err)
	}
	if c.check("admin", "pässword", nil) != authOK || c.check("admin", "pässword", nil) != authOK { // 第二次走缓存
		t.Fatal("正确凭据应通过")
	}
	for _, bad := range [][2]string{{"admin", "x"}, {"Admin", "pässword"}, {"", ""}, {"admin", ""}} {
		if c.check(bad[0], bad[1], nil) != authFail {
			t.Errorf("%v 不应通过", bad)
		}
	}
}

func TestParseHashRejectsGarbage(t *testing.T) {
	for _, s := range []string{"", "plain", "pbkdf2-sha256$1$aa$bb", "bcrypt$1$a$b", "pbkdf2-sha256$100000$AAAA$AAAA"} {
		if _, err := parseHash(s); err == nil {
			t.Errorf("%q 应当失败", s)
		}
	}
}
