package ddns

import (
	"strings"
	"testing"
)

func pickResolver() sourceResolver {
	return sourceResolver{interfaces: func() []NetInterface {
		return []NetInterface{{
			Name: "eth0",
			Addresses: []string{
				"2001:db8:1::9999/64", // 临时地址，系统先列出
				"2001:db8:2::1234/64",
				"2001:db8:1::1234/64",
				"2001:db8:3::5/64",
				"2001:db8:4::7/64",
				"fe80::1/64",
				"203.0.113.20/24",
				"198.51.100.7/24",
				"192.168.1.2/24",
			},
			Flags: map[string]string{"2001:db8:1::9999": "temporary", "2001:db8:3::5": "deprecated", "2001:db8:4::7": "tentative"},
		}}
	}}
}

func TestInterfaceCandidatesOrder(t *testing.T) {
	iface := pickResolver().interfaces()[0]
	var got []string
	for _, c := range iface.candidates("ipv6") {
		got = append(got, c.Address+":"+c.Flag)
	}
	// 稳定地址按数值排序在前，然后是临时、已弃用；检测中的地址不出现
	want := "2001:db8:1::1234:,2001:db8:2::1234:,2001:db8:1::9999:temporary,2001:db8:3::5:deprecated"
	if strings.Join(got, ",") != want {
		t.Fatalf("v6 order = %v", got)
	}
	v4 := iface.candidates("ipv4")
	if len(v4) != 2 || v4[0].Address != "198.51.100.7" || v4[1].Address != "203.0.113.20" {
		t.Fatalf("v4 order = %v", v4)
	}
}

func TestInterfacePick(t *testing.T) {
	r := pickResolver()
	for _, tc := range []struct {
		src     Source
		version string
		want    string
	}{
		{Source{}, "ipv6", "2001:db8:1::1234"},
		{Source{Pick: "index", Index: 2}, "ipv6", "2001:db8:2::1234"},
		{Source{Pick: "index", Index: 2}, "ipv4", "203.0.113.20"},
		{Source{Pick: "match", Match: []string{"2001:db8:2::/48"}}, "ipv6", "2001:db8:2::1234"},
		{Source{Pick: "match", Match: []string{"::9999"}}, "ipv6", "2001:db8:1::9999"},
		{Source{Pick: "match", Match: []string{"203.0.113.0/24", "::1234"}}, "ipv4", "203.0.113.20"},
		// 只写了 IPv4 规则时，IPv6 按智能选择
		{Source{Pick: "match", Match: []string{"203.0.113.0/24"}}, "ipv6", "2001:db8:1::1234"},
		{Source{Pick: "match", Match: []string{"2001:db8:2::1234"}}, "ipv6", "2001:db8:2::1234"},
	} {
		tc.src.Type, tc.src.Interface = "interface", "eth0"
		got, err := r.resolve(t.Context(), tc.src, tc.version)
		if err != nil || got.Addr.String() != tc.want {
			t.Errorf("%+v %s: got %v %v, want %s", tc.src, tc.version, got.Addr, err, tc.want)
		}
	}
	if _, err := r.resolve(t.Context(), Source{Type: "interface", Interface: "eth0", Pick: "index", Index: 5}, "ipv6"); err == nil || !strings.Contains(err.Error(), "只有 4 个") {
		t.Fatalf("index out of range: %v", err)
	}
	if _, err := r.resolve(t.Context(), Source{Type: "interface", Interface: "eth0", Pick: "match", Match: []string{"::abcd"}}, "ipv6"); err == nil {
		t.Fatal("unmatched suffix accepted")
	}
}

func TestPickValidation(t *testing.T) {
	for _, tc := range []struct {
		src Source
		ok  bool
	}{
		{Source{Pick: "smart", Index: 3}, true},
		{Source{Pick: "index", Index: 1}, true},
		{Source{Pick: "index", Index: 0}, false},
		{Source{Pick: "index", Index: MaxPickIndex + 1}, false},
		{Source{Pick: "match", Match: []string{" 2001:db8::/32 ", "::1234", "203.0.113.0/24", "198.51.100.7"}}, true},
		{Source{Pick: "match", Match: []string{"  "}}, false},
		{Source{Pick: "match", Match: []string{"example.com"}}, false},
		{Source{Pick: "match", Match: []string{"::"}}, false},
		{Source{Pick: "best"}, false},
	} {
		s := tc.src
		err := s.normalizePick()
		if (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc.src, err)
		}
	}
	s := Source{Pick: "smart", Index: 3, Match: []string{"::1"}}
	if s.normalizePick() != nil || s.Pick != "" || s.Index != 0 || s.Match != nil {
		t.Fatalf("smart should clear options: %+v", s)
	}
	task := Task{Source: Source{Type: "http", Pick: "index", Index: 2}}
	task.IPVersion = "ipv4"
	if err := task.normalizeSource(nil, false); err != nil || task.Source.Pick != "" || task.Source.Index != 0 {
		t.Fatalf("http source keeps pick: %+v %v", task.Source, err)
	}
}

func TestParseIfInet6(t *testing.T) {
	data := `20010db8000100000000000000009999 02 40 00 01     eth0
20010db8000100000000000000001234 02 40 00 80     eth0
20010db8000300000000000000000005 02 40 00 a0     eth0
20010db8000400000000000000000007 03 40 00 40     wlan0
fe800000000000000000000000000001 02 40 20 80     eth0
bad line
`
	got := parseIfInet6(data)
	if got["eth0"]["2001:db8:1::9999"] != "temporary" || got["eth0"]["2001:db8:3::5"] != "deprecated" ||
		got["wlan0"]["2001:db8:4::7"] != "tentative" {
		t.Fatalf("flags = %v", got)
	}
	if _, ok := got["eth0"]["2001:db8:1::1234"]; ok {
		t.Fatal("permanent address should carry no flag")
	}
}
