package upnp

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

const description = `<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>
<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<deviceList><device><deviceList><device><serviceList><service>
<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl</controlURL>
</service></serviceList></device></deviceList></device></deviceList></device></root>`

type fakeIGD struct {
	mu       sync.Mutex
	calls    []string
	only725  bool
	conflict bool
	// 回读相关：noReadback 模拟不支持 GetSpecificPortMappingEntry 的路由器，
	// forget 模拟添加后立刻丢掉映射，redirect 让回读结果指向别的主机。
	noReadback bool
	forget     bool
	redirect   string
	externalIP string
	mapped     map[string]string
	server     *httptest.Server
	callsSeen  chan string
}

func newFakeIGD(t *testing.T) *fakeIGD {
	f := &fakeIGD{callsSeen: make(chan string, 32), mapped: map[string]string{}, externalIP: "192.168.0.2"}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/desc.xml" {
			_, _ = io.WriteString(w, description)
			return
		}
		data, _ := io.ReadAll(r.Body)
		body := string(data)
		action := strings.Trim(r.Header.Get("SOAPAction"), `"`)
		action = action[strings.Index(action, "#")+1:]
		record := action
		key := between(body, "<NewExternalPort>", "</NewExternalPort>") + "/" + between(body, "<NewProtocol>", "</NewProtocol>")
		f.mu.Lock()
		noReadback, forget, redirect, externalIP := f.noReadback, f.forget, f.redirect, f.externalIP
		target, found := f.mapped[key]
		f.mu.Unlock()
		switch action {
		case "GetExternalIPAddress":
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewExternalIPAddress>`+externalIP+`</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>`)
			return
		case "GetSpecificPortMappingEntry":
			code := ""
			if noReadback {
				code = "401"
			} else if !found || forget {
				code = "714"
			}
			if code != "" {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>`+code+`</errorCode></UPnPError></detail></s:Fault></s:Body></s:Envelope>`)
				return
			}
			if redirect != "" {
				target = redirect
			}
			host, port, _ := strings.Cut(target, ":")
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetSpecificPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewInternalPort>`+port+`</NewInternalPort><NewInternalClient>`+host+`</NewInternalClient><NewEnabled>1</NewEnabled></u:GetSpecificPortMappingEntryResponse></s:Body></s:Envelope>`)
			return
		}
		if action == "AddPortMapping" {
			lease := between(body, "<NewLeaseDuration>", "</NewLeaseDuration>")
			record += " lease=" + lease + " client=" + between(body, "<NewInternalClient>", "</NewInternalClient>") +
				" port=" + between(body, "<NewExternalPort>", "</NewExternalPort>") + " iport=" + between(body, "<NewInternalPort>", "</NewInternalPort>") + " proto=" + between(body, "<NewProtocol>", "</NewProtocol>")
			f.mu.Lock()
			fail725, conflict := f.only725 && lease != "0", f.conflict
			f.mu.Unlock()
			if fail725 || conflict {
				code := "725"
				if conflict {
					code = "718"
				}
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>`+code+`</errorCode><errorDescription>x</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>`)
				f.seen(record + " fault=" + code)
				return
			}
		}
		if action == "AddPortMapping" {
			f.mu.Lock()
			f.mapped[key] = between(body, "<NewInternalClient>", "</NewInternalClient>") + ":" + between(body, "<NewInternalPort>", "</NewInternalPort>")
			f.mu.Unlock()
		}
		f.seen(record)
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeIGD) seen(call string) {
	f.mu.Lock()
	f.calls = append(f.calls, call)
	f.mu.Unlock()
	f.callsSeen <- call
}

func between(s, start, end string) string {
	i := strings.Index(s, start)
	if i < 0 {
		return ""
	}
	s = s[i+len(start):]
	return s[:strings.Index(s, end)]
}

func next(t *testing.T, ch <-chan string) string {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for UPnP call")
		return ""
	}
}

func (f *fakeIGD) locator() locator {
	return func(context.Context, netip.Addr, netip.Addr) (string, error) { return f.server.URL + "/desc.xml", nil }
}

func TestLeaseAddsMappingAndDeletesOnClose(t *testing.T) {
	f := newFakeIGD(t)
	reports := make(chan Report, 8)
	lease, err := start(t.Context(), Options{Source: netip.MustParseAddr("192.168.1.10"), Protocol: "tcp", Port: 15400},
		f.locator(), func(r Report) { reports <- r })
	if err != nil {
		t.Fatal(err)
	}
	if got := next(t, f.callsSeen); got != "AddPortMapping lease=600 client=192.168.1.10 port=15400 iport=15400 proto=TCP" {
		t.Fatalf("unexpected call %q", got)
	}
	if r := <-reports; r.Err != nil || !r.Confirmed || !r.DoubleNAT() {
		t.Fatal(err)
	}
	lease.Close()
	if got := next(t, f.callsSeen); got != "DeletePortMapping" {
		t.Fatalf("mapping not deleted on close: %q", got)
	}
}

func TestPermanentLeaseFallbackAndConflictMessage(t *testing.T) {
	f := newFakeIGD(t)
	f.only725 = true
	reports := make(chan Report, 8)
	lease, err := start(t.Context(), Options{Source: netip.MustParseAddr("192.168.1.10"), Protocol: "udp", Port: 3000},
		f.locator(), func(r Report) { reports <- r })
	if err != nil {
		t.Fatal(err)
	}
	if got := next(t, f.callsSeen); !strings.HasSuffix(got, "fault=725") {
		t.Fatalf("first attempt %q", got)
	}
	if got := next(t, f.callsSeen); !strings.Contains(got, "lease=0") || !strings.Contains(got, "proto=UDP") {
		t.Fatalf("no permanent fallback: %q", got)
	}
	if r := <-reports; r.Err != nil || !r.Confirmed || !r.DoubleNAT() {
		t.Fatalf("fallback should succeed: %v", err)
	}
	lease.Close()

	g := newFakeIGD(t)
	g.conflict = true
	reports = make(chan Report, 8)
	lease, err = start(t.Context(), Options{Source: netip.MustParseAddr("192.168.1.10"), Protocol: "tcp", Port: 80},
		g.locator(), func(r Report) { reports <- r })
	if err != nil {
		t.Fatal(err)
	}
	if r := <-reports; r.Err == nil || !strings.Contains(r.Err.Error(), "已被其他设备占用") {
		t.Fatalf("conflict error = %v", err)
	}
	lease.Close()
}

func TestParseSSDPFiltersByGateway(t *testing.T) {
	packet := []byte("HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n")
	router := netip.MustParseAddr("192.168.1.1")
	if loc, ok := parseSSDP(packet, router, netip.Addr{}); !ok || loc != "http://192.168.1.1:5000/rootDesc.xml" {
		t.Fatalf("parse: %q %v", loc, ok)
	}
	if _, ok := parseSSDP(packet, router, router); !ok {
		t.Fatal("matching gateway rejected")
	}
	if _, ok := parseSSDP(packet, router, netip.MustParseAddr("192.168.1.254")); ok {
		t.Fatal("other gateway accepted")
	}
	other := []byte("HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nLOCATION: http://192.168.1.1/x.xml\r\n\r\n")
	if _, ok := parseSSDP(other, router, netip.Addr{}); ok {
		t.Fatal("non-IGD response accepted")
	}
	// LOCATION 指向的主机必须是发出响应的那台，且必须是局域网地址。
	if _, ok := parseSSDP(packet, netip.MustParseAddr("192.168.1.66"), netip.Addr{}); ok {
		t.Fatal("LOCATION pointing to another host accepted")
	}
	public := []byte("HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nLOCATION: http://8.8.8.8/x.xml\r\n\r\n")
	if _, ok := parseSSDP(public, netip.MustParseAddr("8.8.8.8"), netip.Addr{}); ok {
		t.Fatal("public LOCATION accepted")
	}
}

func TestStartValidation(t *testing.T) {
	for _, opts := range []Options{
		{Source: netip.MustParseAddr("192.168.1.10"), Protocol: "icmp", Port: 1},
		{Source: netip.MustParseAddr("0.0.0.0"), Protocol: "tcp", Port: 1},
		{Source: netip.MustParseAddr("192.168.1.10"), Protocol: "tcp", Port: 0},
		{Source: netip.MustParseAddr("192.168.1.10"), Gateway: netip.MustParseAddr("::1"), Protocol: "tcp", Port: 1},
	} {
		if _, err := Start(t.Context(), opts, nil); err == nil {
			t.Errorf("accepted %+v", opts)
		}
	}
}

func TestInternalTargetForBindOnly(t *testing.T) {
	f := newFakeIGD(t)
	lease, err := start(t.Context(), Options{
		Source: netip.MustParseAddr("192.168.1.10"), Protocol: "udp", Port: 41000,
		Internal: netip.MustParseAddrPort("192.168.1.20:6881"),
	}, f.locator(), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := next(t, f.callsSeen)
	lease.Close()
	if !strings.Contains(got, "client=192.168.1.20") || !strings.Contains(got, "port=41000 iport=6881") {
		t.Fatalf("unexpected mapping %q", got)
	}
}

func TestConflictDoesNotDeleteOthersMapping(t *testing.T) {
	g := newFakeIGD(t)
	g.conflict = true
	reports := make(chan Report, 8)
	lease, err := start(t.Context(), Options{Source: netip.MustParseAddr("192.168.1.10"), Protocol: "tcp", Port: 80},
		g.locator(), func(r Report) { reports <- r })
	if err != nil {
		t.Fatal(err)
	}
	<-reports
	lease.Close()
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, call := range g.calls {
		if call == "DeletePortMapping" {
			t.Fatal("deleted a mapping this process never owned")
		}
	}
}

func TestDescribeRejectsForeignControlURL(t *testing.T) {
	foreign := strings.Replace(description, "<controlURL>/ctl</controlURL>", "<controlURL>http://169.254.169.254/latest</controlURL>", 1)
	badType := strings.Replace(description, "WANIPConnection:1", "WANIPConnection:1x", 1)
	for name, body := range map[string]string{"外部控制地址": foreign, "服务类型不符": badType} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }))
		if _, err := describe(t.Context(), server.URL+"/desc.xml"); err == nil {
			t.Errorf("%s 应被拒绝", name)
		}
		server.Close()
	}
}

func TestReadbackConfirmsMapping(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*fakeIGD)
		check func(Report) bool
	}{
		{"unsupported", func(f *fakeIGD) { f.noReadback = true; f.externalIP = "203.0.113.9" },
			func(r Report) bool { return r.Err == nil && r.Unconfirmed && !r.Confirmed && !r.DoubleNAT() }},
		{"forgotten", func(f *fakeIGD) { f.forget = true },
			func(r Report) bool { return r.Err != nil && strings.Contains(r.Err.Error(), "查不到") }},
		{"elsewhere", func(f *fakeIGD) { f.redirect = "192.168.1.99:15400" },
			func(r Report) bool { return r.Err != nil && strings.Contains(r.Err.Error(), "192.168.1.99:15400") }},
		{"cgnat", func(f *fakeIGD) { f.externalIP = "100.72.1.2" },
			func(r Report) bool { return r.Err == nil && r.Confirmed && r.DoubleNAT() }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeIGD(t)
			c.setup(f)
			reports := make(chan Report, 8)
			lease, err := start(context.Background(), Options{Source: netip.MustParseAddr("192.168.1.10"), Protocol: "tcp", Port: 15400},
				f.locator(), func(r Report) { reports <- r })
			if err != nil {
				t.Fatal(err)
			}
			defer lease.Close()
			select {
			case r := <-reports:
				if !c.check(r) {
					t.Fatalf("unexpected report %+v", r)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("no report")
			}
		})
	}
}
